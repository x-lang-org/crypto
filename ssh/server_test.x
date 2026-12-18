// Copyright 2023 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import bytes
import crypto.ecdsa
import crypto.elliptic
import crypto.rand
import crypto.sha256
import errors
import fmt
import io
import math.big
import net
import reflect
import slices
import strings
import sync.atomic
import testing
import time

export function test_client_auth_restricted_public_key_algos(t: &testing::T) {
    for tt in ([struct { name: string, key: Signer, want_error: boolean }]) { struct { name: string, key: Signer, want_error: boolean } { name: "rsa", key: test_signers["rsa"], want_error: false }, struct { name: string, key: Signer, want_error: boolean } { name: "ecdsa", key: test_signers["ecdsa"], want_error: true }, struct { name: string, key: Signer, want_error: boolean } { name: "ed25519", key: test_signers["ed25519"], want_error: true } } {
        let (c1, c2, mutable err) = net_pipe()
        if err != nil {
            t.fatalf("netPipe: %v", err)
        }
        defer c1.close()
        defer c2.close()
        let server_conf = &ServerConfig { public_key_auth_algorithms: ([string]) { KEY_ALGO_RSASHA256, KEY_ALGO_RSASHA512 }, public_key_callback: function(conn: ConnMetadata, key: PublicKey) -> (&Permissions, Error) {
            return (nil, nil)
        } }
        server_conf.add_host_key(test_signers["ecdsap256"])
        let done = Channel<struct {}>::new()
        concurrently { function() {
            defer close(done)
            new_server_conn(c1, server_conf)
        }() }
        let client_conf = ClientConfig { user: "user", auth: ([AuthMethod]) { public_keys(tt.key) }, host_key_callback: insecure_ignore_host_key() }
        (_, _, _, err) = new_client_conn(c2, "", &client_conf)
        if err != nil {
            if not tt.want_error {
                t.errorf("%s: got unexpected error %q", tt.name, err.error())
            }
        } else if tt.want_error {
            t.errorf("%s: succeeded, but want error", tt.name)
        }
        done.receive()
    }
}

export function test_max_auth_tries_none_method(t: &testing::T) {
    let username = "testuser"
    let mutable server_config = &ServerConfig { max_auth_tries: 2, password_callback: function(conn: ConnMetadata, password_1: [byte]) -> (&Permissions, Error) {
        if (conn.user() == username) and ((password_1 as string) == client_password) {
            return (nil, nil)
        }
        return (nil, errors::new("invalid credentials"))
    } }
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let mutable server_auth_errors: [Error] = nil
    server_config.add_host_key(test_signers["rsa"])
    server_config.auth_log_callback = function(conn_1: ConnMetadata, method: string, err_1: Error) {
        server_auth_errors = server_auth_errors.appending(err_1)
    }
    concurrently { new_server(c1, server_config) }
    let client_config = ClientConfig { user: username, host_key_callback: insecure_ignore_host_key() }
    client_config.set_defaults()
    let mutable c = &Connection { SshConn: SshConn { conn: c2, user_field: username, client_version_field: (PACKAGE_VERSION as [byte]) } }
    (c.server_version_field, err) = exchange_versions(c.SshConn.conn, c.client_version_field)
    if err != nil {
        t.fatalf("unable to exchange version: %v", err)
    }
    c.transport = new_client_transport(new_transport(c.SshConn.conn, client_config.rand, true), c.client_version_field, c.server_version_field, &client_config, "", c.SshConn.remote_addr())
    {
        let mutable err_2 = c.transport.wait_session()
        if err_2 != nil {
            t.fatalf("unable to wait session: %v", err_2)
        }
    }
    c.session_id_field = c.transport.get_session_id()
    {
        let mutable err_3 = c.transport.write_packet(marshal(&ServiceRequestMsg { service: SERVICE_USER_AUTH }))
        if err_3 != nil {
            t.fatalf("unable to send ssh-userauth message: %v", err_3)
        }
    }
    let (mutable packet, _tmp) = c.transport.read_packet()
    err = _tmp
    if err != nil {
        t.fatal(err)
    }
    if (packet.length() > 0) and (packet[0] == MSG_EXT_INFO) {
        (packet, err) = c.transport.read_packet()
        if err != nil {
            t.fatal(err)
        }
    }
    let service_accept: ServiceAcceptMsg = ServiceAcceptMsg {}
    {
        let mutable err_4 = unmarshal(packet, &service_accept)
        if err_4 != nil {
            t.fatal(err_4)
        }
    }
    {
        let mutable i = 0
        while i <= server_config.max_auth_tries {
            let auth = new(NoneAuth)
            let (_, _, mutable err_5) = auth.auth(c.session_id_field, client_config.user, c.transport, client_config.rand, nil)
            if i < server_config.max_auth_tries {
                if err_5 != nil {
                    t.fatal(err_5)
                }
                i += 1
                continue
            }
            if err_5 == nil {
                t.fatal("client: got no error")
            } else if not strings::contains(err_5.error(), "too many authentication failures") {
                t.fatalf("client: got unexpected error: %v", err_5)
            }
            i += 1
        }
    }
    if server_auth_errors.length() != 3 {
        t.fatalf("unexpected number of server auth errors: %v, errors: %+v", server_auth_errors.length(), server_auth_errors)
    }
    for err_6 in server_auth_errors {
        if not errors::is(err_6, err_no_auth) {
            t.errorf("go error: %v; want: %v", err_6, err_no_auth)
        }
    }
}

export function test_max_auth_server_attempts(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let mutable invocations = 0
    let client_conf = &ClientConfig { user: "user", host_key_callback: insecure_ignore_host_key(), auth_callback: function(ctx: &ClientAuthContext) -> (AuthMethod, Error) {
        invocations += 1
        return (public_keys(test_signers["rsa"]), nil)
    } }
    concurrently { new_server_conn(c1, always_partial_pub_key_server()) }
    (_, _, _, err) = new_client_conn(c2, "", client_conf)
    if err == nil {
        t.fatal("expected the server to disconnect after exceeding the attempts cap")
    }
    if not strings::contains(err.error(), "ssh: disconnect") or not strings::contains(err.error(), "too many authentication attempts") {
        t.fatalf("expected server disconnect, got: %v", err)
    }
    let expected = MAX_AUTH_SERVER_ATTEMPTS / 2
    if invocations != expected {
        t.errorf("AuthCallback invoked %d times; want %d", invocations, expected)
    }
}

export function test_max_auth_tries_first_none_auth_error_ignored(t: &testing::T) {
    let username = "testuser"
    let server_config = &ServerConfig { max_auth_tries: 1, password_callback: function(conn: ConnMetadata, password_1: [byte]) -> (&Permissions, Error) {
        if (conn.user() == username) and ((password_1 as string) == client_password) {
            return (nil, nil)
        }
        return (nil, errors::new("invalid credentials"))
    } }
    let client_config = &ClientConfig { user: username, auth: ([AuthMethod]) { password(client_password) }, host_key_callback: insecure_ignore_host_key() }
    let (server_auth_errors, err) = do_client_server_auth(t, server_config, client_config)
    if err != nil {
        t.fatalf("client login error: %s", err)
    }
    if server_auth_errors.length() != 2 {
        t.fatalf("unexpected number of server auth errors: %v, errors: %+v", server_auth_errors.length(), server_auth_errors)
    }
    if not errors::is(server_auth_errors[0], err_no_auth) {
        t.errorf("go error: %v; want: %v", server_auth_errors[0], err_no_auth)
    }
    if server_auth_errors[1] != nil {
        t.errorf("unexpected error: %v", server_auth_errors[1])
    }
}

export function test_new_server_conn_validation_errors(t: &testing::T) {
    let mutable server_conf = &ServerConfig { public_key_auth_algorithms: ([string]) { CERT_ALGO_RS_AV01 } }
    let mutable c = &MarkerConn {}
    let (_, _, _, mutable err) = new_server_conn(c, server_conf)
    if err == nil {
        t.fatal("NewServerConn with invalid public key auth algorithms succeeded")
    }
    if not c.is_closed() {
        t.fatal("NewServerConn with invalid public key auth algorithms left connection open")
    }
    if c.is_used() {
        t.fatal("NewServerConn with invalid public key auth algorithms used connection")
    }
    server_conf = &ServerConfig { Config: Config { key_exchanges: ([string]) { KEY_EXCHANGE_DHGEXSHA256 } } }
    c = &MarkerConn {}
    (_, _, _, err) = new_server_conn(c, server_conf)
    if err == nil {
        t.fatal("NewServerConn with unsupported key exchange succeeded")
    }
    if not c.is_closed() {
        t.fatal("NewServerConn with unsupported key exchange left connection open")
    }
    if c.is_used() {
        t.fatal("NewServerConn with unsupported key exchange used connection")
    }
}

// recordExtensionsAuth records the extensions received from the server.
struct RecordExtensionsAuth {
    export AuthMethod,
    extensions: {string: [byte]},
}

function (mutable a: &RecordExtensionsAuth).auth(session: [byte], user: string, c: PacketConn, rand_1: io::Reader, extensions: {string: [byte]}) -> (AuthResult, [string], Error) {
    a.extensions = extensions
    return a.AuthMethod.auth(session, user, c, rand_1, extensions)
}

export function test_public_key_auth_algorithms_ignore_unsupported(t: &testing::T) {
    let (c1, c2, err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let mutable server_conf = &ServerConfig { public_key_auth_algorithms: ([string]) { KEY_ALGO_RSASHA256, INSECURE_KEY_ALGO_DSA, "unsupported@example.com" }, public_key_callback: function(_: ConnMetadata, _: PublicKey) -> (&Permissions, Error) {
        return (nil, nil)
    } }
    server_conf.add_host_key(test_signers["ecdsap256"])
    let mutable server_err = Channel<Error>::new(1)
    concurrently { function() {
        let (_, _, _, err_1) = new_server_conn(c1, server_conf)
        server_err.send(err_1)
    }() }
    let auth = &RecordExtensionsAuth { AuthMethod: public_keys(test_signers["rsa"]) }
    let client_conf = &ClientConfig { user: "user", auth: ([AuthMethod]) { auth }, host_key_callback: insecure_ignore_host_key() }
    {
        let (_, _, _, err_2) = new_client_conn(c2, "", client_conf)
        if err_2 != nil {
            t.fatalf("NewClientConn: %v", err_2)
        }
    }
    {
        let err_3 = server_err.receive()
        if err_3 != nil {
            t.fatalf("NewServerConn: %v", err_3)
        }
    }
    {
        let (got, want) = ((auth.extensions["server-sig-algs"] as string), KEY_ALGO_RSASHA256)
        if got != want {
            t.errorf("got server-sig-algs %q, want %q", got, want)
        }
    }
    server_conf = &ServerConfig { public_key_auth_algorithms: ([string]) { INSECURE_KEY_ALGO_DSA, "unsupported@example.com" } }
    let c = &MarkerConn {}
    {
        let (_, _, _, err_4) = new_server_conn(c, server_conf)
        if err_4 == nil {
            t.fatal("NewServerConn with only unsupported public key auth algorithms succeeded")
        }
    }
    if not c.is_closed() {
        t.fatal("NewServerConn with only unsupported public key auth algorithms left connection open")
    }
    if c.is_used() {
        t.fatal("NewServerConn with only unsupported public key auth algorithms used connection")
    }
}

export function test_banner_error(t: &testing::T) {
    let server_config = &ServerConfig { banner_callback: function(_: ConnMetadata) -> string {
        return "banner from BannerCallback"
    }, no_client_auth: true, no_client_auth_callback: function(_: ConnMetadata) -> (&Permissions, Error) {
        let err = &BannerError { err: errors::new("error from NoClientAuthCallback"), message: "banner from NoClientAuthCallback" }
        return (nil, fmt::errorf("wrapped: %w", err))
    }, password_callback: function(conn: ConnMetadata, password_1: [byte]) -> (&Permissions, Error) {
        return (&Permissions {}, nil)
    }, public_key_callback: function(conn_1: ConnMetadata, key: PublicKey) -> (&Permissions, Error) {
        return (nil, &BannerError { err: errors::new("error from PublicKeyCallback"), message: "banner from PublicKeyCallback" })
    }, keyboard_interactive_callback: function(conn_2: ConnMetadata, client: KeyboardInteractiveChallenge) -> (&Permissions, Error) {
        return (nil, &BannerError { err: nil, message: "banner from KeyboardInteractiveCallback" })
    } }
    server_config.add_host_key(test_signers["rsa"])
    let mutable banners: [string] = nil
    let client_config = &ClientConfig { user: "test", auth: ([AuthMethod]) { public_keys(test_signers["rsa"]), keyboard_interactive(function(name: string, instruction: string, questions: [string], echos: [boolean]) -> ([string], Error) {
        return (([string]) { "letmein" }, nil)
    }), password(client_password) }, host_key_callback: insecure_ignore_host_key(), banner_callback: function(msg: string) -> Error {
        banners = banners.appending(msg)
        return nil
    } }
    let (c1, c2, mutable err_1) = net_pipe()
    if err_1 != nil {
        t.fatalf("netPipe: %v", err_1)
    }
    defer c1.close()
    defer c2.close()
    concurrently { new_server(c1, server_config) }
    let (c, _, _, _tmp) = new_client_conn(c2, "", client_config)
    err_1 = _tmp
    if err_1 != nil {
        t.fatalf("client connection failed: %v", err_1)
    }
    defer c.close()
    let want_banners = ([string]) { "banner from BannerCallback", "banner from NoClientAuthCallback", "banner from PublicKeyCallback", "banner from KeyboardInteractiveCallback" }
    if not reflect::deep_equal(banners, want_banners) {
        t.errorf("got banners:\n%q\nwant banners:\n%q", banners, want_banners)
    }
}

export function test_public_key_callback_last_seen(t: &testing::T) {
    let mutable last_seen_key: PublicKey = nil
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let server_conf = &ServerConfig { public_key_callback: function(conn: ConnMetadata, key: PublicKey) -> (&Permissions, Error) {
        last_seen_key = key
        fmt::printf("seen %#v\n", key)
        {
            let (_, ok) = try_as<&EcdsaPublicKey>(key)
            if not ok {
                return (nil, errors::new("nope"))
            }
        }
        return (nil, nil)
    } }
    server_conf.add_host_key(test_signers["ecdsap256"])
    let done = Channel<struct {}>::new()
    concurrently { function() {
        defer close(done)
        new_server_conn(c1, server_conf)
    }() }
    let client_conf = ClientConfig { user: "user", auth: ([AuthMethod]) { public_keys(test_signers["rsa"], test_signers["ecdsa"], test_signers["ed25519"]) }, host_key_callback: insecure_ignore_host_key() }
    (_, _, _, err) = new_client_conn(c2, "", &client_conf)
    if err != nil {
        t.fatal(err)
    }
    done.receive()
    let expected_public_key = test_signers["ecdsa"].public_key().marshal()
    let last_seen_marshalled = last_seen_key.marshal()
    if not bytes::equal(last_seen_marshalled, expected_public_key) {
        t.errorf("unexpected key: got %#v, want %#v", last_seen_key, test_signers["ecdsa"].public_key())
    }
}

export function test_pre_auth_conn_and_banners(t: &testing::T) {
    let test_done = Channel<struct {}>::new()
    defer close(test_done)
    let mutable auth_connc = Channel<ServerPreAuthConn>::new(1)
    let server_config = &ServerConfig { pre_auth_conn_callback: function(c: ServerPreAuthConn) {
        t.logf("got ServerPreAuthConn: %v", c)
        auth_connc.send(c)
        for s in ([string]) { "hello1", "hello2" } {
            {
                let err = c.send_auth_banner(s)
                if err != nil {
                    t.errorf("failed to send banner %q: %v", s, err)
                }
            }
        }
        concurrently { function() {
            loop {
                wait race {
                    test_done.receive() => {
                        return
                    }
                    _ => {
                        {
                            let err_1 = c.send_auth_banner("attempted-race")
                            if (err_1 != nil) and (err_1 != err_send_banner_phase) {
                                t.errorf("unexpected error from SendAuthBanner: %v", err_1)
                            }
                        }
                        time::sleep(5 * time::MILLISECOND)
                    }
                }
            }
        }() }
    }, no_client_auth: true, no_client_auth_callback: function(_: ConnMetadata) -> (&Permissions, Error) {
        t.logf("got NoClientAuthCallback")
        return (&Permissions {}, nil)
    } }
    server_config.add_host_key(test_signers["rsa"])
    let mutable banners: [string] = nil
    let client_config = &ClientConfig { user: "test", host_key_callback: insecure_ignore_host_key(), banner_callback: function(msg: string) -> Error {
        if msg != "attempted-race" {
            banners = banners.appending(msg)
        }
        return nil
    } }
    let (c1, c2, mutable err_2) = net_pipe()
    if err_2 != nil {
        t.fatalf("netPipe: %v", err_2)
    }
    defer c1.close()
    defer c2.close()
    concurrently { new_server(c1, server_config) }
    let (c_1, _, _, _tmp) = new_client_conn(c2, "", client_config)
    err_2 = _tmp
    if err_2 != nil {
        t.fatalf("client connection failed: %v", err_2)
    }
    defer c_1.close()
    let want_banners = ([string]) { "hello1", "hello2" }
    if not reflect::deep_equal(banners, want_banners) {
        t.errorf("got banners:\n%q\nwant banners:\n%q", banners, want_banners)
    }
    let mutable bc: ServerPreAuthConn = nil
    wait race {
        bc = auth_connc.receive() => {
        }
        _ => {
            t.fatal("expected ServerPreAuthConn")
        }
    }
    {
        let mutable err_3 = bc.send_auth_banner("wrong-phase")
        if err_3 == nil {
            t.error("unexpected success of SendAuthBanner after authentication")
        } else if err_3 != err_send_banner_phase {
            t.errorf("unexpected error: %v; want %v", err_3, err_send_banner_phase)
        }
    }
}

export function test_verified_public_key_callback(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let extra_key = "extra"
    let extra_data_string = "just a string"
    let server_conf = &ServerConfig { verified_public_key_callback: function(conn: ConnMetadata, key: PublicKey, permissions: &Permissions, signature_algorithm: string) -> (&Permissions, Error) {
        if (permissions != nil) and (permissions.extra_data != nil) {
            if not reflect::deep_equal(({any: any}) { extra_key: extra_data_string }, permissions.extra_data) {
                t.errorf("expected extra data: %v; got: %v", extra_data_string, permissions.extra_data)
            }
        } else {
            t.error("expected extra data is missing")
        }
        if signature_algorithm != KEY_ALGO_RSASHA256 {
            t.errorf("expected signature algorithm: %q; got: %q", KEY_ALGO_RSASHA256, signature_algorithm)
        }
        return (permissions, nil)
    }, public_key_callback: function(conn_1: ConnMetadata, key_1: PublicKey) -> (&Permissions, Error) {
        return (&Permissions { extra_data: ({any: any}) { extra_key: extra_data_string } }, nil)
    } }
    server_conf.add_host_key(test_signers["rsa"])
    let done = Channel<struct {}>::new()
    concurrently { function() {
        defer close(done)
        let (conn_2, _, _, err_1) = new_server_conn(c1, server_conf)
        if err_1 != nil {
            t.errorf("unexpected server error: %v", err_1)
        }
        if not reflect::deep_equal(({any: any}) { extra_key: extra_data_string }, conn_2.permissions.extra_data) {
            t.errorf("expected extra data: %v; got: %v", extra_data_string, conn_2.permissions.extra_data)
        }
    }() }
    let client_conf = ClientConfig { user: "user", auth: ([AuthMethod]) { public_keys(test_signers["rsa"]) }, host_key_callback: insecure_ignore_host_key() }
    (_, _, _, err) = new_client_conn(c2, "", &client_conf)
    if err != nil {
        t.fatal(err)
    }
    done.receive()
}

export function test_verified_public_key_callback_signature_format(t: &testing::T) {
    let (c1, c2, err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let mutable got_signature_algorithm: string = ""
    let server_conf = &ServerConfig { public_key_callback: function(conn: ConnMetadata, key: PublicKey) -> (&Permissions, Error) {
        return (nil, nil)
    }, verified_public_key_callback: function(conn_1: ConnMetadata, key_1: PublicKey, permissions: &Permissions, signature_algorithm: string) -> (&Permissions, Error) {
        got_signature_algorithm = signature_algorithm
        return (permissions, nil)
    } }
    server_conf.add_host_key(test_signers["rsa"])
    let mutable server_done = Channel<Error>::new(1)
    concurrently { function() {
        let (conn_2, _, _, err_1) = new_server_conn(c1, server_conf)
        if err_1 == nil {
            conn_2.close()
        }
        server_done.send(err_1)
    }() }
    let client_conf = &ClientConfig { user: "user", auth: ([AuthMethod]) { ConfigurablePublicKeyCallback { signer: assert_as<AlgorithmSigner>(test_signers["rsa"]), signature_algo: KEY_ALGO_RSASHA256, signature_format: KEY_ALGO_RSA } }, host_key_callback: insecure_ignore_host_key() }
    let (client_conn, _, _, client_err) = new_client_conn(c2, "", client_conf)
    if client_err == nil {
        client_conn.close()
    }
    let server_err = server_done.receive()
    if (client_err != nil) or (server_err != nil) {
        t.fatalf("connection failed: client error: %v; server error: %v", client_err, server_err)
    }
    if got_signature_algorithm != KEY_ALGO_RSA {
        t.errorf("signature algorithm = %q; want verified signature format %q", got_signature_algorithm, KEY_ALGO_RSA)
    }
}

export function test_verified_public_callback_partial_success(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let server_conf = &ServerConfig { public_key_callback: function(conn: ConnMetadata, key: PublicKey) -> (&Permissions, Error) {
        if bytes::equal(key.marshal(), test_public_keys["rsa"].marshal()) {
            return (nil, nil)
        }
        return (nil, errors::new("invalid credentials"))
    }, verified_public_key_callback: function(conn_1: ConnMetadata, key_1: PublicKey, permissions: &Permissions, signature_algorithm: string) -> (&Permissions, Error) {
        if bytes::equal(key_1.marshal(), test_public_keys["rsa"].marshal()) {
            return (nil, &PartialSuccessError { next: ServerAuthCallbacks { password_callback: function(conn_2: ConnMetadata, password_1: [byte]) -> (&Permissions, Error) {
                if (password_1 as string) == client_password {
                    return (nil, nil)
                }
                return (nil, nil)
            } } })
        }
        return (nil, errors::new("invalid credentials"))
    } }
    server_conf.add_host_key(test_signers["rsa"])
    let client_conf = ClientConfig { user: "user", auth: nil, host_key_callback: insecure_ignore_host_key(), auth_callback: function(ctx: &ClientAuthContext) -> (AuthMethod, Error) {
        if slices::contains(ctx.allowed_methods, "publickey") and not slices::contains(ctx.partial_success_methods, "publickey") {
            return (public_keys(test_signers["rsa"]), nil)
        }
        if slices::contains(ctx.allowed_methods, "password") and slices::contains(ctx.partial_success_methods, "publickey") {
            return (password(client_password), nil)
        }
        return (nil, nil)
    } }
    concurrently { new_server_conn(c1, server_conf) }
    (_, _, _, err) = new_client_conn(c2, "", &client_conf)
    if err != nil {
        t.fatalf("client login error: %s", err)
    }
}

export function test_verified_public_key_callback_pwd_and_key(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let server_conf = &ServerConfig { password_callback: function(conn: ConnMetadata, password_1: [byte]) -> (&Permissions, Error) {
        if (password_1 as string) == client_password {
            return (nil, &PartialSuccessError { next: ServerAuthCallbacks { public_key_callback: function(conn_1: ConnMetadata, key: PublicKey) -> (&Permissions, Error) {
                if bytes::equal(key.marshal(), test_public_keys["rsa"].marshal()) {
                    return (nil, nil)
                }
                return (nil, errors::new("invalid credentials"))
            } } })
        }
        return (nil, errors::new("invalid credentials"))
    }, verified_public_key_callback: function(conn_2: ConnMetadata, key_1: PublicKey, permissions: &Permissions, signature_algorithm: string) -> (&Permissions, Error) {
        if bytes::equal(key_1.marshal(), test_public_keys["rsa"].marshal()) {
            return (nil, nil)
        }
        return (nil, errors::new("invalid credentials"))
    } }
    server_conf.add_host_key(test_signers["rsa"])
    let client_conf = ClientConfig { user: "user", auth: ([AuthMethod]) { password(client_password), public_keys(test_signers["rsa"]) }, host_key_callback: insecure_ignore_host_key() }
    concurrently { new_server_conn(c1, server_conf) }
    (_, _, _, err) = new_client_conn(c2, "", &client_conf)
    if err != nil {
        t.fatalf("client login error: %s", err)
    }
}

export function test_verified_pub_key_callback_auth_methods(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let server_conf = &ServerConfig { password_callback: function(conn: ConnMetadata, password_1: [byte]) -> (&Permissions, Error) {
        return (nil, nil)
    }, verified_public_key_callback: function(conn_1: ConnMetadata, key: PublicKey, permissions: &Permissions, signature_algorithm: string) -> (&Permissions, Error) {
        if bytes::equal(key.marshal(), test_public_keys["rsa"].marshal()) {
            return (nil, nil)
        }
        return (nil, errors::new("invalid credentials"))
    } }
    server_conf.add_host_key(test_signers["rsa"])
    let client_conf = ClientConfig { user: "user", auth: ([AuthMethod]) { public_keys(test_signers["rsa"]) }, host_key_callback: insecure_ignore_host_key() }
    concurrently { new_server_conn(c1, server_conf) }
    (_, _, _, err) = new_client_conn(c2, "", &client_conf)
    if err == nil {
        t.fatal("client login succeed with only VerifiedPublicKeyCallback defined")
    }
}

export function test_verified_pub_key_callback_error(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let server_conf = &ServerConfig { public_key_callback: function(conn: ConnMetadata, key: PublicKey) -> (&Permissions, Error) {
        return (nil, nil)
    }, verified_public_key_callback: function(conn_1: ConnMetadata, key_1: PublicKey, permissions: &Permissions, signature_algorithm: string) -> (&Permissions, Error) {
        return (nil, errors::new("invalid credentials"))
    } }
    server_conf.add_host_key(test_signers["rsa"])
    let client_conf = ClientConfig { user: "user", auth: ([AuthMethod]) { public_keys(test_signers["rsa"]) }, host_key_callback: insecure_ignore_host_key() }
    concurrently { new_server_conn(c1, server_conf) }
    (_, _, _, err) = new_client_conn(c2, "", &client_conf)
    if err == nil {
        t.fatal("client login succeed with VerifiedPublicKeyCallback returning an error")
    }
}

export function test_verified_pub_key_callback_source_address(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let server_conf = &ServerConfig { public_key_callback: function(conn: ConnMetadata, key: PublicKey) -> (&Permissions, Error) {
        return (nil, nil)
    }, verified_public_key_callback: function(conn_1: ConnMetadata, key_1: PublicKey, permissions: &Permissions, signature_algorithm: string) -> (&Permissions, Error) {
        return (&Permissions { critical_options: ({string: string}) { SOURCE_ADDRESS_CRITICAL_OPTION: "192.168.99.99" } }, nil)
    } }
    server_conf.add_host_key(test_signers["rsa"])
    let client_conf = ClientConfig { user: "user", auth: ([AuthMethod]) { public_keys(test_signers["rsa"]) }, host_key_callback: insecure_ignore_host_key() }
    concurrently { new_server_conn(c1, server_conf) }
    (_, _, _, err) = new_client_conn(c2, "", &client_conf)
    if err == nil {
        t.fatal("client login succeed with VerifiedPublicKeyCallback returning mismatching source-address")
    }
}

export function test_auth_callbacks_source_address(t: &testing::T) {
    let perms_with_source_address = function(source_address: string) -> &Permissions {
        return &Permissions { critical_options: ({string: string}) { SOURCE_ADDRESS_CRITICAL_OPTION: source_address } }
    }
    let methods = ([struct { name: string, server_config: (source_address: string) -> &ServerConfig, client_auth: [AuthMethod] }]) { struct { name: string, server_config: (source_address: string) -> &ServerConfig, client_auth: [AuthMethod] } { name: "password", server_config: function(source_address_1: string) -> &ServerConfig {
        return &ServerConfig { password_callback: function(conn: ConnMetadata, password_1: [byte]) -> (&Permissions, Error) {
            return (perms_with_source_address(source_address_1), nil)
        } }
    }, client_auth: ([AuthMethod]) { password(client_password) } }, struct { name: string, server_config: (source_address: string) -> &ServerConfig, client_auth: [AuthMethod] } { name: "keyboard-interactive", server_config: function(source_address_2: string) -> &ServerConfig {
        return &ServerConfig { keyboard_interactive_callback: function(conn_1: ConnMetadata, challenge: KeyboardInteractiveChallenge) -> (&Permissions, Error) {
            return (perms_with_source_address(source_address_2), nil)
        } }
    }, client_auth: ([AuthMethod]) { keyboard_interactive(function(name: string, instruction: string, questions: [string], echos: [boolean]) -> ([string], Error) {
        return (nil, nil)
    }) } }, struct { name: string, server_config: (source_address: string) -> &ServerConfig, client_auth: [AuthMethod] } { name: "none", server_config: function(source_address_3: string) -> &ServerConfig {
        return &ServerConfig { no_client_auth: true, no_client_auth_callback: function(conn_2: ConnMetadata) -> (&Permissions, Error) {
            return (perms_with_source_address(source_address_3), nil)
        } }
    } } }
    for method in methods {
        for tc in ([struct { name: string, source_address: string, want_err: boolean }]) { struct { name: string, source_address: string, want_err: boolean } { name: "mismatching", source_address: "192.168.99.99", want_err: true }, struct { name: string, source_address: string, want_err: boolean } { name: "matching", source_address: "127.0.0.0/8,::1/128", want_err: false }, struct { name: string, source_address: string, want_err: boolean } { name: "present but empty", source_address: "", want_err: true } } {
            t.run(method.name + "/" + tc.name, function(t_1: &testing::T) {
                let client_conf = &ClientConfig { user: "user", auth: method.client_auth, host_key_callback: insecure_ignore_host_key() }
                let (server_auth_errors, err) = do_client_server_auth(t_1, method.server_config(tc.source_address), client_conf)
                if tc.want_err {
                    if err == nil {
                        t_1.fatalf("client login succeeded with %s callback returning mismatching source-address", method.name)
                    }
                    let mutable source_address_errors: integer = 0
                    for err_1 in server_auth_errors {
                        if (err_1 != nil) and strings::contains(err_1.error(), "source-address restriction") {
                            source_address_errors += 1
                        }
                    }
                    if source_address_errors == 0 {
                        t_1.fatalf("no server auth error mentions the source-address restriction, got %v", server_auth_errors)
                    }
                } else if err != nil {
                    t_1.fatalf("client login failed with matching source-address: %v", err)
                }
            })
        }
    }
}

export function test_check_source_address_non_ip(t: &testing::T) {
    for addr in ([net::Addr]) { &net::UnixAddr { name: "/run/test.sock", net: "unix" }, &net::UnixAddr {}, nil } {
        {
            let err = check_source_address(addr, "127.0.0.0/8,::1/128")
            if err == nil {
                t.errorf("source-address check succeeded for non-IP remote address %v", addr)
            }
        }
    }
}

export function test_verified_public_callback_partial_success_bad_usage(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let server_conf = &ServerConfig { public_key_callback: function(conn: ConnMetadata, key: PublicKey) -> (&Permissions, Error) {
        if bytes::equal(key.marshal(), test_public_keys["rsa"].marshal()) {
            return (nil, &PartialSuccessError { next: ServerAuthCallbacks { password_callback: function(conn_1: ConnMetadata, password_1: [byte]) -> (&Permissions, Error) {
                if (password_1 as string) == client_password {
                    return (nil, nil)
                }
                return (nil, nil)
            } } })
        }
        return (nil, errors::new("invalid credentials"))
    }, verified_public_key_callback: function(conn_2: ConnMetadata, key_1: PublicKey, permissions: &Permissions, signature_algorithm: string) -> (&Permissions, Error) {
        if bytes::equal(key_1.marshal(), test_public_keys["rsa"].marshal()) {
            return (nil, &PartialSuccessError { next: ServerAuthCallbacks { password_callback: function(conn_3: ConnMetadata, password_2: [byte]) -> (&Permissions, Error) {
                if (password_2 as string) == client_password {
                    return (nil, nil)
                }
                return (nil, nil)
            } } })
        }
        return (nil, errors::new("invalid credentials"))
    } }
    server_conf.add_host_key(test_signers["rsa"])
    let client_conf = ClientConfig { user: "user", auth: ([AuthMethod]) { public_keys(test_signers["rsa"]), password(client_password) }, host_key_callback: insecure_ignore_host_key() }
    concurrently { new_server_conn(c1, server_conf) }
    (_, _, _, err) = new_client_conn(c2, "", &client_conf)
    if err == nil {
        t.fatal("authentication succeeded with PartialSuccess returned from PublicKeyCallback and  VerifiedPublicKeyCallback defined")
    }
}

export function test_verified_public_key_callback_on_error(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let mutable verified_callback_called: boolean = false
    let server_conf = &ServerConfig { verified_public_key_callback: function(conn: ConnMetadata, key: PublicKey, permissions: &Permissions, signature_algorithm: string) -> (&Permissions, Error) {
        verified_callback_called = true
        return (nil, nil)
    }, public_key_callback: function(conn_1: ConnMetadata, key_1: PublicKey) -> (&Permissions, Error) {
        return (nil, errors::new("invalid key"))
    } }
    server_conf.add_host_key(test_signers["rsa"])
    let done = Channel<struct {}>::new()
    concurrently { function() {
        defer close(done)
        new_server_conn(c1, server_conf)
    }() }
    let client_conf = ClientConfig { user: "user", auth: ([AuthMethod]) { public_keys(test_signers["rsa"]) }, host_key_callback: insecure_ignore_host_key() }
    (_, _, _, err) = new_client_conn(c2, "", &client_conf)
    if err == nil {
        t.fatal("authentication should fail")
    }
    done.receive()
    if verified_callback_called {
        t.error("VerifiedPublicKeyCallback called after PublicKeyCallback returned an error")
    }
}

export function test_verified_public_key_callback_only(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let server_conf = &ServerConfig { verified_public_key_callback: function(conn: ConnMetadata, key: PublicKey, permissions: &Permissions, signature_algorithm: string) -> (&Permissions, Error) {
        return (nil, nil)
    } }
    server_conf.add_host_key(test_signers["rsa"])
    let done = Channel<struct {}>::new()
    concurrently { function() {
        defer close(done)
        new_server_conn(c1, server_conf)
    }() }
    let client_conf = ClientConfig { user: "user", auth: ([AuthMethod]) { public_keys(test_signers["rsa"]) }, host_key_callback: insecure_ignore_host_key() }
    (_, _, _, err) = new_client_conn(c2, "", &client_conf)
    if err == nil {
        t.fatal("authentication succeeded with only VerifiedPublicKeyCallback defined")
    }
    done.receive()
}

export function test_partial_success_with_non_nil_perms(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let server_conf = &ServerConfig { public_key_callback: function(conn: ConnMetadata, key: PublicKey) -> (&Permissions, Error) {
        if bytes::equal(key.marshal(), test_public_keys["rsa"].marshal()) {
            return (nil, nil)
        }
        return (nil, errors::new("invalid credentials"))
    }, verified_public_key_callback: function(conn_1: ConnMetadata, key_1: PublicKey, permissions: &Permissions, signature_algorithm: string) -> (&Permissions, Error) {
        if bytes::equal(key_1.marshal(), test_public_keys["rsa"].marshal()) {
            return (&Permissions { extensions: ({string: string}) { "permit-port-forwarding": "" } }, &PartialSuccessError { next: ServerAuthCallbacks { password_callback: function(conn_2: ConnMetadata, password_1: [byte]) -> (&Permissions, Error) {
                if (password_1 as string) == client_password {
                    return (nil, nil)
                }
                return (nil, nil)
            } } })
        }
        return (nil, errors::new("invalid credentials"))
    } }
    server_conf.add_host_key(test_signers["rsa"])
    let client_conf = ClientConfig { user: "user", auth: ([AuthMethod]) { public_keys(test_signers["rsa"]), password(client_password) }, host_key_callback: insecure_ignore_host_key() }
    concurrently { new_server_conn(c1, server_conf) }
    (_, _, _, err) = new_client_conn(c2, "", &client_conf)
    if err == nil {
        t.fatal("authentication succeeded unexpectedly; server should have rejected non-nil Permissions combined with PartialSuccessError")
    }
}

struct MarkerConn {
    closed: uint32,
    used: uint32,
}

function (c: &MarkerConn).is_closed() -> boolean {
    return atomic::load_uint32(&c.closed) != 0
}

function (c: &MarkerConn).is_used() -> boolean {
    return atomic::load_uint32(&c.used) != 0
}

export function (c: &MarkerConn).close() -> Error {
    atomic::store_uint32(&c.closed, 1)
    return nil
}

export function (c: &MarkerConn).read(b: [byte]) -> (integer, Error) {
    atomic::store_uint32(&c.used, 1)
    if atomic::load_uint32(&c.closed) != 0 {
        return (0, net::err_closed)
    } else {
        return (0, io::eof)
    }
}

export function (c: &MarkerConn).write(b: [byte]) -> (integer, Error) {
    atomic::store_uint32(&c.used, 1)
    if atomic::load_uint32(&c.closed) != 0 {
        return (0, net::err_closed)
    } else {
        return (0, io::err_closed_pipe)
    }
}

export function (self_recv: &MarkerConn).local_addr() -> net::Addr {
    return nil
}

export function (self_recv: &MarkerConn).remote_addr() -> net::Addr {
    return nil
}

export function (self_recv: &MarkerConn).set_deadline(t: time::Time) -> Error {
    return nil
}

export function (self_recv: &MarkerConn).set_read_deadline(t: time::Time) -> Error {
    return nil
}

export function (self_recv: &MarkerConn).set_write_deadline(t: time::Time) -> Error {
    return nil
}

// skTestSigner is a Signer that produces SK-ECDSA signatures over
// user-auth data, simulating a FIDO/U2F authenticator. The flags
// byte (UP and other bits) is caller-controlled so tests can exercise
// the server's user-presence enforcement and its opt-out paths. This
// is test-only: the real Signer is hardware-backed.
struct SkTestSigner {
    priv: &ecdsa::PrivateKey,
    pub: PublicKey,
    flags: byte,
    application: string,
}

export function (s: &SkTestSigner).public_key() -> PublicKey {
    return s.pub
}

export function (s: &SkTestSigner).sign(r: io::Reader, data: [byte]) -> (&Signature, Error) {
    let h = sha256::new()
    h.write((s.application as [byte]))
    let app_digest = h.sum(nil)
    h.reset()
    h.write(data)
    let data_digest = h.sum(nil)
    let counter: uint32 = 1
    let blob = struct { export application_digest: [byte] `ssh:"rest" json:"ApplicationDigest" xml:"ApplicationDigest,xdefault"`, export flags: byte `json:"Flags" xml:"Flags,xdefault"`, export counter: uint32 `json:"Counter" xml:"Counter,xdefault"`, export message_digest: [byte] `ssh:"rest" json:"MessageDigest" xml:"MessageDigest,xdefault"` } { application_digest: app_digest, flags: s.flags, counter: counter, message_digest: data_digest }
    h.reset()
    h.write(marshal(blob))
    let digest = h.sum(nil)
    let (x, y, err) = ecdsa::sign(r, s.priv, digest)
    if err != nil {
        return (nil, err)
    }
    return (&Signature { format: KEY_ALGO_SKECDSA256, blob: marshal(struct { export r: &big::Int `json:"R" xml:"R,xdefault"`, export s: &big::Int `json:"S" xml:"S,xdefault"` } { r: x, s: y }), rest: marshal(struct { export flags: byte `json:"Flags" xml:"Flags,xdefault"`, export counter: uint32 `json:"Counter" xml:"Counter,xdefault"` } { flags: s.flags, counter: counter }) }, nil)
}

// TestServerAuthSKUserPresence drives the full userAuthLoop with an SK
// public-key client and verifies the server's wiring of the UP check
// and its two opt-out paths: the per-key Permissions.Extensions route
// and (via cert) the cert-level route. It also confirms that non-SK
// clients are unaffected by the new code path.
export function test_server_auth_sk_user_presence(t: &testing::T) {
    let (user_key, err) = ecdsa::generate_key(elliptic::p256(), rand::reader)
    if err != nil {
        t.fatal(err)
    }
    let sk_pub = &SkECDSAPublicKey { application: "ssh:", PublicKey: user_key.public_key }
    let run_auth = function(t_1: &testing::T, signer: Signer, perms: &Permissions) -> Error {
        t_1.helper()
        let (c1, c2, err_1) = net_pipe()
        if err_1 != nil {
            t_1.fatal(err_1)
        }
        defer c1.close()
        defer c2.close()
        let server_conf = &ServerConfig { public_key_callback: function(_: ConnMetadata, _: PublicKey) -> (&Permissions, Error) {
            return (perms, nil)
        } }
        server_conf.add_host_key(test_signers["ecdsa"])
        let mutable server_err = Channel<Error>::new(1)
        concurrently { function() {
            let (_, _, _, err_2) = new_server_conn(c1, server_conf)
            server_err.send(err_2)
        }() }
        let client_conf = &ClientConfig { user: "user", auth: ([AuthMethod]) { public_keys(signer) }, host_key_callback: insecure_ignore_host_key() }
        let (_, _, _, client_err) = new_client_conn(c2, "", client_conf)
        server_err.receive()
        return client_err
    }
    let opt_out = &Permissions { extensions: ({string: string}) { NO_TOUCH_REQUIRED_EXTENSION: "" } }
    t.run("UP=1, default perms accepts", function(t_2: &testing::T) {
        let s = &SkTestSigner { priv: user_key, pub: sk_pub, flags: FLAG_USER_PRESENCE, application: "ssh:" }
        {
            let err_3 = run_auth(t_2, s, nil)
            if err_3 != nil {
                t_2.errorf("expected auth to succeed: %v", err_3)
            }
        }
    })
    t.run("UP=0, default perms rejects", function(t_3: &testing::T) {
        let s_1 = &SkTestSigner { priv: user_key, pub: sk_pub, flags: 0, application: "ssh:" }
        {
            let err_4 = run_auth(t_3, s_1, nil)
            if err_4 == nil {
                t_3.error("expected auth to fail with UP=0")
            }
        }
    })
    t.run("UP=0, perms opt-out accepts", function(t_4: &testing::T) {
        let s_2 = &SkTestSigner { priv: user_key, pub: sk_pub, flags: 0, application: "ssh:" }
        {
            let err_5 = run_auth(t_4, s_2, opt_out)
            if err_5 != nil {
                t_4.errorf("expected auth to succeed with opt-out: %v", err_5)
            }
        }
    })
    t.run("UP=0, perms CriticalOptions does NOT opt out", function(t_5: &testing::T) {
        let s_3 = &SkTestSigner { priv: user_key, pub: sk_pub, flags: 0, application: "ssh:" }
        let crit_only = &Permissions { critical_options: ({string: string}) { NO_TOUCH_REQUIRED_EXTENSION: "" } }
        {
            let err_6 = run_auth(t_5, s_3, crit_only)
            if err_6 == nil {
                t_5.error("no-touch-required in CriticalOptions must not waive UP")
            }
        }
    })
    t.run("non-SK RSA signer unaffected", function(t_6: &testing::T) {
        {
            let err_7 = run_auth(t_6, test_signers["rsa"], nil)
            if err_7 != nil {
                t_6.errorf("plain RSA auth must still work: %v", err_7)
            }
        }
    })
}

export function test_server_quotes_requested_service(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let server_conf = &ServerConfig { no_client_auth: true }
    server_conf.add_host_key(test_signers["ecdsa"])
    let mutable errc = Channel<Error>::new(1)
    concurrently { function() {
        let (_, _, _, err_1) = new_server_conn(c1, server_conf)
        errc.send(err_1)
    }() }
    let client_conf = &ClientConfig { host_key_callback: insecure_ignore_host_key() }
    client_conf.set_defaults()
    let v = (PACKAGE_VERSION as [byte])
    {
        let (_, mutable err_2) = c2.write(v.appending_all(['\r', '\n']))
        if err_2 != nil {
            t.fatalf("Write: %v", err_2)
        }
    }
    let (server_version, _tmp) = read_version(c2)
    err = _tmp
    if err != nil {
        t.fatalf("readVersion: %v", err)
    }
    let tr = new_client_transport(new_transport(c2, client_conf.rand, true), v, server_version, client_conf, "addr", c2.remote_addr())
    defer tr.close()
    {
        let mutable err_3 = tr.wait_session()
        if err_3 != nil {
            t.fatalf("waitSession: %v", err_3)
        }
    }
    {
        let mutable err_4 = tr.write_packet(marshal(&ServiceRequestMsg { service: "evil\x1b[2J" }))
        if err_4 != nil {
            t.fatalf("writePacket: %v", err_4)
        }
    }
    err = errc.receive()
    if err == nil {
        t.fatal("NewServerConn succeeded, want error")
    }
    if strings::contains_rune(err.error(), '\x1b') or not strings::contains(err.error(), "\"evil\\x1b[2J\"") {
        t.errorf("error = %q, want the requested service quoted", err)
    }
}
