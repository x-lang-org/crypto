// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import bytes
import errors
import fmt
import strings
import testing

function do_client_server_auth(t: &testing::T, mutable server_config: &ServerConfig, client_config: &ClientConfig) -> ([Error], Error) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let mutable server_auth_errors: [Error] = nil
    server_config.add_host_key(test_signers["rsa"])
    server_config.auth_log_callback = function(conn: ConnMetadata, method: string, err_1: Error) {
        server_auth_errors = server_auth_errors.appending(err_1)
    }
    let server_done = Channel<struct {}>::new()
    concurrently { function() {
        defer close(server_done)
        new_server(c1, server_config)
    }() }
    let (c, _, _, _tmp) = new_client_conn(c2, "", client_config)
    err = _tmp
    if err == nil {
        c.close()
    } else {
        c2.close()
    }
    server_done.receive()
    return (server_auth_errors, err)
}

export function test_multi_step_auth(t: &testing::T) {
    let username = "testuser"
    let username_second_factor = "testuser_second_factor"
    let err_pwd_auth_failed = errors::new("password auth failed")
    let err_wrong_sequence = errors::new("wrong sequence")
    let server_config = &ServerConfig { password_callback: function(conn: ConnMetadata, password_1: [byte]) -> (&Permissions, Error) {
        if conn.user() == username_second_factor {
            return (nil, err_wrong_sequence)
        }
        if (conn.user() == username) and ((password_1 as string) == client_password) {
            return (nil, nil)
        }
        return (nil, err_pwd_auth_failed)
    }, public_key_callback: function(conn_1: ConnMetadata, key: PublicKey) -> (&Permissions, Error) {
        if bytes::equal(key.marshal(), test_public_keys["rsa"].marshal()) {
            if conn_1.user() == username_second_factor {
                return (nil, &PartialSuccessError { next: ServerAuthCallbacks { password_callback: function(conn_2: ConnMetadata, password_2: [byte]) -> (&Permissions, Error) {
                    if (password_2 as string) == client_password {
                        return (nil, nil)
                    }
                    return (nil, err_pwd_auth_failed)
                } } })
            }
            return (nil, nil)
        }
        return (nil, fmt::errorf("pubkey for %q not acceptable", conn_1.user()))
    } }
    let mutable client_config = &ClientConfig { user: username_second_factor, auth: ([AuthMethod]) { public_keys(test_signers["rsa"]), password(client_password) }, host_key_callback: insecure_ignore_host_key() }
    let (mutable server_auth_errors, mutable err) = do_client_server_auth(t, server_config, client_config)
    if err != nil {
        t.fatalf("client login error: %s", err)
    }
    if server_auth_errors.length() != 3 {
        t.fatalf("unexpected number of server auth errors: %v, errors: %+v", server_auth_errors.length(), server_auth_errors)
    }
    {
        let (_, ok) = try_as<&PartialSuccessError>(server_auth_errors[1])
        if not ok {
            t.fatalf("expected partial success error, got: %v", server_auth_errors[1])
        }
    }
    client_config.auth = ([AuthMethod]) { password(client_password), public_keys(test_signers["rsa"]) }
    (server_auth_errors, err) = do_client_server_auth(t, server_config, client_config)
    if err == nil {
        t.fatal("client login with wrong sequence must fail")
    }
    if server_auth_errors.length() != 3 {
        t.fatalf("unexpected number of server auth errors: %v, errors: %+v", server_auth_errors.length(), server_auth_errors)
    }
    if server_auth_errors[1] != err_wrong_sequence {
        t.fatal("server not returned wrong sequence")
    }
    {
        let (_, ok_1) = try_as<&PartialSuccessError>(server_auth_errors[2])
        if not ok_1 {
            t.fatalf("expected partial success error, got: %v", server_auth_errors[2])
        }
    }
    let mutable n = 0
    let passwords = ([string]) { "WRONG", "WRONG", client_password }
    client_config.auth = ([AuthMethod]) { public_keys(test_signers["rsa"]), retryable_auth_method(password_callback(function() -> (string, Error) {
        let p = passwords[n]
        n += 1
        return (p, nil)
    }), 3) }
    (server_auth_errors, err) = do_client_server_auth(t, server_config, client_config)
    if err != nil {
        t.fatalf("client login error: %s", err)
    }
    if server_auth_errors.length() != 5 {
        t.fatalf("unexpected number of server auth errors: %v, errors: %+v", server_auth_errors.length(), server_auth_errors)
    }
    {
        let (_, ok_2) = try_as<&PartialSuccessError>(server_auth_errors[1])
        if not ok_2 {
            t.fatal("server not returned partial success")
        }
    }
    if server_auth_errors[2] != err_pwd_auth_failed {
        t.fatal("server not returned password authentication failed")
    }
    if server_auth_errors[3] != err_pwd_auth_failed {
        t.fatal("server not returned password authentication failed")
    }
    client_config.auth = ([AuthMethod]) { password(client_password) }
    (server_auth_errors, err) = do_client_server_auth(t, server_config, client_config)
    if err == nil {
        t.fatal("client login with password only must fail")
    }
    if server_auth_errors.length() != 2 {
        t.fatalf("unexpected number of server auth errors: %v, errors: %+v", server_auth_errors.length(), server_auth_errors)
    }
    if server_auth_errors[1] != err_wrong_sequence {
        t.fatal("server not returned wrong sequence")
    }
    client_config.auth = ([AuthMethod]) { public_keys(test_signers["rsa"]) }
    (server_auth_errors, err) = do_client_server_auth(t, server_config, client_config)
    if err == nil {
        t.fatal("client login with public key only must fail")
    }
    if server_auth_errors.length() != 2 {
        t.fatalf("unexpected number of server auth errors: %v, errors: %+v", server_auth_errors.length(), server_auth_errors)
    }
    {
        let (_, ok_3) = try_as<&PartialSuccessError>(server_auth_errors[1])
        if not ok_3 {
            t.fatal("server not returned partial success")
        }
    }
    client_config.auth = ([AuthMethod]) { public_keys(test_signers["rsa"]), password("WRONG") }
    (server_auth_errors, err) = do_client_server_auth(t, server_config, client_config)
    if err == nil {
        t.fatal("client login with wrong password after public key must fail")
    }
    if server_auth_errors.length() != 3 {
        t.fatalf("unexpected number of server auth errors: %v, errors: %+v", server_auth_errors.length(), server_auth_errors)
    }
    {
        let (_, ok_4) = try_as<&PartialSuccessError>(server_auth_errors[1])
        if not ok_4 {
            t.fatal("server not returned partial success")
        }
    }
    if server_auth_errors[2] != err_pwd_auth_failed {
        t.fatal("server not returned password authentication failed")
    }
    client_config.auth = ([AuthMethod]) { public_keys(test_signers["rsa"]), public_keys(test_signers["rsa"]), password(client_password) }
    (server_auth_errors, err) = do_client_server_auth(t, server_config, client_config)
    if err != nil {
        t.fatalf("client login error: %s", err)
    }
    if server_auth_errors.length() != 3 {
        t.fatalf("unexpected number of server auth errors: %v, errors: %+v", server_auth_errors.length(), server_auth_errors)
    }
    {
        let (_, ok_5) = try_as<&PartialSuccessError>(server_auth_errors[1])
        if not ok_5 {
            t.fatal("server not returned partial success")
        }
    }
    client_config = &ClientConfig { user: username, auth: ([AuthMethod]) { public_keys(test_signers["rsa"]), password(client_password) }, host_key_callback: insecure_ignore_host_key() }
    (_, err) = do_client_server_auth(t, server_config, client_config)
    if err != nil {
        t.fatalf("unrestricted client login error: %s", err)
    }
    client_config = &ClientConfig { user: username, auth: ([AuthMethod]) { public_keys(test_signers["rsa"]) }, host_key_callback: insecure_ignore_host_key() }
    (_, err) = do_client_server_auth(t, server_config, client_config)
    if err != nil {
        t.fatalf("unrestricted client login error: %s", err)
    }
    client_config = &ClientConfig { user: username, auth: ([AuthMethod]) { password(client_password) }, host_key_callback: insecure_ignore_host_key() }
    (_, err) = do_client_server_auth(t, server_config, client_config)
    if err != nil {
        t.fatalf("unrestricted client login error: %s", err)
    }
}

export function test_dynamic_auth_callbacks(t: &testing::T) {
    let user1 = "user1"
    let user2 = "user2"
    let err_invalid_credentials = errors::new("invalid credentials")
    let server_config = &ServerConfig { no_client_auth: true, no_client_auth_callback: function(conn: ConnMetadata) -> (&Permissions, Error) {
        when conn.user() is {
            user1 => {
                return (nil, &PartialSuccessError { next: ServerAuthCallbacks { password_callback: function(conn_1: ConnMetadata, password_1: [byte]) -> (&Permissions, Error) {
                    if (conn_1.user() == user1) and ((password_1 as string) == client_password) {
                        return (nil, nil)
                    }
                    return (nil, err_invalid_credentials)
                } } })
            }
            user2 => {
                return (nil, &PartialSuccessError { next: ServerAuthCallbacks { public_key_callback: function(conn_2: ConnMetadata, key: PublicKey) -> (&Permissions, Error) {
                    if bytes::equal(key.marshal(), test_public_keys["rsa"].marshal()) {
                        if conn_2.user() == user2 {
                            return (nil, nil)
                        }
                    }
                    return (nil, err_invalid_credentials)
                } } })
            }
            _ => {
                return (nil, err_invalid_credentials)
            }
        }
    } }
    let mutable client_config = &ClientConfig { user: user1, auth: ([AuthMethod]) { password(client_password) }, host_key_callback: insecure_ignore_host_key() }
    let (mutable server_auth_errors, mutable err) = do_client_server_auth(t, server_config, client_config)
    if err != nil {
        t.fatalf("client login error: %s", err)
    }
    if server_auth_errors.length() != 2 {
        t.fatalf("unexpected number of server auth errors: %v, errors: %+v", server_auth_errors.length(), server_auth_errors)
    }
    {
        let (_, ok) = try_as<&PartialSuccessError>(server_auth_errors[0])
        if not ok {
            t.fatal("server not returned partial success")
        }
    }
    client_config = &ClientConfig { user: user2, auth: ([AuthMethod]) { public_keys(test_signers["rsa"]) }, host_key_callback: insecure_ignore_host_key() }
    (server_auth_errors, err) = do_client_server_auth(t, server_config, client_config)
    if err != nil {
        t.fatalf("client login error: %s", err)
    }
    if server_auth_errors.length() != 2 {
        t.fatalf("unexpected number of server auth errors: %v, errors: %+v", server_auth_errors.length(), server_auth_errors)
    }
    {
        let (_, ok_1) = try_as<&PartialSuccessError>(server_auth_errors[0])
        if not ok_1 {
            t.fatal("server not returned partial success")
        }
    }
    client_config = &ClientConfig { user: user1, auth: ([AuthMethod]) { public_keys(test_signers["rsa"]) }, host_key_callback: insecure_ignore_host_key() }
    (server_auth_errors, err) = do_client_server_auth(t, server_config, client_config)
    if err == nil {
        t.fatal("user1 login with public key must fail")
    }
    if not strings::contains(err.error(), "no supported methods remain") {
        t.errorf("got %v, expected 'no supported methods remain'", err)
    }
    if server_auth_errors.length() != 1 {
        t.fatalf("unexpected number of server auth errors: %v, errors: %+v", server_auth_errors.length(), server_auth_errors)
    }
    {
        let (_, ok_2) = try_as<&PartialSuccessError>(server_auth_errors[0])
        if not ok_2 {
            t.fatal("server not returned partial success")
        }
    }
    client_config = &ClientConfig { user: user2, auth: ([AuthMethod]) { password(client_password) }, host_key_callback: insecure_ignore_host_key() }
    (server_auth_errors, err) = do_client_server_auth(t, server_config, client_config)
    if err == nil {
        t.fatal("user2 login with password must fail")
    }
    if not strings::contains(err.error(), "no supported methods remain") {
        t.errorf("got %v, expected 'no supported methods remain'", err)
    }
    if server_auth_errors.length() != 1 {
        t.fatalf("unexpected number of server auth errors: %v, errors: %+v", server_auth_errors.length(), server_auth_errors)
    }
    {
        let (_, ok_3) = try_as<&PartialSuccessError>(server_auth_errors[0])
        if not ok_3 {
            t.fatal("server not returned partial success")
        }
    }
}
