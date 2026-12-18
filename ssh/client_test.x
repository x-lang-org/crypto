// Copyright 2014 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import bytes
import crypto.rand
import errors
import fmt
import net
import slices
import strings
import testing

export function test_client_version(t: &testing::T) {
    for tt in ([struct { name: string, version: string, multi_line: string, want_err: boolean }]) { struct { name: string, version: string, multi_line: string, want_err: boolean } { name: "default version", version: PACKAGE_VERSION }, struct { name: string, version: string, multi_line: string, want_err: boolean } { name: "custom version", version: "SSH-2.0-CustomClientVersionString" }, struct { name: string, version: string, multi_line: string, want_err: boolean } { name: "good multi line version", version: PACKAGE_VERSION, multi_line: strings::repeat("ignored\r\n", 20) }, struct { name: string, version: string, multi_line: string, want_err: boolean } { name: "bad multi line version", version: PACKAGE_VERSION, multi_line: "bad multi line version", want_err: true }, struct { name: string, version: string, multi_line: string, want_err: boolean } { name: "long multi line version", version: PACKAGE_VERSION, multi_line: strings::repeat("long multi line version\r\n", 50)[..<256], want_err: true } } {
        t.run(tt.name, function(t_1: &testing::T) {
            let (c1, c2, mutable err) = net_pipe()
            if err != nil {
                t_1.fatalf("netPipe: %v", err)
            }
            defer c1.close()
            defer c2.close()
            concurrently { function() {
                if tt.multi_line != "" {
                    c1.write((tt.multi_line as [byte]))
                }
                new_client_conn(c1, "", &ClientConfig { client_version: tt.version, host_key_callback: insecure_ignore_host_key() })
                c1.close()
            }() }
            let conf = &ServerConfig { no_client_auth: true }
            conf.add_host_key(test_signers["rsa"])
            let (conn, _, _, _tmp) = new_server_conn(c2, conf)
            err = _tmp
            if err == nil == tt.want_err {
                t_1.fatalf("got err %v; wantErr %t", err, tt.want_err)
            }
            if tt.want_err {
                return
            }
            {
                let got = (conn.client_version() as string)
                if got != tt.version {
                    t_1.fatalf("got %q; want %q", got, tt.version)
                }
            }
        })
    }
}

export function test_host_key_check(t: &testing::T) {
    for tt in ([struct { name: string, want_error: string, key: PublicKey }]) { struct { name: string, want_error: string, key: PublicKey } { name: "no callback", want_error: "must specify HostKeyCallback", key: nil }, struct { name: string, want_error: string, key: PublicKey } { name: "correct key", want_error: "", key: test_signers["rsa"].public_key() }, struct { name: string, want_error: string, key: PublicKey } { name: "mismatch", want_error: "mismatch", key: test_signers["ecdsa"].public_key() } } {
        let (c1, c2, mutable err) = net_pipe()
        if err != nil {
            t.fatalf("netPipe: %v", err)
        }
        defer c1.close()
        defer c2.close()
        let server_conf = &ServerConfig { no_client_auth: true }
        server_conf.add_host_key(test_signers["rsa"])
        concurrently { new_server_conn(c1, server_conf) }
        let mutable client_conf = ClientConfig { user: "user" }
        if tt.key != nil {
            client_conf.host_key_callback = fixed_host_key(tt.key)
        }
        (_, _, _, err) = new_client_conn(c2, "", &client_conf)
        if err != nil {
            if (tt.want_error == "") or not strings::contains(err.error(), tt.want_error) {
                t.errorf("%s: got error %q, missing %q", tt.name, err.error(), tt.want_error)
            }
        } else if tt.want_error != "" {
            t.errorf("%s: succeeded, but want error string %q", tt.name, tt.want_error)
        }
    }
}

export function test_verify_host_key_signature(t: &testing::T) {
    for tt in ([struct { key: string, sign_algo: string, verify_algo: string, want_error: string }]) { struct { key: string, sign_algo: string, verify_algo: string, want_error: string } { key: "rsa", sign_algo: KEY_ALGO_RSA, verify_algo: KEY_ALGO_RSA, want_error: "" }, struct { key: string, sign_algo: string, verify_algo: string, want_error: string } { key: "rsa", sign_algo: KEY_ALGO_RSASHA256, verify_algo: KEY_ALGO_RSASHA256, want_error: "" }, struct { key: string, sign_algo: string, verify_algo: string, want_error: string } { key: "rsa", sign_algo: KEY_ALGO_RSA, verify_algo: KEY_ALGO_RSASHA512, want_error: "ssh: invalid signature algorithm \"ssh-rsa\", expected \"rsa-sha2-512\"" }, struct { key: string, sign_algo: string, verify_algo: string, want_error: string } { key: "rsa", sign_algo: KEY_ALGO_RSASHA256, verify_algo: CERT_ALGO_RSASHA256V01, want_error: "ssh: invalid host key type \"ssh-rsa\", expected \"ssh-rsa-cert-v01@openssh.com\"" }, struct { key: string, sign_algo: string, verify_algo: string, want_error: string } { key: "ed25519", sign_algo: KEY_ALGO_ED25519, verify_algo: KEY_ALGO_ED25519, want_error: "" }, struct { key: string, sign_algo: string, verify_algo: string, want_error: string } { key: "ed25519", sign_algo: KEY_ALGO_ED25519, verify_algo: CERT_ALGO_ED25519V01, want_error: "ssh: invalid host key type \"ssh-ed25519\", expected \"ssh-ed25519-cert-v01@openssh.com\"" }, struct { key: string, sign_algo: string, verify_algo: string, want_error: string } { key: "cert", sign_algo: KEY_ALGO_ECDSA256, verify_algo: CERT_ALGO_ECDSA256V01, want_error: "" }, struct { key: string, sign_algo: string, verify_algo: string, want_error: string } { key: "cert", sign_algo: KEY_ALGO_ECDSA256, verify_algo: KEY_ALGO_ECDSA256, want_error: "ssh: invalid host key type \"ecdsa-sha2-nistp256-cert-v01@openssh.com\", expected \"ecdsa-sha2-nistp256\"" } } {
        let key = test_signers[tt.key].public_key()
        let (s, ok) = try_as<AlgorithmSigner>(test_signers[tt.key])
        if not ok {
            t.fatalf("needed an AlgorithmSigner")
        }
        let (sig, mutable err) = s.sign_with_algorithm(rand::reader, ("test" as [byte]), tt.sign_algo)
        if err != nil {
            t.fatalf("couldn't sign: %q", err)
        }
        let b = bytes::Buffer {}
        write_string(&b, (sig.format as [byte]))
        write_string(&b, sig.blob)
        let result = KexResult { signature: b.bytes(), h: ("test" as [byte]) }
        err = verify_host_key_signature(key, tt.verify_algo, &result)
        if err != nil {
            if (tt.want_error == "") or not strings::contains(err.error(), tt.want_error) {
                t.errorf("got error %q, expecting %q", err.error(), tt.want_error)
            }
        } else if tt.want_error != "" {
            t.errorf("succeeded, but want error string %q", tt.want_error)
        }
    }
}

export function test_banner_callback(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let server_conf = &ServerConfig { password_callback: function(conn: ConnMetadata, password_1: [byte]) -> (&Permissions, Error) {
        return (&Permissions {}, nil)
    }, banner_callback: function(conn_1: ConnMetadata) -> string {
        return "Hello World"
    } }
    server_conf.add_host_key(test_signers["rsa"])
    concurrently { new_server_conn(c1, server_conf) }
    let mutable received_banner: string = ""
    let mutable banner_count: integer = 0
    let client_conf = ClientConfig { auth: ([AuthMethod]) { password("123") }, user: "user", host_key_callback: insecure_ignore_host_key(), banner_callback: function(message: string) -> Error {
        banner_count += 1
        received_banner = message
        return nil
    } }
    (_, _, _, err) = new_client_conn(c2, "", &client_conf)
    if err != nil {
        t.fatal(err)
    }
    if banner_count != 1 {
        t.errorf("got %d banners; want 1", banner_count)
    }
    let expected = "Hello World"
    if received_banner != expected {
        t.fatalf("got %s; want %s", received_banner, expected)
    }
}

export function test_banner_malformed(t: &testing::T) {
    let banner = marshal(&UserAuthBannerMsg { message: "Hello World" })
    let no_language = banner[..<banner.length() - 4]
    let trailing_data = slices::clip(banner).extend("extra")
    for tt in ([struct { name: string, packet: [byte], want_err: boolean }]) { struct { name: string, packet: [byte], want_err: boolean } { name: "trailing data", packet: trailing_data, want_err: false }, struct { name: string, packet: [byte], want_err: boolean } { name: "missing language tag", packet: no_language, want_err: true } } {
        t.run(tt.name, function(t_1: &testing::T) {
            let (c1, c2, mutable err) = net_pipe()
            if err != nil {
                t_1.fatalf("netPipe: %v", err)
            }
            defer c1.close()
            defer c2.close()
            let server_conf = &ServerConfig { password_callback: function(conn: ConnMetadata, password_1: [byte]) -> (&Permissions, Error) {
                {
                    let err_1 = assert_as<&Connection>(conn).transport.write_packet(tt.packet)
                    if err_1 != nil {
                        return (nil, err_1)
                    }
                }
                return (&Permissions {}, nil)
            } }
            server_conf.add_host_key(test_signers["rsa"])
            concurrently { new_server_conn(c1, server_conf) }
            let mutable received_banner: string = ""
            let client_conf = ClientConfig { auth: ([AuthMethod]) { password("123") }, user: "user", host_key_callback: insecure_ignore_host_key(), banner_callback: function(message: string) -> Error {
                received_banner = message
                return nil
            } }
            (_, _, _, err) = new_client_conn(c2, "", &client_conf)
            if tt.want_err {
                if err == nil {
                    t_1.fatal("handshake succeeded, want error")
                }
                return
            }
            if err != nil {
                t_1.fatal(err)
            }
            {
                let want = "Hello World"
                if received_banner != want {
                    t_1.errorf("got banner %q; want %q", received_banner, want)
                }
            }
        })
    }
}

export function test_escape_banner(t: &testing::T) {
    for tt in ([struct { in: string, want: string }]) { struct { in: string, want: string } { in: "Welcome\r\n\tline\n", want: "Welcome\r\n\tline\n" }, struct { in: string, want: string } { in: "back\\slash", want: "back\\slash" }, struct { in: string, want: string } { in: "\x1b[31mred\x1b[0m", want: "\ufffd[31mred\ufffd[0m" }, struct { in: string, want: string } { in: "\x1b]0;title\x07", want: "\ufffd]0;title\ufffd" }, struct { in: string, want: string } { in: "nul\x00", want: "nul\ufffd" }, struct { in: string, want: string } { in: "a\x7fb", want: "a\ufffdb" }, struct { in: string, want: string } { in: "\u009b", want: "\ufffd" }, struct { in: string, want: string } { in: "\u2028", want: "\ufffd" }, struct { in: string, want: string } { in: "\u0378", want: "\ufffd" }, struct { in: string, want: string } { in: "\xff", want: "\ufffd" }, struct { in: string, want: string } { in: "\xe2\x82", want: "\ufffd\ufffd" }, struct { in: string, want: string } { in: "\xed\xa0\x80", want: "\ufffd\ufffd\ufffd" }, struct { in: string, want: string } { in: "\ufffd", want: "\ufffd" }, struct { in: string, want: string } { in: "héllo 你好\u3000", want: "héllo 你好\u3000" }, struct { in: string, want: string } { in: "\u202e", want: "\u202e" }, struct { in: string, want: string } { in: "", want: "" } } {
        {
            let got = escape_banner(tt.in)
            if got != tt.want {
                t.errorf("escapeBanner(%q) = %q, want %q", tt.in, got, tt.want)
            }
        }
    }
}

export function test_new_client_conn(t: &testing::T) {
    let err_host_key_mismatch = errors::new("host key mismatch")
    for tt in ([struct { name: string, user: string, simulate_host_key_mismatch: HostKeyCallback }]) { struct { name: string, user: string, simulate_host_key_mismatch: HostKeyCallback } { name: "good user field for ConnMetadata", user: "testuser" }, struct { name: string, user: string, simulate_host_key_mismatch: HostKeyCallback } { name: "empty user field for ConnMetadata", user: "" }, struct { name: string, user: string, simulate_host_key_mismatch: HostKeyCallback } { name: "host key mismatch", user: "testuser", simulate_host_key_mismatch: function(hostname: string, remote: net::Addr, key: PublicKey) -> Error {
        return fmt::errorf("%w: %s", err_host_key_mismatch, bytes::trim_space(marshal_authorized_key(key)))
    } } } {
        t.run(tt.name, function(t_1: &testing::T) {
            let (c1, c2, mutable err) = net_pipe()
            if err != nil {
                t_1.fatalf("netPipe: %v", err)
            }
            defer c1.close()
            defer c2.close()
            let server_conf = &ServerConfig { password_callback: function(conn: ConnMetadata, password_1: [byte]) -> (&Permissions, Error) {
                return (&Permissions {}, nil)
            } }
            server_conf.add_host_key(test_signers["rsa"])
            concurrently { new_server_conn(c1, server_conf) }
            let mutable client_conf = &ClientConfig { user: tt.user, auth: ([AuthMethod]) { password("testpw") }, host_key_callback: insecure_ignore_host_key() }
            if tt.simulate_host_key_mismatch != nil {
                client_conf.host_key_callback = tt.simulate_host_key_mismatch
            }
            let (client_conn, _, _, _tmp) = new_client_conn(c2, "", client_conf)
            err = _tmp
            if err != nil {
                if (tt.simulate_host_key_mismatch != nil) and errors::is(err, err_host_key_mismatch) {
                    return
                }
                t_1.fatal(err)
            }
            {
                let user_got = client_conn.user()
                if user_got != tt.user {
                    t_1.errorf("got user %q; want user %q", user_got, tt.user)
                }
            }
        })
    }
}

export function test_unsupported_algorithm(t: &testing::T) {
    for tt in ([struct { name: string, config: Config, want_error: string }]) { struct { name: string, config: Config, want_error: string } { name: "unsupported KEX", config: Config { key_exchanges: ([string]) { "unsupported" } }, want_error: "no common algorithm" }, struct { name: string, config: Config, want_error: string } { name: "unsupported and supported KEXs", config: Config { key_exchanges: ([string]) { "unsupported", KEY_EXCHANGE_CURVE25519 } }, want_error: "" }, struct { name: string, config: Config, want_error: string } { name: "unsupported cipher", config: Config { ciphers: ([string]) { "unsupported" } }, want_error: "no common algorithm" }, struct { name: string, config: Config, want_error: string } { name: "unsupported and supported ciphers", config: Config { ciphers: ([string]) { "unsupported", CIPHER_CHA_CHA20_POLY1305 } }, want_error: "" }, struct { name: string, config: Config, want_error: string } { name: "unsupported MAC", config: Config { ma_cs: ([string]) { "unsupported" }, ciphers: ([string]) { CIPHER_AES256_CTR } }, want_error: "no common algorithm" }, struct { name: string, config: Config, want_error: string } { name: "unsupported and supported MACs", config: Config { ma_cs: ([string]) { "unsupported", HMACSHA256_ETM }, ciphers: ([string]) { CIPHER_AES256_CTR } }, want_error: "" } } {
        t.run(tt.name, function(t_1: &testing::T) {
            let (c1, c2, mutable err) = net_pipe()
            if err != nil {
                t_1.fatalf("netPipe: %v", err)
            }
            defer c1.close()
            defer c2.close()
            let server_conf = &ServerConfig { Config: tt.config, password_callback: function(conn: ConnMetadata, password_1: [byte]) -> (&Permissions, Error) {
                return (&Permissions {}, nil)
            } }
            server_conf.add_host_key(test_signers["rsa"])
            concurrently { new_server_conn(c1, server_conf) }
            let client_conf = &ClientConfig { user: "testuser", Config: tt.config, auth: ([AuthMethod]) { password("testpw") }, host_key_callback: insecure_ignore_host_key() }
            (_, _, _, err) = new_client_conn(c2, "", client_conf)
            if err != nil {
                if (tt.want_error == "") or not strings::contains(err.error(), tt.want_error) {
                    t_1.errorf("%s: got error %q, missing %q", tt.name, err.error(), tt.want_error)
                }
            } else if tt.want_error != "" {
                t_1.errorf("%s: succeeded, but want error string %q", tt.name, tt.want_error)
            }
        })
    }
}

export function test_cbc_ciphers(t: &testing::T) {
    for tt in ([struct { name: string, config: Config }]) { struct { name: string, config: Config } { name: "AES-CBC", config: Config { ciphers: ([string]) { INSECURE_CIPHER_AES128_CBC }, ma_cs: ([string]) { HMACSHA256 } } }, struct { name: string, config: Config } { name: "AES-CBC-ETM", config: Config { ciphers: ([string]) { INSECURE_CIPHER_AES128_CBC }, ma_cs: ([string]) { HMACSHA512_ETM } } }, struct { name: string, config: Config } { name: "3DES-CBC", config: Config { ciphers: ([string]) { INSECURE_CIPHER_TRIPLE_DESCBC }, ma_cs: ([string]) { HMACSHA1 } } }, struct { name: string, config: Config } { name: "3DES-CBC-ETM", config: Config { ciphers: ([string]) { INSECURE_CIPHER_TRIPLE_DESCBC }, ma_cs: ([string]) { HMACSHA256_ETM } } } } {
        t.run(tt.name, function(t_1: &testing::T) {
            let (c1, c2, err) = net_pipe()
            if err != nil {
                t_1.fatalf("netPipe: %v", err)
            }
            defer c1.close()
            defer c2.close()
            let server_conf = &ServerConfig { Config: tt.config, password_callback: function(conn: ConnMetadata, password_1: [byte]) -> (&Permissions, Error) {
                return (&Permissions {}, nil)
            } }
            server_conf.add_host_key(test_signers["rsa"])
            concurrently { new_server_conn(c1, server_conf) }
            let client_conf = &ClientConfig { user: "testuser", Config: tt.config, auth: ([AuthMethod]) { password("testpw") }, host_key_callback: insecure_ignore_host_key() }
            {
                let (_, _, _, err_1) = new_client_conn(c2, "", client_conf)
                if err_1 != nil {
                    t_1.errorf("unexpected error %v", err_1)
                }
            }
        })
    }
}
