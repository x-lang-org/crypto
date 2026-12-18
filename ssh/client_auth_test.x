// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import bytes
import crypto.rand
import crypto.rsa
import errors
import fmt
import io
import log
import math.big
import net
import os
import runtime
import slices
import strings
import testing

type KeyboardInteractive = {string: string}

export function (cr: KeyboardInteractive).challenge(user: string, instruction: string, questions: [string], echos: [boolean]) -> ([string], Error) {
    let mutable answers: [string] = nil
    for q in questions {
        answers = answers.appending(cr[q])
    }
    return (answers, nil)
}

// reused internally by tests
let client_password = "tiger"

// tryAuth runs a handshake with a given config against an SSH server
// with config serverConfig. Returns both client and server side errors.
function try_auth(t: &testing::T, config: &ClientConfig) -> Error {
    let (err, _) = try_auth_both_sides(t, config, nil)
    return err
}

// tryAuthWithGSSAPIWithMICConfig runs a handshake with a given config against an SSH server
// with a given GSSAPIWithMICConfig and config serverConfig. Returns both client and server side errors.
function try_auth_with_gssapi_with_mic_config(t: &testing::T, client_config: &ClientConfig, gss_api_with_mic_config: &GSSAPIWithMICConfig) -> Error {
    let (err, _) = try_auth_both_sides(t, client_config, gss_api_with_mic_config)
    return err
}

// tryAuthBothSides runs the handshake and returns the resulting errors from both sides of the connection.
function try_auth_both_sides(t: &testing::T, config: &ClientConfig, gss_api_with_mic_config: &GSSAPIWithMICConfig) -> (Error, [Error]) {
    let mutable client_error: Error = nil
    let mutable server_auth_errors: [Error] = nil
    function() {
        let (c1, c2, mutable err) = net_pipe()
        if err != nil {
            t.fatalf("netPipe: %v", err)
        }
        defer c1.close()
        defer c2.close()
        let cert_checker = CertChecker { is_user_authority: function(k: PublicKey) -> boolean {
            return bytes::equal(k.marshal(), test_public_keys["ecdsa"].marshal())
        }, user_key_fallback: function(conn: ConnMetadata, key: PublicKey) -> (&Permissions, Error) {
            if (conn.user() == "testuser") and bytes::equal(key.marshal(), test_public_keys["rsa"].marshal()) {
                return (nil, nil)
            }
            return (nil, fmt::errorf("pubkey for %q not acceptable", conn.user()))
        }, is_revoked: function(c: &Certificate) -> boolean {
            return c.serial == 666
        } }
        let mutable server_config = &ServerConfig { password_callback: function(conn_1: ConnMetadata, pass: [byte]) -> (&Permissions, Error) {
            if (conn_1.user() == "testuser") and ((pass as string) == client_password) {
                return (nil, nil)
            }
            return (nil, errors::new("password auth failed"))
        }, public_key_callback: cert_checker.authenticate, keyboard_interactive_callback: function(conn_2: ConnMetadata, challenge: KeyboardInteractiveChallenge) -> (&Permissions, Error) {
            let (ans, err_1) = challenge("user", "instruction", ([string]) { "question1", "question2" }, ([boolean]) { true, true })
            if err_1 != nil {
                return (nil, err_1)
            }
            let ok = (conn_2.user() == "testuser") and (ans[0] == "answer1") and (ans[1] == "answer2")
            if ok {
                challenge("user", "motd", nil, nil)
                return (nil, nil)
            }
            return (nil, errors::new("keyboard-interactive failed"))
        }, gssapi_with_mic_config: gss_api_with_mic_config }
        server_config.add_host_key(test_signers["rsa"])
        server_config.auth_log_callback = function(conn_3: ConnMetadata, method: string, err_2: Error) {
            server_auth_errors = server_auth_errors.appending(err_2)
        }
        concurrently { new_server(c1, server_config) }
        (_, _, _, err) = new_client_conn(c2, "", config)
        (client_error, server_auth_errors) = (err, server_auth_errors)
        return
    }()
    return (client_error, server_auth_errors)
}

struct LoggingAlgorithmSigner {
    used: [string],
    export AlgorithmSigner,
}

export function (mutable l: &LoggingAlgorithmSigner).sign(rand_1: io::Reader, data: [byte]) -> (&Signature, Error) {
    l.used = l.used.appending("[Sign]")
    return l.AlgorithmSigner.sign(rand_1, data)
}

export function (mutable l: &LoggingAlgorithmSigner).sign_with_algorithm(rand_1: io::Reader, data: [byte], algorithm: string) -> (&Signature, Error) {
    l.used = l.used.appending(algorithm)
    return l.AlgorithmSigner.sign_with_algorithm(rand_1, data, algorithm)
}

export function test_client_auth_public_key(t: &testing::T) {
    let signer = &LoggingAlgorithmSigner { AlgorithmSigner: assert_as<AlgorithmSigner>(test_signers["rsa"]) }
    let config = &ClientConfig { user: "testuser", auth: ([AuthMethod]) { public_keys(signer) }, host_key_callback: insecure_ignore_host_key() }
    {
        let err = try_auth(t, config)
        if err != nil {
            t.fatalf("unable to dial remote side: %s", err)
        }
    }
    if (signer.used.length() != 1) or (signer.used[0] != KEY_ALGO_RSASHA256) {
        t.errorf("unexpected Sign/SignWithAlgorithm calls: %q", signer.used)
    }
}

// TestClientAuthNoSHA2 tests a ssh-rsa Signer that doesn't implement AlgorithmSigner.
export function test_client_auth_no_sha2(t: &testing::T) {
    let config = &ClientConfig { user: "testuser", auth: ([AuthMethod]) { public_keys(&LegacyRSASigner { Signer: test_signers["rsa"] }) }, host_key_callback: insecure_ignore_host_key() }
    {
        let err = try_auth(t, config)
        if err != nil {
            t.fatalf("unable to dial remote side: %s", err)
        }
    }
}

// TestClientAuthThirdKey checks that the third configured can succeed. If we
// were to do three attempts for each key (rsa-sha2-256, rsa-sha2-512, ssh-rsa),
// we'd hit the six maximum attempts before reaching it.
export function test_client_auth_third_key(t: &testing::T) {
    let config = &ClientConfig { user: "testuser", auth: ([AuthMethod]) { public_keys(test_signers["rsa-openssh-format"], test_signers["rsa-openssh-format"], test_signers["rsa"]) }, host_key_callback: insecure_ignore_host_key() }
    {
        let err = try_auth(t, config)
        if err != nil {
            t.fatalf("unable to dial remote side: %s", err)
        }
    }
}

// invalidRSASigner offers an RSA public key the server cannot parse: its public
// exponent is even, which parseRSA rejects regardless of any key size limit.
// The key is intentionally invalid for a structural reason rather than for its
// size, so the test stays meaningful even if the accepted modulus size changes.
// Its Sign method is never reached, because the key is rejected during the
// initial public key query.
struct InvalidRSASigner {
}

export function (self_recv: InvalidRSASigner).public_key() -> PublicKey {
    let n = (&big::Int {}).lsh(big::new_int(1), 2048)
    let (pub, err) = new_public_key(&rsa::PublicKey { n: n, e: 2 })
    if err != nil {
        panic(err)
    }
    return pub
}

export function (self_recv: InvalidRSASigner).sign(rand_1: io::Reader, data: [byte]) -> (&Signature, Error) {
    return (nil, errors::new("ssh: invalid test key must not be used to sign"))
}

export function test_client_auth_invalid_public_key(t: &testing::T) {
    let config = &ClientConfig { user: "testuser", auth: ([AuthMethod]) { public_keys(InvalidRSASigner {}, test_signers["rsa"]) }, host_key_callback: insecure_ignore_host_key() }
    {
        let err = try_auth(t, config)
        if err != nil {
            t.fatalf("client auth failed but should have fallen back to a valid key: %s", err)
        }
    }
}

// partialSuccessPublicKeyAndKbdInteractiveServer returns a server config
// where the rsa key gets partial success and the server offers both publickey
// and keyboard-interactive as next methods. The VerifiedPublicKeyCallback
// tracks state so that the same key only triggers partial success once,
// avoiding an impossible auth loop.
function partial_success_public_key_and_kbd_interactive_server() -> &ServerConfig {
    let mutable rsa_done = false
    let server_conf = &ServerConfig { public_key_callback: function(conn: ConnMetadata, key: PublicKey) -> (&Permissions, Error) {
        if bytes::equal(key.marshal(), test_public_keys["rsa"].marshal()) {
            return (nil, nil)
        }
        return (nil, errors::new("invalid credentials"))
    }, verified_public_key_callback: function(conn_1: ConnMetadata, key_1: PublicKey, permissions: &Permissions, signature_algorithm: string) -> (&Permissions, Error) {
        if not rsa_done and bytes::equal(key_1.marshal(), test_public_keys["rsa"].marshal()) {
            rsa_done = true
            return (nil, &PartialSuccessError { next: ServerAuthCallbacks { public_key_callback: function(conn_2: ConnMetadata, key_2: PublicKey) -> (&Permissions, Error) {
                if bytes::equal(key_2.marshal(), test_public_keys["rsa"].marshal()) {
                    return (nil, nil)
                }
                return (nil, errors::new("invalid credentials"))
            }, keyboard_interactive_callback: function(conn_3: ConnMetadata, client: KeyboardInteractiveChallenge) -> (&Permissions, Error) {
                let (answers, err) = client("", "", ([string]) { "token: " }, ([boolean]) { true })
                if err != nil {
                    return (nil, err)
                }
                if (answers.length() == 1) and (answers[0] == "correct-token") {
                    return (nil, nil)
                }
                return (nil, errors::new("invalid token"))
            } } })
        }
        return (nil, errors::new("invalid credentials"))
    } }
    server_conf.add_host_key(test_signers["rsa"])
    return server_conf
}

// partialSuccessMultiKeyServer returns a server config that requires two
// public keys in sequence: the first key (rsa) triggers partial success
// requiring a second key (ecdsa) to complete authentication.
function partial_success_multi_key_server() -> &ServerConfig {
    let mutable first_key_done = false
    let server_conf = &ServerConfig { public_key_callback: function(conn: ConnMetadata, key: PublicKey) -> (&Permissions, Error) {
        if bytes::equal(key.marshal(), test_public_keys["rsa"].marshal()) {
            return (nil, nil)
        }
        if bytes::equal(key.marshal(), test_public_keys["ecdsa"].marshal()) {
            return (nil, nil)
        }
        return (nil, errors::new("invalid credentials"))
    }, verified_public_key_callback: function(conn_1: ConnMetadata, key_1: PublicKey, permissions: &Permissions, signature_algorithm: string) -> (&Permissions, Error) {
        if not first_key_done and bytes::equal(key_1.marshal(), test_public_keys["rsa"].marshal()) {
            first_key_done = true
            return (nil, &PartialSuccessError { next: ServerAuthCallbacks { public_key_callback: function(conn_2: ConnMetadata, key_2: PublicKey) -> (&Permissions, Error) {
                if bytes::equal(key_2.marshal(), test_public_keys["ecdsa"].marshal()) {
                    return (nil, nil)
                }
                return (nil, errors::new("invalid credentials"))
            } } })
        }
        if first_key_done and bytes::equal(key_1.marshal(), test_public_keys["ecdsa"].marshal()) {
            return (nil, nil)
        }
        return (nil, errors::new("invalid credentials"))
    } }
    server_conf.add_host_key(test_signers["rsa"])
    return server_conf
}

export function test_static_multi_key_partial_success(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let client_conf = &ClientConfig { user: "user", auth: ([AuthMethod]) { public_keys(test_signers["rsa"], test_signers["ecdsa"]) }, host_key_callback: insecure_ignore_host_key() }
    concurrently { new_server_conn(c1, partial_success_multi_key_server()) }
    (_, _, _, err) = new_client_conn(c2, "", client_conf)
    if err != nil {
        t.fatalf("client login error: %s", err)
    }
}

export function test_static_partial_success(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let client_conf = &ClientConfig { user: "user", auth: ([AuthMethod]) { public_keys(test_signers["rsa"]), keyboard_interactive(function(name: string, instruction: string, questions: [string], echos: [boolean]) -> ([string], Error) {
        return (([string]) { "correct-token" }, nil)
    }) }, host_key_callback: insecure_ignore_host_key() }
    concurrently { new_server_conn(c1, partial_success_public_key_and_kbd_interactive_server()) }
    (_, _, _, err) = new_client_conn(c2, "", client_conf)
    if err != nil {
        t.fatalf("client login error: %s", err)
    }
}

// partialSuccessKeyAThenKeyBServer returns a server config where keyA (rsa)
// gets partial success and the server offers BOTH publickey and
// keyboard-interactive. keyB (ecdsa) then completes auth successfully.
function partial_success_key_a_then_key_b_server() -> &ServerConfig {
    let mutable key_a_done = false
    let server_conf = &ServerConfig { public_key_callback: function(conn: ConnMetadata, key: PublicKey) -> (&Permissions, Error) {
        if bytes::equal(key.marshal(), test_public_keys["rsa"].marshal()) {
            return (nil, nil)
        }
        if bytes::equal(key.marshal(), test_public_keys["ecdsa"].marshal()) {
            return (nil, nil)
        }
        return (nil, errors::new("invalid credentials"))
    }, verified_public_key_callback: function(conn_1: ConnMetadata, key_1: PublicKey, permissions: &Permissions, signature_algorithm: string) -> (&Permissions, Error) {
        if not key_a_done and bytes::equal(key_1.marshal(), test_public_keys["rsa"].marshal()) {
            key_a_done = true
            return (nil, &PartialSuccessError { next: ServerAuthCallbacks { public_key_callback: function(conn_2: ConnMetadata, key_2: PublicKey) -> (&Permissions, Error) {
                if bytes::equal(key_2.marshal(), test_public_keys["ecdsa"].marshal()) {
                    return (nil, nil)
                }
                return (nil, errors::new("invalid credentials"))
            }, keyboard_interactive_callback: function(conn_3: ConnMetadata, client: KeyboardInteractiveChallenge) -> (&Permissions, Error) {
                let (answers, err) = client("", "", ([string]) { "token: " }, ([boolean]) { true })
                if err != nil {
                    return (nil, err)
                }
                if (answers.length() == 1) and (answers[0] == "correct-token") {
                    return (nil, nil)
                }
                return (nil, errors::new("invalid token"))
            } } })
        }
        if key_a_done and bytes::equal(key_1.marshal(), test_public_keys["ecdsa"].marshal()) {
            return (nil, nil)
        }
        return (nil, errors::new("invalid credentials"))
    } }
    server_conf.add_host_key(test_signers["rsa"])
    return server_conf
}

export function test_static_partial_success_key_a_then_key_b(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let client_conf = &ClientConfig { user: "user", auth: ([AuthMethod]) { public_keys(test_signers["rsa"], test_signers["ecdsa"]) }, host_key_callback: insecure_ignore_host_key() }
    concurrently { new_server_conn(c1, partial_success_key_a_then_key_b_server()) }
    (_, _, _, err) = new_client_conn(c2, "", client_conf)
    if err != nil {
        t.fatalf("client login error: %s", err)
    }
}

// partialSuccessMultiKeyThenKbdInteractiveServer returns a server config
// that strictly requires keyA (rsa) AND keyB (ecdsa) as public keys before
// allowing keyboard-interactive. After keyA, ONLY publickey is offered
// (for keyB). After keyB, ONLY keyboard-interactive is offered.
function partial_success_multi_key_then_kbd_interactive_server() -> &ServerConfig {
    let server_conf = &ServerConfig { public_key_callback: function(conn: ConnMetadata, key: PublicKey) -> (&Permissions, Error) {
        if bytes::equal(key.marshal(), test_public_keys["rsa"].marshal()) {
            return (nil, &PartialSuccessError { next: ServerAuthCallbacks { public_key_callback: function(conn_1: ConnMetadata, key_1: PublicKey) -> (&Permissions, Error) {
                if bytes::equal(key_1.marshal(), test_public_keys["ecdsa"].marshal()) {
                    return (nil, &PartialSuccessError { next: ServerAuthCallbacks { keyboard_interactive_callback: function(conn_2: ConnMetadata, client: KeyboardInteractiveChallenge) -> (&Permissions, Error) {
                        let (answers, err) = client("", "", ([string]) { "token: " }, ([boolean]) { true })
                        if err != nil {
                            return (nil, err)
                        }
                        if (answers.length() == 1) and (answers[0] == "correct-token") {
                            return (nil, nil)
                        }
                        return (nil, errors::new("invalid token"))
                    } } })
                }
                return (nil, errors::new("invalid credentials"))
            } } })
        }
        return (nil, errors::new("invalid credentials"))
    } }
    server_conf.add_host_key(test_signers["rsa"])
    return server_conf
}

export function test_static_multi_key_partial_then_kbd_interactive(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let client_conf = &ClientConfig { user: "user", auth: ([AuthMethod]) { public_keys(test_signers["rsa"], test_signers["ecdsa"]), keyboard_interactive(function(name: string, instruction: string, questions: [string], echos: [boolean]) -> ([string], Error) {
        return (([string]) { "correct-token" }, nil)
    }) }, host_key_callback: insecure_ignore_host_key() }
    concurrently { new_server_conn(c1, partial_success_multi_key_then_kbd_interactive_server()) }
    (_, _, _, err) = new_client_conn(c2, "", client_conf)
    if err != nil {
        t.fatalf("client login error: %s", err)
    }
}

export function test_auth_method_dynamic(t: &testing::T) {
    let config = &ClientConfig { user: "testuser", auth: nil, host_key_callback: insecure_ignore_host_key(), auth_callback: function(ctx: &ClientAuthContext) -> (AuthMethod, Error) {
        if ctx.metadata.session_id().length() == 0 {
            t.error("empty sessionID")
        }
        if ctx.algorithms.host_key == "" {
            t.error("empty Host Key")
        }
        if slices::contains(ctx.allowed_methods, "password") {
            return (password(client_password), nil)
        }
        return (nil, errors::new("auth callback error"))
    } }
    {
        let err = try_auth(t, config)
        if err != nil {
            t.fatalf("unable to dial remote side: %s", err)
        }
    }
}

export function test_auth_callback_error(t: &testing::T) {
    let config = &ClientConfig { user: "testuser", auth: ([AuthMethod]) { password(client_password) }, host_key_callback: insecure_ignore_host_key(), auth_callback: function(ctx: &ClientAuthContext) -> (AuthMethod, Error) {
        return (nil, errors::new("auth callback error"))
    } }
    {
        let err = try_auth(t, config)
        if err == nil {
            t.fatal("authentication unexpectedly succeeded after AuthCallback returned an error")
        }
    }
}

export function test_auth_callback_partial_success(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let client_conf = &ClientConfig { user: "user", host_key_callback: insecure_ignore_host_key(), auth_callback: function(ctx: &ClientAuthContext) -> (AuthMethod, Error) {
        if slices::contains(ctx.allowed_methods, "publickey") and not slices::contains(ctx.partial_success_methods, "publickey") {
            return (public_keys(test_signers["rsa"]), nil)
        }
        if slices::contains(ctx.partial_success_methods, "publickey") and slices::contains(ctx.allowed_methods, "keyboard-interactive") {
            return (keyboard_interactive(function(name: string, instruction: string, questions: [string], echos: [boolean]) -> ([string], Error) {
                return (([string]) { "correct-token" }, nil)
            }), nil)
        }
        return (nil, fmt::errorf("unexpected auth state: allowed=%v partial=%v", ctx.allowed_methods, ctx.partial_success_methods))
    } }
    concurrently { new_server_conn(c1, partial_success_public_key_and_kbd_interactive_server()) }
    (_, _, _, err) = new_client_conn(c2, "", client_conf)
    if err != nil {
        t.fatalf("client login error: %s", err)
    }
}

export function test_auth_callback_multi_key_partial_success(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let client_conf = &ClientConfig { user: "user", host_key_callback: insecure_ignore_host_key(), auth_callback: function(ctx: &ClientAuthContext) -> (AuthMethod, Error) {
        if slices::contains(ctx.allowed_methods, "publickey") and not slices::contains(ctx.partial_success_methods, "publickey") {
            return (public_keys(test_signers["rsa"]), nil)
        }
        if slices::contains(ctx.partial_success_methods, "publickey") and slices::contains(ctx.allowed_methods, "publickey") {
            return (public_keys(test_signers["ecdsa"]), nil)
        }
        return (nil, fmt::errorf("unexpected auth state: allowed=%v partial=%v", ctx.allowed_methods, ctx.partial_success_methods))
    } }
    concurrently { new_server_conn(c1, partial_success_multi_key_server()) }
    (_, _, _, err) = new_client_conn(c2, "", client_conf)
    if err != nil {
        t.fatalf("client login error: %s", err)
    }
}

export function test_auth_callback_multi_key_partial_then_kbd_interactive(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let client_conf = &ClientConfig { user: "user", host_key_callback: insecure_ignore_host_key(), auth_callback: function(ctx: &ClientAuthContext) -> (AuthMethod, Error) {
        let partial_count = ctx.partial_success_methods.length()
        if (partial_count == 0) and slices::contains(ctx.allowed_methods, "publickey") {
            return (public_keys(test_signers["rsa"]), nil)
        }
        if (partial_count == 1) and slices::contains(ctx.allowed_methods, "publickey") {
            return (public_keys(test_signers["ecdsa"]), nil)
        }
        if (partial_count >= 2) and slices::contains(ctx.allowed_methods, "keyboard-interactive") {
            return (keyboard_interactive(function(name: string, instruction: string, questions: [string], echos: [boolean]) -> ([string], Error) {
                return (([string]) { "correct-token" }, nil)
            }), nil)
        }
        return (nil, fmt::errorf("unexpected auth state: allowed=%v partial=%v tried=%v", ctx.allowed_methods, ctx.partial_success_methods, ctx.tried_methods))
    } }
    concurrently { new_server_conn(c1, partial_success_multi_key_then_kbd_interactive_server()) }
    (_, _, _, err) = new_client_conn(c2, "", client_conf)
    if err != nil {
        t.fatalf("client login error: %s", err)
    }
}

export function test_auth_callback_partial_success_key_a_then_key_b(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let client_conf = &ClientConfig { user: "user", host_key_callback: insecure_ignore_host_key(), auth_callback: function(ctx: &ClientAuthContext) -> (AuthMethod, Error) {
        if (ctx.partial_success_methods.length() == 0) and slices::contains(ctx.allowed_methods, "publickey") {
            return (public_keys(test_signers["rsa"]), nil)
        }
        if (ctx.partial_success_methods.length() == 1) and slices::contains(ctx.allowed_methods, "publickey") {
            return (public_keys(test_signers["ecdsa"]), nil)
        }
        return (nil, fmt::errorf("unexpected auth state: allowed=%v partial=%v", ctx.allowed_methods, ctx.partial_success_methods))
    } }
    concurrently { new_server_conn(c1, partial_success_key_a_then_key_b_server()) }
    (_, _, _, err) = new_client_conn(c2, "", client_conf)
    if err != nil {
        t.fatalf("client login error: %s", err)
    }
}

export function test_auth_callback_partial_success_with_static_auth(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let client_conf = &ClientConfig { user: "user", auth: ([AuthMethod]) { public_keys(test_signers["rsa"]) }, host_key_callback: insecure_ignore_host_key(), auth_callback: function(ctx: &ClientAuthContext) -> (AuthMethod, Error) {
        if slices::contains(ctx.partial_success_methods, "publickey") and slices::contains(ctx.allowed_methods, "keyboard-interactive") {
            return (keyboard_interactive(function(name: string, instruction: string, questions: [string], echos: [boolean]) -> ([string], Error) {
                return (([string]) { "correct-token" }, nil)
            }), nil)
        }
        return (nil, nil)
    } }
    concurrently { new_server_conn(c1, partial_success_public_key_and_kbd_interactive_server()) }
    (_, _, _, err) = new_client_conn(c2, "", client_conf)
    if err != nil {
        t.fatalf("client login error: %s", err)
    }
}

function partial_success_pub_key_forbidden_after_partial_server(max_tries: integer) -> &ServerConfig {
    let server_conf = &ServerConfig { public_key_callback: function(conn: ConnMetadata, key: PublicKey) -> (&Permissions, Error) {
        if bytes::equal(key.marshal(), test_public_keys["rsa"].marshal()) {
            return (nil, nil)
        }
        return (nil, errors::new("invalid credentials"))
    }, verified_public_key_callback: function(conn_1: ConnMetadata, key_1: PublicKey, permissions: &Permissions, signature_algorithm: string) -> (&Permissions, Error) {
        if bytes::equal(key_1.marshal(), test_public_keys["rsa"].marshal()) {
            return (nil, &PartialSuccessError { next: ServerAuthCallbacks { public_key_callback: function(conn_2: ConnMetadata, key_2: PublicKey) -> (&Permissions, Error) {
                return (nil, errors::new("legacy public key authentication is forbidden"))
            }, keyboard_interactive_callback: function(conn_3: ConnMetadata, client: KeyboardInteractiveChallenge) -> (&Permissions, Error) {
                let (answers, err) = client("", "", ([string]) { "token: " }, ([boolean]) { true })
                if err != nil {
                    return (nil, err)
                }
                if (answers.length() == 1) and (answers[0] == "correct-token") {
                    return (nil, nil)
                }
                return (nil, errors::new("invalid token"))
            } } })
        }
        return (nil, errors::new("invalid credentials"))
    }, max_auth_tries: max_tries }
    server_conf.add_host_key(test_signers["rsa"])
    return server_conf
}

export function test_auth_callback_partial_success_with_static_multi_key(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let client_conf = &ClientConfig { user: "user", auth: ([AuthMethod]) { public_keys(test_signers["rsa"], test_signers["ecdsa"], test_signers["ed25519"]) }, host_key_callback: insecure_ignore_host_key(), auth_callback: function(ctx: &ClientAuthContext) -> (AuthMethod, Error) {
        if slices::contains(ctx.partial_success_methods, "publickey") and slices::contains(ctx.allowed_methods, "keyboard-interactive") {
            return (keyboard_interactive(function(name: string, instruction: string, questions: [string], echos: [boolean]) -> ([string], Error) {
                return (([string]) { "correct-token" }, nil)
            }), nil)
        }
        return (nil, nil)
    } }
    concurrently { new_server_conn(c1, partial_success_pub_key_forbidden_after_partial_server(2)) }
    (_, _, _, err) = new_client_conn(c2, "", client_conf)
    if err != nil {
        t.fatalf("client login error: %s", err)
    }
}

export function test_auth_callback_partial_success_short_circuit(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let server_conf = partial_success_pub_key_forbidden_after_partial_server(2)
    let mutable pubkey_attempts = 0
    let client_conf = &ClientConfig { user: "user", host_key_callback: insecure_ignore_host_key(), auth_callback: function(ctx: &ClientAuthContext) -> (AuthMethod, Error) {
        if slices::contains(ctx.allowed_methods, "publickey") and not slices::contains(ctx.partial_success_methods, "publickey") {
            pubkey_attempts += 1
            return (public_keys(test_signers["rsa"], test_signers["ecdsa"], test_signers["ed25519"]), nil)
        }
        if slices::contains(ctx.partial_success_methods, "publickey") and slices::contains(ctx.allowed_methods, "keyboard-interactive") {
            return (keyboard_interactive(function(name: string, instruction: string, questions: [string], echos: [boolean]) -> ([string], Error) {
                return (([string]) { "correct-token" }, nil)
            }), nil)
        }
        return (nil, fmt::errorf("unexpected auth state: allowed=%v partial=%v tried=%v", ctx.allowed_methods, ctx.partial_success_methods, ctx.tried_methods))
    } }
    concurrently { new_server_conn(c1, server_conf) }
    (_, _, _, err) = new_client_conn(c2, "", client_conf)
    if err != nil {
        t.fatalf("client login error: %s", err)
    }
    if pubkey_attempts != 1 {
        t.errorf("expected publickey to be attempted once before short-circuit, got %d", pubkey_attempts)
    }
}

export function test_auth_callback_tried_loop_bound(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let server_conf = &ServerConfig { max_auth_tries: -1, password_callback: function(conn: ConnMetadata, pass: [byte]) -> (&Permissions, Error) {
        return (nil, errors::new("password rejected"))
    } }
    server_conf.add_host_key(test_signers["rsa"])
    let mutable invocations = 0
    let client_conf = &ClientConfig { user: "user", host_key_callback: insecure_ignore_host_key(), auth_callback: function(ctx: &ClientAuthContext) -> (AuthMethod, Error) {
        invocations += 1
        return (password("wrong"), nil)
    } }
    concurrently { new_server_conn(c1, server_conf) }
    (_, _, _, err) = new_client_conn(c2, "", client_conf)
    if err == nil {
        t.fatal("expected the client to abort after exceeding the attempts cap")
    }
    if not strings::contains(err.error(), "too many authentication attempts") {
        t.errorf("unexpected error: %v", err)
    }
    if invocations != MAX_AUTH_CLIENT_TRIED {
        t.errorf("AuthCallback invoked %d times; expected %d", invocations, MAX_AUTH_CLIENT_TRIED)
    }
}

function always_partial_pub_key_server() -> &ServerConfig {
    let mutable always_partial: (ConnMetadata, PublicKey) -> (&Permissions, Error) = nil
    always_partial = function(conn: ConnMetadata, key: PublicKey) -> (&Permissions, Error) {
        if not bytes::equal(key.marshal(), test_public_keys["rsa"].marshal()) {
            return (nil, errors::new("invalid credentials"))
        }
        return (nil, &PartialSuccessError { next: ServerAuthCallbacks { public_key_callback: always_partial } })
    }
    let server_conf = &ServerConfig { max_auth_tries: -1, public_key_callback: always_partial }
    server_conf.add_host_key(test_signers["rsa"])
    return server_conf
}

export function test_auth_callback_partial_success_loop_bound(t: &testing::T) {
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
        t.fatal("expected the client to abort after exceeding the attempts cap")
    }
    if not strings::contains(err.error(), "too many authentication attempts") {
        t.errorf("unexpected error: %v", err)
    }
    if invocations != MAX_AUTH_CLIENT_TRIED {
        t.errorf("AuthCallback invoked %d times; expected %d", invocations, MAX_AUTH_CLIENT_TRIED)
    }
}

export function test_auth_method_password(t: &testing::T) {
    let config = &ClientConfig { user: "testuser", auth: ([AuthMethod]) { password(client_password) }, host_key_callback: insecure_ignore_host_key() }
    {
        let err = try_auth(t, config)
        if err != nil {
            t.fatalf("unable to dial remote side: %s", err)
        }
    }
}

export function test_auth_method_fallback(t: &testing::T) {
    let mutable password_called: boolean = false
    let config = &ClientConfig { user: "testuser", auth: ([AuthMethod]) { public_keys(test_signers["rsa"]), password_callback(function() -> (string, Error) {
        password_called = true
        return ("WRONG", nil)
    }) }, host_key_callback: insecure_ignore_host_key() }
    {
        let err = try_auth(t, config)
        if err != nil {
            t.fatalf("unable to dial remote side: %s", err)
        }
    }
    if password_called {
        t.errorf("password auth tried before public-key auth.")
    }
}

export function test_auth_method_wrong_password(t: &testing::T) {
    let config = &ClientConfig { user: "testuser", auth: ([AuthMethod]) { password("wrong"), public_keys(test_signers["rsa"]) }, host_key_callback: insecure_ignore_host_key() }
    {
        let err = try_auth(t, config)
        if err != nil {
            t.fatalf("unable to dial remote side: %s", err)
        }
    }
}

export function test_auth_method_keyboard_interactive(t: &testing::T) {
    let answers = (({string: string}) { "question1": "answer1", "question2": "answer2" } as KeyboardInteractive)
    let config = &ClientConfig { user: "testuser", auth: ([AuthMethod]) { keyboard_interactive(answers.challenge) }, host_key_callback: insecure_ignore_host_key() }
    {
        let err = try_auth(t, config)
        if err != nil {
            t.fatalf("unable to dial remote side: %s", err)
        }
    }
}

export function test_auth_method_wrong_keyboard_interactive(t: &testing::T) {
    let answers = (({string: string}) { "question1": "answer1", "question2": "WRONG" } as KeyboardInteractive)
    let config = &ClientConfig { user: "testuser", auth: ([AuthMethod]) { keyboard_interactive(answers.challenge) } }
    {
        let err = try_auth(t, config)
        if err == nil {
            t.fatalf("wrong answers should not have authenticated with KeyboardInteractive")
        }
    }
}

// the mock server will only authenticate ssh-rsa keys
export function test_auth_method_invalid_public_key(t: &testing::T) {
    let config = &ClientConfig { user: "testuser", auth: ([AuthMethod]) { public_keys(test_signers["ed25519"]) } }
    {
        let err = try_auth(t, config)
        if err == nil {
            t.fatalf("ed25519 private key should not have authenticated with rsa public key")
        }
    }
}

// the client should authenticate with the second key
export function test_auth_method_ed25519_and_rsa(t: &testing::T) {
    let config = &ClientConfig { user: "testuser", auth: ([AuthMethod]) { public_keys(test_signers["ed25519"], test_signers["rsa"]) }, host_key_callback: insecure_ignore_host_key() }
    {
        let err = try_auth(t, config)
        if err != nil {
            t.fatalf("client could not authenticate with rsa key: %v", err)
        }
    }
}

struct InvalidAlgSigner {
    export Signer,
}

export function (s: &InvalidAlgSigner).sign(rand_1: io::Reader, data: [byte]) -> (&Signature, Error) {
    let (mutable sig, err) = s.Signer.sign(rand_1, data)
    if sig != nil {
        sig.format = "invalid"
    }
    return (sig, err)
}

export function test_method_invalid_algorithm(t: &testing::T) {
    let config = &ClientConfig { user: "testuser", auth: ([AuthMethod]) { public_keys(&InvalidAlgSigner { Signer: test_signers["rsa"] }) }, host_key_callback: insecure_ignore_host_key() }
    let (err, server_errors) = try_auth_both_sides(t, config, nil)
    if err == nil {
        t.fatalf("login succeeded")
    }
    let mutable found = false
    let want = "algorithm \"invalid\""
    let mutable err_strings: [string] = nil
    for err_1 in server_errors {
        found = found or ((err_1 != nil) and strings::contains(err_1.error(), want))
        err_strings = err_strings.appending(err_1.error())
    }
    if not found {
        t.errorf("server got error %q, want substring %q", err_strings, want)
    }
}

export function test_client_hmac(t: &testing::T) {
    let supported_algos = supported_algorithms()
    let insecure_algos = insecure_algorithms()
    let supported_ma_cs_1 = supported_algos.ma_cs.extend(insecure_algos.ma_cs)
    for mac in supported_ma_cs_1 {
        let config = &ClientConfig { user: "testuser", auth: ([AuthMethod]) { public_keys(test_signers["rsa"]) }, Config: Config { ma_cs: ([string]) { mac } }, host_key_callback: insecure_ignore_host_key() }
        {
            let err = try_auth(t, config)
            if err != nil {
                t.fatalf("client could not authenticate with mac algo %s: %v", mac, err)
            }
        }
    }
}

// issue 4285.
export function test_client_unsupported_cipher(t: &testing::T) {
    let config = &ClientConfig { user: "testuser", auth: ([AuthMethod]) { public_keys() }, Config: Config { ciphers: ([string]) { "unsupported-cipher" } } }
    {
        let err = try_auth(t, config)
        if err == nil {
            t.errorf("expected no ciphers in common")
        }
    }
}

export function test_client_unsupported_kex(t: &testing::T) {
    if os::getenv("GO_BUILDER_NAME") != "" {
        t.skip("skipping known-flaky test on the Go build dashboard; see golang.org/issue/15198")
    }
    let config = &ClientConfig { user: "testuser", auth: ([AuthMethod]) { public_keys() }, Config: Config { key_exchanges: ([string]) { "non-existent-kex" } }, host_key_callback: insecure_ignore_host_key() }
    {
        let err = try_auth(t, config)
        if (err == nil) or not strings::contains(err.error(), "common algorithm") {
            t.errorf("got %v, expected 'common algorithm'", err)
        }
    }
}

export function test_client_login_cert(t: &testing::T) {
    let mutable cert = &Certificate { key: test_public_keys["rsa"], valid_principals: ([string]) { "user" }, valid_before: CERT_TIME_INFINITY, cert_type: USER_CERT }
    cert.sign_cert(rand::reader, test_signers["ecdsa"])
    let (cert_signer, mutable err) = new_cert_signer(cert, test_signers["rsa"])
    if err != nil {
        t.fatalf("NewCertSigner: %v", err)
    }
    let mutable client_config = &ClientConfig { user: "user", host_key_callback: insecure_ignore_host_key() }
    client_config.auth = client_config.auth.appending(public_keys(cert_signer))
    {
        let mutable err_1 = try_auth(t, client_config)
        if err_1 != nil {
            t.errorf("cert login failed: %v", err_1)
        }
    }
    cert.signature.blob[0] += 1
    {
        let mutable err_2 = try_auth(t, client_config)
        if err_2 == nil {
            t.errorf("cert login passed with corrupted sig")
        }
    }
    cert.serial = 666
    cert.sign_cert(rand::reader, test_signers["ecdsa"])
    {
        let mutable err_3 = try_auth(t, client_config)
        if err_3 == nil {
            t.errorf("revoked cert login succeeded")
        }
    }
    cert.serial = 1
    cert.sign_cert(rand::reader, test_signers["ed25519"])
    {
        let mutable err_4 = try_auth(t, client_config)
        if err_4 == nil {
            t.errorf("cert login passed with non-authoritative key")
        }
    }
    cert.cert_type = HOST_CERT
    cert.sign_cert(rand::reader, test_signers["ecdsa"])
    {
        let mutable err_5 = try_auth(t, client_config)
        if err_5 == nil {
            t.errorf("cert login passed with wrong type")
        }
    }
    cert.cert_type = USER_CERT
    cert.valid_principals = ([string]) { "user" }
    cert.sign_cert(rand::reader, test_signers["ecdsa"])
    {
        let mutable err_6 = try_auth(t, client_config)
        if err_6 != nil {
            t.errorf("cert login failed: %v", err_6)
        }
    }
    cert.valid_principals = ([string]) { "fred" }
    cert.sign_cert(rand::reader, test_signers["ecdsa"])
    {
        let mutable err_7 = try_auth(t, client_config)
        if err_7 == nil {
            t.errorf("cert login passed with wrong principal")
        }
    }
    cert.valid_principals = nil
    cert.signature_key = test_signers["ecdsa"].public_key()
    let (sig, _tmp) = test_signers["ecdsa"].sign(rand::reader, cert.bytes_for_signing())
    err = _tmp
    if err != nil {
        t.fatalf("Sign: %v", err)
    }
    cert.signature = sig
    {
        let mutable err_8 = try_auth(t, client_config)
        if err_8 == nil {
            t.errorf("cert login passed without principals")
        }
    }
    cert.valid_principals = ([string]) { "user" }
    cert.critical_options = ({string: string}) { "root-access": "yes" }
    cert.sign_cert(rand::reader, test_signers["ecdsa"])
    {
        let mutable err_9 = try_auth(t, client_config)
        if err_9 == nil {
            t.errorf("cert login passed with unrecognized critical option")
        }
    }
    cert.critical_options = ({string: string}) { "source-address": "127.0.0.42/24,::42/120" }
    cert.sign_cert(rand::reader, test_signers["ecdsa"])
    {
        let mutable err_10 = try_auth(t, client_config)
        if err_10 != nil {
            t.errorf("cert login with source-address failed: %v", err_10)
        }
    }
    cert.critical_options = ({string: string}) { "source-address": "127.0.0.42,::42" }
    cert.sign_cert(rand::reader, test_signers["ecdsa"])
    {
        let mutable err_11 = try_auth(t, client_config)
        if err_11 == nil {
            t.errorf("cert login with source-address succeeded")
        }
    }
}

function test_permissions_passing_1(with_permissions: boolean, t: &testing::T) {
    let server_config = &ServerConfig { public_key_callback: function(conn: ConnMetadata, key: PublicKey) -> (&Permissions, Error) {
        if conn.user() == "nopermissions" {
            return (nil, nil)
        }
        return (&Permissions {}, nil)
    } }
    server_config.add_host_key(test_signers["rsa"])
    let mutable client_config = &ClientConfig { auth: ([AuthMethod]) { public_keys(test_signers["rsa"]) }, host_key_callback: insecure_ignore_host_key() }
    if with_permissions {
        client_config.user = "permissions"
    } else {
        client_config.user = "nopermissions"
    }
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    concurrently { new_client_conn(c2, "", client_config) }
    let (server_conn, _tmp) = new_server(c1, server_config)
    err = _tmp
    if err != nil {
        t.fatal(err)
    }
    {
        let p = server_conn.permissions
        if (p != nil) != with_permissions {
            t.fatalf("withPermissions is %t, but Permissions object is %#v", with_permissions, p)
        }
    }
}

export function test_permissions_passing(t: &testing::T) {
    test_permissions_passing_1(true, t)
}

export function test_no_permissions_passing(t: &testing::T) {
    test_permissions_passing_1(false, t)
}

export function test_retryable_auth(t: &testing::T) {
    let mutable n = 0
    let passwords = ([string]) { "WRONG1", "WRONG2" }
    let config = &ClientConfig { user: "testuser", auth: ([AuthMethod]) { retryable_auth_method(password_callback(function() -> (string, Error) {
        let p = passwords[n]
        n += 1
        return (p, nil)
    }), 2), public_keys(test_signers["rsa"]) }, host_key_callback: insecure_ignore_host_key() }
    {
        let err = try_auth(t, config)
        if err != nil {
            t.fatalf("unable to dial remote side: %s", err)
        }
    }
    if n != 2 {
        t.fatalf("Did not try all passwords")
    }
}

export function example_retryable_auth_method() {
    let user = "testuser"
    let number_of_prompts = 3
    let cb = function(user_1: string, instruction: string, questions: [string], echos: [boolean]) -> ([string], Error) {
        return (([string]) { "answer1", "answer2" }, nil)
    }
    let config = &ClientConfig { host_key_callback: insecure_ignore_host_key(), user: user, auth: ([AuthMethod]) { retryable_auth_method((cb as KeyboardInteractiveChallenge), number_of_prompts) } }
    let host = "mysshserver"
    let (net_conn, mutable err_1) = net::dial("tcp", host)
    if err_1 != nil {
        log::fatal(err_1)
    }
    let (ssh_conn, _, _, _tmp) = new_client_conn(net_conn, host, config)
    err_1 = _tmp
    if err_1 != nil {
        log::fatal(err_1)
    }
    _ = ssh_conn
}

// Test if username is received on server side when NoClientAuth is used
export function test_client_auth_none(t: &testing::T) {
    let user = "testuser"
    let server_config = &ServerConfig { no_client_auth: true }
    server_config.add_host_key(test_signers["rsa"])
    let client_config = &ClientConfig { user: user, host_key_callback: insecure_ignore_host_key() }
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    concurrently { new_client_conn(c2, "", client_config) }
    let (server_conn, _tmp) = new_server(c1, server_config)
    err = _tmp
    if err != nil {
        t.fatalf("newServer: %v", err)
    }
    if server_conn.user() != user {
        t.fatalf("server: got %q, want %q", server_conn.user(), user)
    }
}

// Test if authentication attempts are limited on server when MaxAuthTries is set
export function test_client_auth_max_auth_tries(t: &testing::T) {
    let user = "testuser"
    let server_config = &ServerConfig { max_auth_tries: 2, password_callback: function(conn: ConnMetadata, pass: [byte]) -> (&Permissions, Error) {
        if (conn.user() == "testuser") and ((pass as string) == "right") {
            return (nil, nil)
        }
        return (nil, errors::new("password auth failed"))
    } }
    server_config.add_host_key(test_signers["rsa"])
    let expected_err = fmt::errorf("ssh: handshake failed: %v", &DisconnectMsg { reason: 2, message: "too many authentication failures" })
    {
        let mutable tries = 2
        while tries < 4 {
            let mutable n = tries
            let client_config = &ClientConfig { user: user, auth: ([AuthMethod]) { retryable_auth_method(password_callback(function() -> (string, Error) {
                n -= 1
                if n == 0 {
                    return ("right", nil)
                }
                return ("wrong", nil)
            }), tries) }, host_key_callback: insecure_ignore_host_key() }
            let (c1, c2, err) = net_pipe()
            if err != nil {
                t.fatalf("netPipe: %v", err)
            }
            defer c1.close()
            defer c2.close()
            let mutable err_ch = Channel<Error>::new(1)
            concurrently { function() {
                let (_, err_1) = new_server(c1, server_config)
                err_ch.send(err_1)
            }() }
            let (_, _, _, cli_err) = new_client_conn(c2, "", client_config)
            let srv_err = err_ch.receive()
            if tries > server_config.max_auth_tries {
                if cli_err == nil {
                    t.fatalf("client: got no error, want %s", expected_err)
                } else if cli_err.error() != expected_err.error() {
                    t.fatalf("client: got %s, want %s", err, expected_err)
                }
                let auth_err: &ServerAuthError = nil
                if not errors::as(srv_err, &auth_err) {
                    t.errorf("expected ServerAuthError, got: %v", srv_err)
                }
            } else {
                if cli_err != nil {
                    t.fatalf("client: got %s, want no error", cli_err)
                }
            }
            tries += 1
        }
    }
}

// Test if authentication attempts are correctly limited on server
// when more public keys are provided then MaxAuthTries. The first
// MaxAuthTries rejected keys, 6 by default, are not counted.
export function test_client_auth_max_auth_tries_public_key(t: &testing::T) {
    let mutable signers = ([Signer])::with_length(0)
    {
        let mutable i = 0
        while i < (6 + 5) {
            signers = signers.appending(test_signers["ed25519"])
            i += 1
        }
    }
    let valid_config = &ClientConfig { user: "testuser", auth: ([AuthMethod]) { public_keys(slices::concat(signers, ([Signer]) { test_signers["rsa"] })...) }, host_key_callback: insecure_ignore_host_key() }
    {
        let err = try_auth(t, valid_config)
        if err != nil {
            t.fatalf("unable to dial remote side: %s", err)
        }
    }
    let expected_err = fmt::errorf("ssh: handshake failed: %v", &DisconnectMsg { reason: 2, message: "too many authentication failures" })
    let invalid_config = &ClientConfig { user: "testuser", auth: ([AuthMethod]) { public_keys(slices::concat(signers, ([Signer]) { test_signers["ed25519"], test_signers["rsa"] })...) }, host_key_callback: insecure_ignore_host_key() }
    {
        let err_1 = try_auth(t, invalid_config)
        if err_1 == nil {
            t.fatalf("client: got no error, want %s", expected_err)
        } else if err_1.error() != expected_err.error() {
            if (runtime::GOOS == "windows") and strings::contains(err_1.error(), "wsarecv: An established connection was aborted") {
            } else {
                t.fatalf("client: got %s, want %s", err_1, expected_err)
            }
        }
    }
}

export function test_client_auth_max_auth_tries_public_key_queries(t: &testing::T) {
    let server_config = &ServerConfig { max_auth_tries: 2, public_key_callback: function(conn: ConnMetadata, key: PublicKey) -> (&Permissions, Error) {
        if bytes::equal(key.marshal(), test_public_keys["rsa"].marshal()) {
            return (nil, nil)
        }
        return (nil, errors::new("pubkey not acceptable"))
    } }
    server_config.add_host_key(test_signers["rsa"])
    let expected_err = fmt::errorf("ssh: handshake failed: %v", &DisconnectMsg { reason: 2, message: "too many authentication failures" })
    {
        let mutable rejected = 3
        while rejected < 5 {
            let mutable signers: [Signer] = nil
            {
                let mutable i = 0
                while i < rejected {
                    signers = signers.appending(test_signers["ecdsa"])
                    i += 1
                }
            }
            let client_config = &ClientConfig { user: "testuser", auth: ([AuthMethod]) { public_keys(signers.appending(test_signers["rsa"])...) }, host_key_callback: insecure_ignore_host_key() }
            let (c1, c2, err) = net_pipe()
            if err != nil {
                t.fatalf("netPipe: %v", err)
            }
            defer c1.close()
            defer c2.close()
            concurrently { new_server(c1, server_config) }
            let (_, _, _, cli_err) = new_client_conn(c2, "", client_config)
            if rejected >= (2 * server_config.max_auth_tries) {
                if cli_err == nil {
                    t.fatalf("client: got no error with %d rejected keys, want %s", rejected, expected_err)
                } else if cli_err.error() != expected_err.error() {
                    t.fatalf("client: got %s with %d rejected keys, want %s", cli_err, rejected, expected_err)
                }
            } else if cli_err != nil {
                t.fatalf("client: got %s with %d rejected keys, want no error", cli_err, rejected)
            }
            rejected += 1
        }
    }
}

// Test whether authentication errors are being properly logged if all
// authentication methods have been exhausted
export function test_client_auth_error_list(t: &testing::T) {
    let public_key_err = errors::new("This is an error from PublicKeyCallback")
    let client_config = &ClientConfig { auth: ([AuthMethod]) { public_keys(test_signers["rsa"]) }, host_key_callback: insecure_ignore_host_key() }
    let server_config = &ServerConfig { public_key_callback: function(_: ConnMetadata, _: PublicKey) -> (&Permissions, Error) {
        return (nil, public_key_err)
    } }
    server_config.add_host_key(test_signers["rsa"])
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    concurrently { new_client_conn(c2, "", client_config) }
    (_, err) = new_server(c1, server_config)
    if err == nil {
        t.fatal("newServer: got nil, expected errors")
    }
    let (auth_errs, ok) = try_as<&ServerAuthError>(err)
    if not ok {
        t.fatalf("errors: got %T, want *ssh.ServerAuthError", err)
    }
    for (i, e) in auth_errs.errors {
        when i is {
            0 => {
                if e != err_no_auth {
                    t.fatalf("errors: got error %v, want ErrNoAuth", e)
                }
            }
            1 => {
                if e != public_key_err {
                    t.fatalf("errors: got %v, want %v", e, public_key_err)
                }
            }
            _ => {
                t.fatalf("errors: got %v, expected 2 errors", auth_errs.errors)
            }
        }
    }
}

export function test_auth_method_gssapi_with_mic(t: &testing::T) {
    struct Testcase {
        config: &ClientConfig,
        gss_config: &GSSAPIWithMICConfig,
        client_want_err: string,
        server_want_err: string,
    }
    let testcases = ([&Testcase]) { &Testcase { config: &ClientConfig { user: "testuser", auth: ([AuthMethod]) { gssapi_with_mic_auth_method(&FakeClient { exchanges: ([&Exchange]) { &Exchange { out_token: "client-valid-token-1" }, &Exchange { expected_token: "server-valid-token-1" } }, mic: ("valid-mic" as [byte]), max_round: 2 }, "testtarget") }, host_key_callback: insecure_ignore_host_key() }, gss_config: &GSSAPIWithMICConfig { allow_login: function(conn: ConnMetadata, src_name: string) -> (&Permissions, Error) {
        if src_name != (conn.user() + "@DOMAIN") {
            return (nil, fmt::errorf("srcName is %s, conn user is %s", src_name, conn.user()))
        }
        return (nil, nil)
    }, server: &FakeServer { exchanges: ([&Exchange]) { &Exchange { out_token: "server-valid-token-1", expected_token: "client-valid-token-1" } }, max_round: 1, expected_mic: ("valid-mic" as [byte]), src_name: "testuser@DOMAIN" } } }, &Testcase { config: &ClientConfig { user: "testuser", auth: ([AuthMethod]) { gssapi_with_mic_auth_method(&FakeClient { exchanges: ([&Exchange]) { &Exchange { out_token: "client-valid-token-1" }, &Exchange { expected_token: "server-valid-token-1" } }, mic: ("valid-mic" as [byte]), max_round: 2 }, "testtarget") }, host_key_callback: insecure_ignore_host_key() }, gss_config: &GSSAPIWithMICConfig { allow_login: function(conn_1: ConnMetadata, src_name_1: string) -> (&Permissions, Error) {
        return (nil, fmt::errorf("user is not allowed to login"))
    }, server: &FakeServer { exchanges: ([&Exchange]) { &Exchange { out_token: "server-valid-token-1", expected_token: "client-valid-token-1" } }, max_round: 1, expected_mic: ("valid-mic" as [byte]), src_name: "testuser@DOMAIN" } }, server_want_err: "user is not allowed to login", client_want_err: "ssh: handshake failed: ssh: unable to authenticate" }, &Testcase { config: &ClientConfig { user: "testuser", auth: ([AuthMethod]) { gssapi_with_mic_auth_method(&FakeClient { exchanges: ([&Exchange]) { &Exchange { out_token: "client-valid-token-1" }, &Exchange { expected_token: "server-valid-token-1" } }, mic: ("valid-mic" as [byte]), max_round: 2 }, "testtarget") }, host_key_callback: insecure_ignore_host_key() }, gss_config: &GSSAPIWithMICConfig { allow_login: function(conn_2: ConnMetadata, src_name_2: string) -> (&Permissions, Error) {
        if src_name_2 != conn_2.user() {
            return (nil, fmt::errorf("srcName is %s, conn user is %s", src_name_2, conn_2.user()))
        }
        return (nil, nil)
    }, server: &FakeServer { exchanges: ([&Exchange]) { &Exchange { out_token: "server-invalid-token-1", expected_token: "client-valid-token-1" } }, max_round: 1, expected_mic: ("valid-mic" as [byte]), src_name: "testuser@DOMAIN" } }, client_want_err: "ssh: handshake failed: got \"server-invalid-token-1\", want token \"server-valid-token-1\"" }, &Testcase { config: &ClientConfig { user: "testuser", auth: ([AuthMethod]) { gssapi_with_mic_auth_method(&FakeClient { exchanges: ([&Exchange]) { &Exchange { out_token: "client-valid-token-1" }, &Exchange { expected_token: "server-valid-token-1" } }, mic: ("invalid-mic" as [byte]), max_round: 2 }, "testtarget") }, host_key_callback: insecure_ignore_host_key() }, gss_config: &GSSAPIWithMICConfig { allow_login: function(conn_3: ConnMetadata, src_name_3: string) -> (&Permissions, Error) {
        if src_name_3 != conn_3.user() {
            return (nil, fmt::errorf("srcName is %s, conn user is %s", src_name_3, conn_3.user()))
        }
        return (nil, nil)
    }, server: &FakeServer { exchanges: ([&Exchange]) { &Exchange { out_token: "server-valid-token-1", expected_token: "client-valid-token-1" } }, max_round: 1, expected_mic: ("valid-mic" as [byte]), src_name: "testuser@DOMAIN" } }, server_want_err: "got MICToken \"invalid-mic\", want \"valid-mic\"", client_want_err: "ssh: handshake failed: ssh: unable to authenticate" } }
    for (i, c) in testcases {
        let (client_err, server_errs) = try_auth_both_sides(t, c.config, c.gss_config)
        if (c.client_want_err == "") != (client_err == nil) {
            t.fatalf("client got %v, want %s, case %d", client_err, c.client_want_err, i)
        }
        if (c.server_want_err == "") != (((server_errs.length() == 2) and (server_errs[1] == nil)) or (server_errs.length() == 1)) {
            t.fatalf("server got err %v, want %s", server_errs, c.server_want_err)
        }
        if c.client_want_err != "" {
            if (client_err != nil) and not strings::contains(client_err.error(), c.client_want_err) {
                t.fatalf("client  got %v, want %s, case %d", client_err, c.client_want_err, i)
            }
        }
        let mutable found = false
        let mutable err_strings: [string] = nil
        if c.server_want_err != "" {
            for err in server_errs {
                found = found or ((err != nil) and strings::contains(err.error(), c.server_want_err))
                err_strings = err_strings.appending(err.error())
            }
            if not found {
                t.errorf("server got error %q, want substring %q, case %d", err_strings, c.server_want_err, i)
            }
        }
    }
}

struct MaliciousGSSAPIWithMICAuthMethod {
}

function (self_recv: MaliciousGSSAPIWithMICAuthMethod).method() -> string {
    return "password"
}

function (self_recv: MaliciousGSSAPIWithMICAuthMethod).auth(session: [byte], user: string, c: PacketConn, rand_1: io::Reader, _: {string: [byte]}) -> (AuthResult, [string], Error) {
    let mutable req = &UserAuthRequestMsg { user: user, service: SERVICE_SSH, method: "gssapi-with-mic" }
    req.payload = append_u32(req.payload, 1)
    req.payload = append_string(req.payload, (krb5_oid as string))
    {
        let err = c.write_packet(marshal(req))
        if err != nil {
            return (AUTH_FAILURE, nil, err)
        }
    }
    let (packet, err_1) = c.read_packet()
    if err_1 != nil {
        return (AUTH_FAILURE, nil, err_1)
    }
    when packet[0] is {
        MSG_USER_AUTH_FAILURE => {
            let msg: UserAuthFailureMsg = UserAuthFailureMsg {}
            {
                let err_2 = unmarshal(packet, &msg)
                if err_2 != nil {
                    return (AUTH_FAILURE, nil, err_2)
                }
            }
            if msg.partial_success {
                return (AUTH_PARTIAL_SUCCESS, msg.methods, nil)
            }
            return (AUTH_FAILURE, msg.methods, nil)
        }
        _ => {
            return (AUTH_FAILURE, nil, unexpected_message_error(MSG_USER_AUTH_FAILURE, packet[0]))
        }
    }
}

export function test_gssapi_with_mic_partial_config_rejected_at_runtime(t: &testing::T) {
    let config = &ClientConfig { user: "testuser", auth: ([AuthMethod]) { MaliciousGSSAPIWithMICAuthMethod {} }, host_key_callback: insecure_ignore_host_key() }
    let (client_err, server_errs) = try_auth_both_sides(t, config, &GSSAPIWithMICConfig { server: &FakeServer {} })
    if (client_err == nil) or not strings::contains(client_err.error(), "ssh: unable to authenticate") {
        t.fatalf("client got %v, want authentication failure", client_err)
    }
    let mutable found = false
    for err in server_errs {
        if (err != nil) and strings::contains(err.error(), "ssh: gssapi-with-mic auth not configured") {
            found = true
            break
        }
    }
    if not found {
        t.fatalf("server auth errors = %v, want gssapi-with-mic auth not configured", server_errs)
    }
}

export function test_compatible_algo_and_signatures(t: &testing::T) {
    struct Testcase {
        algo: string,
        sig_format: string,
        compatible: boolean,
    }
    let testcases = ([&Testcase]) { &Testcase { algo: KEY_ALGO_RSA, sig_format: KEY_ALGO_RSA, compatible: true }, &Testcase { algo: KEY_ALGO_RSA, sig_format: KEY_ALGO_RSASHA256, compatible: true }, &Testcase { algo: KEY_ALGO_RSA, sig_format: KEY_ALGO_RSASHA512, compatible: true }, &Testcase { algo: KEY_ALGO_RSASHA256, sig_format: KEY_ALGO_RSA, compatible: true }, &Testcase { algo: KEY_ALGO_RSASHA512, sig_format: KEY_ALGO_RSA, compatible: true }, &Testcase { algo: KEY_ALGO_RSASHA512, sig_format: KEY_ALGO_RSASHA256, compatible: true }, &Testcase { algo: KEY_ALGO_RSASHA256, sig_format: KEY_ALGO_RSASHA512, compatible: true }, &Testcase { algo: KEY_ALGO_RSASHA512, sig_format: KEY_ALGO_RSASHA512, compatible: true }, &Testcase { algo: CERT_ALGO_RS_AV01, sig_format: KEY_ALGO_RSA, compatible: true }, &Testcase { algo: CERT_ALGO_RS_AV01, sig_format: KEY_ALGO_RSASHA256, compatible: true }, &Testcase { algo: CERT_ALGO_RS_AV01, sig_format: KEY_ALGO_RSASHA512, compatible: true }, &Testcase { algo: CERT_ALGO_RSASHA256V01, sig_format: KEY_ALGO_RSASHA512, compatible: true }, &Testcase { algo: CERT_ALGO_RSASHA512V01, sig_format: KEY_ALGO_RSASHA512, compatible: true }, &Testcase { algo: CERT_ALGO_RSASHA512V01, sig_format: KEY_ALGO_RSASHA256, compatible: true }, &Testcase { algo: CERT_ALGO_RSASHA256V01, sig_format: CERT_ALGO_RS_AV01, compatible: true }, &Testcase { algo: CERT_ALGO_RS_AV01, sig_format: CERT_ALGO_RSASHA512V01, compatible: true }, &Testcase { algo: KEY_ALGO_ECDSA256, sig_format: KEY_ALGO_RSA, compatible: false }, &Testcase { algo: KEY_ALGO_ECDSA256, sig_format: KEY_ALGO_ECDSA521, compatible: false }, &Testcase { algo: KEY_ALGO_ECDSA256, sig_format: KEY_ALGO_ECDSA256, compatible: true }, &Testcase { algo: KEY_ALGO_ECDSA256, sig_format: KEY_ALGO_ED25519, compatible: false }, &Testcase { algo: KEY_ALGO_ED25519, sig_format: KEY_ALGO_ED25519, compatible: true } }
    for c in testcases {
        if is_algo_compatible(c.algo, c.sig_format) != c.compatible {
            t.errorf("algorithm %q, signature format %q, expected compatible to be %t", c.algo, c.sig_format, c.compatible)
        }
    }
}

export function test_pick_signature_algorithm(t: &testing::T) {
    struct Testcase {
        name: string,
        extensions: {string: [byte]},
    }
    let cases = ([Testcase]) { Testcase { name: "server with empty server-sig-algs", extensions: ({string: [byte]}) { "server-sig-algs": ("" as [byte]) } }, Testcase { name: "server with no server-sig-algs", extensions: nil } }
    for c in cases {
        t.run(c.name, function(t_1: &testing::T) {
            let (mutable signer, ok) = try_as<MultiAlgorithmSigner>(test_signers["rsa"])
            if not ok {
                t_1.fatalf("rsa test signer does not implement the MultiAlgorithmSigner interface")
            }
            let (_, mutable algo, mutable err) = pick_signature_algorithm(signer, c.extensions)
            if err != nil {
                t_1.fatalf("got %v, want no error", err)
            }
            if algo != signer.public_key().type() {
                t_1.fatalf("got algo %q, want %q", algo, signer.public_key().type())
            }
            let cert = &Certificate { cert_type: USER_CERT, key: signer.public_key(), valid_principals: ([string]) { "user" } }
            cert.sign_cert(rand::reader, signer)
            let (cert_signer, _tmp) = new_cert_signer(cert, signer)
            err = _tmp
            if err != nil {
                t_1.fatalf("error generating cert signer: %v", err)
            }
            (_, algo, err) = pick_signature_algorithm(cert_signer, c.extensions)
            if err != nil {
                t_1.fatalf("got %v, want no error", err)
            }
            if algo != cert_signer.public_key().type() {
                t_1.fatalf("got algo %q, want %q", algo, cert_signer.public_key().type())
            }
            (signer, err) = new_signer_with_algorithms(assert_as<AlgorithmSigner>(signer), ([string]) { KEY_ALGO_RSASHA512, KEY_ALGO_RSASHA256 })
            if err != nil {
                t_1.fatalf("unable to create signer with algorithms: %v", err)
            }
            (_, _, err) = pick_signature_algorithm(signer, c.extensions)
            if err == nil {
                t_1.fatal("got no error, no common public key signature algorithm error expected")
            }
        })
    }
}

export function test_pick_signature_algorithm_respects_signer_preference(t: &testing::T) {
    let (algo_signer, ok) = try_as<AlgorithmSigner>(test_signers["rsa"])
    if not ok {
        t.fatalf("rsa test signer does not implement the AlgorithmSigner interface")
    }
    let server_extensions = ({string: [byte]}) { "server-sig-algs": ((KEY_ALGO_RSASHA256 + "," + KEY_ALGO_RSASHA512) as [byte]) }
    let tests = ([struct { name: string, signer_prefs: [string], expected_algo: string }]) { struct { name: string, signer_prefs: [string], expected_algo: string } { name: "Signer prefers SHA512 then SHA256", signer_prefs: ([string]) { KEY_ALGO_RSASHA512, KEY_ALGO_RSASHA256 }, expected_algo: KEY_ALGO_RSASHA512 }, struct { name: string, signer_prefs: [string], expected_algo: string } { name: "Signer prefers SHA256 then SHA512", signer_prefs: ([string]) { KEY_ALGO_RSASHA256, KEY_ALGO_RSASHA512 }, expected_algo: KEY_ALGO_RSASHA256 } }
    for tc in tests {
        t.run(tc.name, function(t_1: &testing::T) {
            let (ordered_signer, mutable err) = new_signer_with_algorithms(algo_signer, tc.signer_prefs)
            if err != nil {
                t_1.fatalf("failed to create ordered signer: %v", err)
            }
            let (_, selected_algo, _tmp) = pick_signature_algorithm(ordered_signer, server_extensions)
            err = _tmp
            if err != nil {
                t_1.fatalf("unexpected error: %v", err)
            }
            if selected_algo != tc.expected_algo {
                t_1.errorf("Algorithm mismatch; got %q want %q", selected_algo, tc.expected_algo)
            }
        })
    }
}

// configurablePublicKeyCallback is a public key callback that allows to
// configure the signature algorithm and format. This way we can emulate the
// behavior of buggy clients.
struct ConfigurablePublicKeyCallback {
    signer: AlgorithmSigner,
    signature_algo: string,
    signature_format: string,
}

function (cb: ConfigurablePublicKeyCallback).method() -> string {
    return "publickey"
}

function (cb: ConfigurablePublicKeyCallback).auth(session: [byte], user: string, c: PacketConn, rand_1: io::Reader, extensions: {string: [byte]}) -> (AuthResult, [string], Error) {
    let pub = cb.signer.public_key()
    let (ok, mutable err) = validate_key(pub, cb.signature_algo, user, c)
    if err != nil {
        return (AUTH_FAILURE, nil, err)
    }
    if not ok {
        return (AUTH_FAILURE, nil, fmt::errorf("invalid public key"))
    }
    let pub_key = pub.marshal()
    let data = build_data_signed_for_auth(session, UserAuthRequestMsg { user: user, service: SERVICE_SSH, method: cb.method() }, cb.signature_algo, pub_key)
    let (sign, _tmp) = cb.signer.sign_with_algorithm(rand_1, data, underlying_algo(cb.signature_format))
    err = _tmp
    if err != nil {
        return (AUTH_FAILURE, nil, err)
    }
    let s = marshal(sign)
    let sig = ([byte])::with_length(string_length(s.length()))
    marshal_string(sig, s)
    let msg = PublickeyAuthMsg { user: user, service: SERVICE_SSH, method: cb.method(), has_sig: true, algoname: cb.signature_algo, pub_key: pub_key, sig: sig }
    let p = marshal(&msg)
    {
        let mutable err_1 = c.write_packet(p)
        if err_1 != nil {
            return (AUTH_FAILURE, nil, err_1)
        }
    }
    let mutable success: AuthResult = 0
    let (_tmp_1, methods, _tmp_2) = handle_auth_response(c)
    success = _tmp_1
    err = _tmp_2
    if err != nil {
        return (AUTH_FAILURE, nil, err)
    }
    if (success == AUTH_SUCCESS) or not slices::contains(methods, cb.method()) {
        return (success, methods, err)
    }
    return (AUTH_FAILURE, methods, nil)
}

export function test_public_key_and_algo_compatibility(t: &testing::T) {
    let cert = &Certificate { key: test_public_keys["rsa"], valid_principals: ([string]) { "user" }, valid_before: CERT_TIME_INFINITY, cert_type: USER_CERT }
    cert.sign_cert(rand::reader, test_signers["ecdsa"])
    let (cert_signer, err) = new_cert_signer(cert, test_signers["rsa"])
    if err != nil {
        t.fatalf("NewCertSigner: %v", err)
    }
    let client_config = &ClientConfig { user: "user", host_key_callback: insecure_ignore_host_key(), auth: ([AuthMethod]) { ConfigurablePublicKeyCallback { signer: assert_as<AlgorithmSigner>(cert_signer), signature_algo: KEY_ALGO_RSASHA256, signature_format: KEY_ALGO_RSASHA256 } } }
    {
        let err_1 = try_auth(t, client_config)
        if err_1 == nil {
            t.error("cert login passed with incompatible public key type and algorithm")
        }
    }
}

export function test_client_auth_gpg_agent_compat(t: &testing::T) {
    let client_config = &ClientConfig { user: "testuser", host_key_callback: insecure_ignore_host_key(), auth: ([AuthMethod]) { ConfigurablePublicKeyCallback { signer: assert_as<AlgorithmSigner>(test_signers["rsa"]), signature_algo: KEY_ALGO_RSASHA512, signature_format: KEY_ALGO_RSA } } }
    {
        let err = try_auth(t, client_config)
        if err != nil {
            t.fatalf("unable to dial remote side: %s", err)
        }
    }
}

export function test_cert_auth_open_ssh_compat(t: &testing::T) {
    let cert = &Certificate { key: test_public_keys["rsa"], valid_principals: ([string]) { "user" }, valid_before: CERT_TIME_INFINITY, cert_type: USER_CERT }
    cert.sign_cert(rand::reader, test_signers["ecdsa"])
    let (cert_signer, err) = new_cert_signer(cert, test_signers["rsa"])
    if err != nil {
        t.fatalf("NewCertSigner: %v", err)
    }
    let client_config = &ClientConfig { user: "user", host_key_callback: insecure_ignore_host_key(), auth: ([AuthMethod]) { ConfigurablePublicKeyCallback { signer: assert_as<AlgorithmSigner>(cert_signer), signature_algo: CERT_ALGO_RS_AV01, signature_format: KEY_ALGO_RSASHA256 } } }
    {
        let err_1 = try_auth(t, client_config)
        if err_1 != nil {
            t.fatalf("unable to dial remote side: %s", err_1)
        }
    }
}

export function test_keyboard_interactive_auth_early_fail(t: &testing::T) {
    const MAX_AUTH_TRIES = 2
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let server_config = &ServerConfig { max_auth_tries: MAX_AUTH_TRIES, keyboard_interactive_callback: function(c: ConnMetadata, client: KeyboardInteractiveChallenge) -> (&Permissions, Error) {
        return (nil, errors::new("keyboard-interactive auth failed"))
    }, password_callback: function(c_1: ConnMetadata, pass: [byte]) -> (&Permissions, Error) {
        if (pass as string) == client_password {
            return (nil, nil)
        }
        return (nil, errors::new("password auth failed"))
    } }
    server_config.add_host_key(test_signers["rsa"])
    let mutable server_done = Channel<struct {}>::new()
    concurrently { function() {
        defer function() {
            server_done.send(struct {} {})
        }()
        let (conn, chans, reqs, err_1) = new_server_conn(c2, server_config)
        if err_1 != nil {
            return
        }
        _ = conn.close()
        let mutable discarder_done = Channel<struct {}>::new()
        concurrently { function() {
            defer function() {
                discarder_done.send(struct {} {})
            }()
            discard_requests(reqs)
        }() }
        for new_channel in chans {
            new_channel.reject(PROHIBITED, "testserver not accepting requests")
        }
        discarder_done.receive()
    }() }
    let mutable password_callback_called = false
    let client_config = &ClientConfig { user: "testuser", auth: ([AuthMethod]) { retryable_auth_method(keyboard_interactive(function(name: string, instruction: string, questions: [string], echos: [boolean]) -> ([string], Error) {
        t.errorf("unexpected call to KeyboardInteractive()")
        return (([string]) { client_password }, nil)
    }), MAX_AUTH_TRIES), retryable_auth_method(password_callback(function() -> (string, Error) {
        t.logf("PasswordCallback()")
        password_callback_called = true
        return (client_password, nil)
    }), MAX_AUTH_TRIES) }, host_key_callback: insecure_ignore_host_key() }
    let (conn_1, _, _, _tmp) = new_client_conn(c1, "", client_config)
    err = _tmp
    if err != nil {
        t.errorf("unexpected NewClientConn() error: %v", err)
    }
    if conn_1 != nil {
        conn_1.close()
    }
    server_done.receive()
    if not password_callback_called {
        t.errorf("expected PasswordCallback() to be called")
    }
}
