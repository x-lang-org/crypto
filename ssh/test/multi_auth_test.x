// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Tests for ssh client multi-auth
//
// These tests run a simple go ssh client against OpenSSH server
// over unix domain sockets. The tests use multiple combinations
// of password, keyboard-interactive and publickey authentication
// methods.
//
// A wrapper library for making sshd PAM authentication use test
// passwords is required in ./sshd_test_pw.so. If the library does
// not exist these tests will be skipped. See compile instructions
// (for linux) in file ./sshd_test_pw.c.

//x:build linux

module test

import fmt
import strings
import testing
import "golang.org/x/crypto/ssh"

// test cases
struct MultiAuthTestCase {
    auth_methods: [string],
    expected_password_cbs: integer,
    expected_kbd_int_cbs: integer,
}

// test context
struct MultiAuthTestCtx {
    password: string,
    num_password_cbs: integer,
    num_kbd_int_cbs: integer,
}

// create test context
function new_multi_auth_test_ctx(t: &testing::T) -> &MultiAuthTestCtx {
    let (password, err) = random_password()
    if err != nil {
        t.fatalf("Failed to generate random test password: %s", err.error())
    }
    return &MultiAuthTestCtx { password: password }
}

// password callback
function (mutable ctx: &MultiAuthTestCtx).password_cb() -> (string, Error) {
    ctx.num_password_cbs += 1
    return (ctx.password, nil)
}

// keyboard-interactive callback
function (mutable ctx: &MultiAuthTestCtx).kbd_int_cb(user: string, instruction: string, questions: [string], echos: [boolean]) -> ([string], Error) {
    if questions.length() == 0 {
        return (nil, nil)
    }
    ctx.num_kbd_int_cbs += 1
    if questions.length() == 1 {
        return (([string]) { ctx.password }, nil)
    }
    return (nil, fmt::errorf("unsupported keyboard-interactive flow"))
}

// TestMultiAuth runs several subtests for different combinations of password, keyboard-interactive and publickey authentication methods
export function test_multi_auth(t: &testing::T) {
    let test_cases = ([MultiAuthTestCase]) { MultiAuthTestCase { auth_methods: ([string]) { "password", "publickey" }, expected_password_cbs: 1 }, MultiAuthTestCase { auth_methods: ([string]) { "keyboard-interactive", "publickey" }, expected_kbd_int_cbs: 1 }, MultiAuthTestCase { auth_methods: ([string]) { "publickey", "password" }, expected_password_cbs: 1 }, MultiAuthTestCase { auth_methods: ([string]) { "publickey", "keyboard-interactive" }, expected_kbd_int_cbs: 1 }, MultiAuthTestCase { auth_methods: ([string]) { "password", "password" }, expected_password_cbs: 2 } }
    for test_case in test_cases {
        t.run(strings::join(test_case.auth_methods, ","), function(t_1: &testing::T) {
            let ctx = new_multi_auth_test_ctx(t_1)
            let server = new_server_for_config(t_1, "MultiAuth", ({string: string}) { "AuthMethods": strings::join(test_case.auth_methods, ",") })
            let mutable client_config_1 = client_config()
            server.set_test_password(client_config_1.user, ctx.password)
            let public_key_auth_method = client_config_1.auth[0]
            client_config_1.auth = nil
            for auth_method in test_case.auth_methods {
                when auth_method is {
                    "publickey" => {
                        client_config_1.auth = client_config_1.auth.appending(public_key_auth_method)
                    }
                    "password" => {
                        client_config_1.auth = client_config_1.auth.appending(ssh::retryable_auth_method(ssh::password_callback(ctx.password_cb), 5))
                    }
                    "keyboard-interactive" => {
                        client_config_1.auth = client_config_1.auth.appending(ssh::retryable_auth_method(ssh::keyboard_interactive(ctx.kbd_int_cb), 5))
                    }
                    _ => {
                        t_1.fatalf("Unknown authentication method %s", auth_method)
                    }
                }
            }
            let conn = server.dial(client_config_1)
            defer conn.close()
            if ctx.num_password_cbs != test_case.expected_password_cbs {
                t_1.fatalf("passwordCallback was called %d times, expected %d times", ctx.num_password_cbs, test_case.expected_password_cbs)
            }
            if ctx.num_kbd_int_cbs != test_case.expected_kbd_int_cbs {
                t_1.fatalf("keyboardInteractiveCallback was called %d times, expected %d times", ctx.num_kbd_int_cbs, test_case.expected_kbd_int_cbs)
            }
        })
    }
}
