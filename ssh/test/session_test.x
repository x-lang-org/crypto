// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build !windows && !js && !wasip1

module test

import bytes
import fmt
import io
import path.filepath
import regexp
import runtime
import strings
import testing
import "golang.org/x/crypto/ssh"

export function test_run_command_we_closed(t: &testing::T) {
    let server = new_server(t)
    let conn = server.dial(client_config())
    defer conn.close()
    let (session, mutable err) = conn.new_session()
    if err != nil {
        t.fatalf("session failed: %v", err)
    }
    err = session.shell()
    if err != nil {
        t.fatalf("shell failed: %v", err)
    }
    err = session.close()
    if err != nil {
        t.fatalf("shell failed: %v", err)
    }
}

export function test_func_large_read(t: &testing::T) {
    let server = new_server(t)
    let conn = server.dial(client_config())
    defer conn.close()
    let (session, mutable err) = conn.new_session()
    if err != nil {
        t.fatalf("unable to create new session: %s", err)
    }
    let (stdout, _tmp) = session.stdout_pipe()
    err = _tmp
    if err != nil {
        t.fatalf("unable to acquire stdout pipe: %s", err)
    }
    err = session.start("dd if=/dev/urandom bs=2048 count=1024")
    if err != nil {
        t.fatalf("unable to execute remote command: %s", err)
    }
    let buf = &bytes::Buffer {}
    let (n, _tmp_1) = io::copy(buf, stdout)
    err = _tmp_1
    if err != nil {
        t.fatalf("error reading from remote stdout: %s", err)
    }
    if n != (2048 * 1024) {
        t.fatalf("Expected %d bytes but read only %d from remote command", 2048, n)
    }
}

export function test_key_change(t: &testing::T) {
    let server = new_server(t)
    let mutable conf = client_config()
    let host_db = host_key_db()
    conf.host_key_callback = host_db.check
    conf.rekey_threshold = 1024
    let conn = server.dial(conf)
    defer conn.close()
    {
        let mutable i = 0
        while i < 4 {
            let (session, mutable err) = conn.new_session()
            if err != nil {
                t.fatalf("unable to create new session: %s", err)
            }
            let (stdout, _tmp) = session.stdout_pipe()
            err = _tmp
            if err != nil {
                t.fatalf("unable to acquire stdout pipe: %s", err)
            }
            err = session.start("dd if=/dev/urandom bs=1024 count=1")
            if err != nil {
                t.fatalf("unable to execute remote command: %s", err)
            }
            let buf = &bytes::Buffer {}
            let (n, _tmp_1) = io::copy(buf, stdout)
            err = _tmp_1
            if err != nil {
                t.fatalf("error reading from remote stdout: %s", err)
            }
            let want = (1024 as int64)
            if n != want {
                t.fatalf("Expected %d bytes but read only %d from remote command", want, n)
            }
            i += 1
        }
    }
    {
        let checks = host_db.check_count
        if checks != 1 {
            t.errorf("got %d host key checks, want 1", checks)
        }
    }
}

export function test_valid_terminal_mode(t: &testing::T) {
    if runtime::GOOS == "aix" {
        t.skipf("skipping on %s", runtime::GOOS)
    }
    let server = new_server(t)
    let conn = server.dial(client_config())
    defer conn.close()
    let (session, mutable err) = conn.new_session()
    if err != nil {
        t.fatalf("session failed: %v", err)
    }
    defer session.close()
    let (stdout, _tmp) = session.stdout_pipe()
    err = _tmp
    if err != nil {
        t.fatalf("unable to acquire stdout pipe: %s", err)
    }
    let (stdin, _tmp_1) = session.stdin_pipe()
    err = _tmp_1
    if err != nil {
        t.fatalf("unable to acquire stdin pipe: %s", err)
    }
    let tm = ssh::TerminalModes { ssh::ECHO: 0 }
    {
        err = session.request_pty("xterm", 80, 40, tm)
        if err != nil {
            t.fatalf("req-pty failed: %s", err)
        }
    }
    err = session.shell()
    if err != nil {
        t.fatalf("session failed: %s", err)
    }
    {
        let (_, mutable err_1) = io::write_string(stdin, "echo && echo SHELL $SHELL && stty -a && exit\n")
        if err_1 != nil {
            t.fatal(err_1)
        }
    }
    let buf = &strings::Builder {}
    {
        let (_, mutable err_2) = io::copy(buf, stdout)
        if err_2 != nil {
            t.fatalf("reading failed: %s", err_2)
        }
    }
    if testing::verbose() {
        t.logf("echo && echo SHELL $SHELL && stty -a && exit:\n%s", buf)
    }
    let shell_line = regexp::must_compile("(?m)^SHELL (.*)$").find_string_submatch(buf.string())
    if shell_line.length() != 2 {
        t.fatalf("missing output from echo SHELL $SHELL")
    }
    {
        let shell = filepath::base(strings::trim_space(shell_line[1]))
        when shell is {
            "sh" | "bash" => {
            }
            _ => {
                t.skipf("skipping test on non-Bourne shell %q", shell)
            }
        }
    }
    {
        let stty_output = buf.string()
        if not strings::contains(stty_output, "-echo ") {
            t.fatal("terminal mode failure: expected -echo in stty output")
        }
    }
}

function test_one_cipher(t: &testing::T, cipher: string, cipher_order: [string]) {
    let server = new_server(t)
    let mutable conf = client_config()
    conf.ciphers = ([string]) { cipher }
    conf.ciphers = conf.ciphers.extend(cipher_order)
    let (conn, mutable err) = server.try_dial(conf)
    if err != nil {
        t.fatalf("TryDial: %v", err)
    }
    defer conn.close()
    let num_bytes = 4096
    let (session, _tmp) = conn.new_session()
    err = _tmp
    if err != nil {
        t.fatalf("NewSession: %v", err)
    }
    let (out, _tmp_1) = session.output(fmt::sprintf("dd if=/dev/zero bs=%d count=1", num_bytes))
    err = _tmp_1
    if err != nil {
        t.fatalf("Output: %v", err)
    }
    if out.length() != num_bytes {
        t.fatalf("got %d bytes, want %d bytes", out.length(), num_bytes)
    }
    {
        let (_, _, mutable err_1) = conn.Conn.send_request("drop-me", false, ([byte])::with_length(num_bytes))
        if err_1 != nil {
            t.fatalf("SendRequest: %v", err_1)
        }
    }
}

let deprecated_ciphers = ([string]) { ssh::INSECURE_CIPHER_AES128_CBC, ssh::INSECURE_CIPHER_TRIPLE_DESCBC, ssh::INSECURE_CIPHER_RC4128, ssh::INSECURE_CIPHER_RC4256 }

export function test_ciphers(t: &testing::T) {
    let config: ssh::Config = ssh::Config {}
    config.set_defaults()
    let cipher_order = config.ciphers.extend(deprecated_ciphers)
    for ciph in cipher_order {
        t.run(ciph, function(t_1: &testing::T) {
            test_one_cipher(t_1, ciph, cipher_order)
        })
    }
}

export function test_client_auth_algorithms(t: &testing::T) {
    for key in ([string]) { "rsa", "ecdsa", "ed25519" } {
        t.run(key, function(t_1: &testing::T) {
            let server = new_server(t_1)
            let mutable conf = client_config()
            conf.set_defaults()
            conf.auth = ([ssh::AuthMethod]) { ssh::public_keys(test_signers[key]) }
            let (conn, err) = server.try_dial(conf)
            if err == nil {
                conn.close()
            } else {
                t_1.errorf("failed for key %q", key)
            }
        })
    }
}

export function test_client_auth_disconnect(t: &testing::T) {
    const PRIV_KEY_DATA = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABFwAAAAdzc2gtcn\nNhAAAAAwEAAQAAAQEAwV1Zg3MqX27nIQQNWd8V09P4q4F1fx7H2xNJdL3Yg3y91GFLJ92+\n0IiGV8n1VMGL/71PPhzyqBpUYSTpWjiU2JZSfA+iTg1GJBcOaEOA6vrXsTtXTHZ//mOT4d\nmlvuP4+9NqfCBLGXN7ZJpT+amkD8AVW9YW9QN3ipY61ZWxPaAocVpDd8rVgJTk54KvaPa7\nt4ddOSQDQq61aubIDR1Z3P+XjkB4piWOsbck3HJL+veTALy12C09tAhwUnZUAXS+DjhxOL\nxpDVclF/yXYhAvBvsjwyk/OC3+nK9F799hpQZsjxmbP7oN+tGwz06BUcAKi7u7QstENvvk\n85SDZy1q1QAAA/A7ylbJO8pWyQAAAAdzc2gtcnNhAAABAQDBXVmDcypfbuchBA1Z3xXT0/\nirgXV/HsfbE0l0vdiDfL3UYUsn3b7QiIZXyfVUwYv/vU8+HPKoGlRhJOlaOJTYllJ8D6JO\nDUYkFw5oQ4Dq+texO1dMdn/+Y5Ph2aW+4/j702p8IEsZc3tkmlP5qaQPwBVb1hb1A3eKlj\nrVlbE9oChxWkN3ytWAlOTngq9o9ru3h105JANCrrVq5sgNHVnc/5eOQHimJY6xtyTcckv6\n95MAvLXYLT20CHBSdlQBdL4OOHE4vGkNVyUX/JdiEC8G+yPDKT84Lf6cr0Xv32GlBmyPGZ\ns/ug360bDPToFRwAqLu7tCy0Q2++TzlINnLWrVAAAAAwEAAQAAAQAIvPDHMiyIxgCksGPF\nuyv9F9U4XjVip8/abE9zkAMJWW5++wuT/bRlBOUPRrWIXZEM9ETbtsqswo3Wxah+7CjRIH\nqR7SdFlYTP1jPk4yIKXF4OvggBUPySkMpAGJ9hwOMW8Ymcb4gn77JJ4aMoWIcXssje+XiC\n8iO+4UWU3SV2i6K7flK1UDCI5JVCyBr3DVf3QhMOgvwJl9TgD7FzWy1hkjuZq/Pzdv+fA2\nOfrUFiSukLNolidNoI9+KWa1yxixE+B2oN4Xan3ZbqGbL6Wc1dB+K9h/bNcu+SKf7fXWRi\n/vVG44A61xGDZzen1+eQlqFp7narkKXoaU71+45VXDThAAAAgBPWUdQykEEm0yOS6hPIW+\nhS8z1LXWGTEcag9fMwJXKE7cQFO3LEk+dXMbClHdhD/ydswOZYGSNepxwvmo/a5LiO2ulp\nW+5tnsNhcK3skdaf71t+boUEXBNZ6u3WNTkU7tDN8h9tebI+xlNceDGSGjOlNoHQVMKZdA\nW9TA4ZqXUPAAAAgQDWU0UZVOSCAOODPz4PYsbFKdCfXNP8O4+t9txyc9E3hsLAsVs+CpVX\nGr219MGLrublzAxojipyzuQb6Tp1l9nsu7VkcBrPL8I1tokz0AyTnmNF3A9KszBal7gGNS\na2qYuf6JO4cub1KzonxUJQHZPZq9YhCxOtDwTd+uyHZiPy9QAAAIEA5vayd+nfVJgCKTdf\nz5MFsxBSUj/cAYg7JYPS/0bZ5bEkLosL22wl5Tm/ZftJa8apkyBPhguAWt6jEWLoDiK+kn\nFv0SaEq1HUdXgWmISVnWzv2pxdAtq/apmbxTg3iIJyrAwEDo13iImR3k6rNPx1m3i/jX56\nHLcvWM4Y6bFzbGEAAAA0U3RhdGljIFJTQSBrZXkgZm9yIGdvbGFuZy5vcmcveC9jcnlwdG\n8vc3NoIHVuaXQgdGVzdAECAwQFBgc=\n-----END OPENSSH PRIVATE KEY-----"
    let (signer, mutable err) = ssh::parse_private_key((PRIV_KEY_DATA as [byte]))
    if err != nil {
        t.fatalf("failed to create signer from key: %v", err)
    }
    let server = new_server_for_config(t, "MaxAuthTries", ({string: string})::new())
    let mutable password_callback_called = false
    let mutable config = client_config()
    config.auth = ([ssh::AuthMethod]) { ssh::password_callback(function() -> (string, Error) {
        password_callback_called = true
        return ("notaverygoodpassword", nil)
    }), ssh::public_keys_callback(function() -> ([ssh::Signer], Error) {
        t.errorf("unexpected call to PublicKeysCallback()")
        return (([ssh::Signer]) { signer }, nil)
    }) }
    let (client, _tmp) = server.try_dial(config)
    err = _tmp
    if err == nil {
        t.errorf("expected TryDial() to fail")
        _ = client.close()
    }
    if not password_callback_called {
        t.errorf("expected PasswordCallback() to be called")
    }
}
