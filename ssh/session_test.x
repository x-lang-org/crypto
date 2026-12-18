// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import bytes
import crypto.rand as crypto_rand
import errors
import io
import math.rand
import net
import strings
import sync
import testing
import "golang.org/x/crypto/ssh/terminal"
import time

type ServerType = (Channel, Channel<&Request>, &testing::T) -> unit

// dial constructs a new test server and returns a *ClientConn.
function dial_1(handler: ServerType, t: &testing::T) -> &Client {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    let wg: sync::WaitGroup = sync::WaitGroup {}
    t.cleanup(wg.wait)
    wg.add(1)
    concurrently { function() {
        defer function() {
            c1.close()
            wg.done()
        }()
        let conf = ServerConfig { no_client_auth: true }
        conf.add_host_key(test_signers["rsa"])
        let (conn, chans, reqs, err_1) = new_server_conn(c1, &conf)
        if err_1 != nil {
            t.errorf("Unable to handshake: %v", err_1)
            return
        }
        wg.add(1)
        concurrently { function() {
            discard_requests(reqs)
            wg.done()
        }() }
        for new_ch in chans {
            if new_ch.channel_type() != "session" {
                new_ch.reject(UNKNOWN_CHANNEL_TYPE, "unknown channel type")
                continue
            }
            let (ch, in_reqs, err_2) = new_ch.accept()
            if err_2 != nil {
                t.errorf("Accept: %v", err_2)
                continue
            }
            wg.add(1)
            concurrently { function() {
                handler(ch, in_reqs, t)
                wg.done()
            }() }
        }
        {
            let err_3 = conn.wait()
            if err_3 != io::eof {
                t.logf("server exit reason: %v", err_3)
            }
        }
    }() }
    let config = &ClientConfig { user: "testuser", host_key_callback: insecure_ignore_host_key() }
    let (conn_1, chans_1, reqs_1, _tmp) = new_client_conn(c2, "", config)
    err = _tmp
    if err != nil {
        t.fatalf("unable to dial remote side: %v", err)
    }
    return new_client(conn_1, chans_1, reqs_1)
}

// Test a simple string is returned to session.Stdout.
export function test_session_shell(t: &testing::T) {
    let conn = dial_1(shell_handler, t)
    defer conn.close()
    let (mutable session, err) = conn.new_session()
    if err != nil {
        t.fatalf("Unable to request new session: %v", err)
    }
    defer session.close()
    let stdout = &bytes::Buffer {}
    session.stdout_field = stdout
    {
        let err_1 = session.shell()
        if err_1 != nil {
            t.fatalf("Unable to execute command: %s", err_1)
        }
    }
    {
        let err_2 = session.wait()
        if err_2 != nil {
            t.fatalf("Remote command did not exit cleanly: %v", err_2)
        }
    }
    let actual = stdout.string()
    if actual != "golang" {
        t.fatalf("Remote shell did not return expected string: expected=golang, actual=%s", actual)
    }
}

// Test a simple string is returned via StdoutPipe.
export function test_session_stdout_pipe(t: &testing::T) {
    let conn = dial_1(shell_handler, t)
    defer conn.close()
    let (session, mutable err) = conn.new_session()
    if err != nil {
        t.fatalf("Unable to request new session: %v", err)
    }
    defer session.close()
    let (stdout, _tmp) = session.stdout_pipe()
    err = _tmp
    if err != nil {
        t.fatalf("Unable to request StdoutPipe(): %v", err)
    }
    let buf: bytes::Buffer = bytes::Buffer {}
    {
        let mutable err_1 = session.shell()
        if err_1 != nil {
            t.fatalf("Unable to execute command: %v", err_1)
        }
    }
    let mutable done = Channel<boolean>::new(1)
    concurrently { function() {
        {
            let (_, err_2) = io::copy(&buf, stdout)
            if err_2 != nil {
                t.errorf("Copy of stdout failed: %v", err_2)
            }
        }
        done.send(true)
    }() }
    {
        let mutable err_3 = session.wait()
        if err_3 != nil {
            t.fatalf("Remote command did not exit cleanly: %v", err_3)
        }
    }
    done.receive()
    let actual = buf.string()
    if actual != "golang" {
        t.fatalf("Remote shell did not return expected string: expected=golang, actual=%s", actual)
    }
}

// Test that a simple string is returned via the Output helper,
// and that stderr is discarded.
export function test_session_output(t: &testing::T) {
    let conn = dial_1(fixed_output_handler, t)
    defer conn.close()
    let (session, mutable err) = conn.new_session()
    if err != nil {
        t.fatalf("Unable to request new session: %v", err)
    }
    defer session.close()
    let (buf, _tmp) = session.output("")
    err = _tmp
    if err != nil {
        t.error("Remote command did not exit cleanly:", err)
    }
    let w = "this-is-stdout."
    let g = (buf as string)
    if g != w {
        t.error("Remote command did not return expected string:")
        t.logf("want %q", w)
        t.logf("got  %q", g)
    }
}

// Test that both stdout and stderr are returned
// via the CombinedOutput helper.
export function test_session_combined_output(t: &testing::T) {
    let conn = dial_1(fixed_output_handler, t)
    defer conn.close()
    let (session, mutable err) = conn.new_session()
    if err != nil {
        t.fatalf("Unable to request new session: %v", err)
    }
    defer session.close()
    let (buf, _tmp) = session.combined_output("")
    err = _tmp
    if err != nil {
        t.error("Remote command did not exit cleanly:", err)
    }
    const STDOUT = "this-is-stdout."
    const STDERR = "this-is-stderr."
    let g = (buf as string)
    if (g != (STDOUT + STDERR)) and (g != (STDERR + STDOUT)) {
        t.error("Remote command did not return expected string:")
        t.logf("want %q, or %q", STDOUT + STDERR, STDERR + STDOUT)
        t.logf("got  %q", g)
    }
}

// Test non-0 exit status is returned correctly.
export function test_exit_status_non_zero(t: &testing::T) {
    let conn = dial_1(exit_status_non_zero_handler, t)
    defer conn.close()
    let (session, mutable err) = conn.new_session()
    if err != nil {
        t.fatalf("Unable to request new session: %v", err)
    }
    defer session.close()
    {
        let mutable err_1 = session.shell()
        if err_1 != nil {
            t.fatalf("Unable to execute command: %v", err_1)
        }
    }
    err = session.wait()
    if err == nil {
        t.fatalf("expected command to fail but it didn't")
    }
    let (e, ok) = try_as<&ExitError>(err)
    if not ok {
        t.fatalf("expected *ExitError but got %T", err)
    }
    if e.exit_status() != 15 {
        t.fatalf("expected command to exit with 15 but got %v", e.exit_status())
    }
}

// Test 0 exit status is returned correctly.
export function test_exit_status_zero(t: &testing::T) {
    let conn = dial_1(exit_status_zero_handler, t)
    defer conn.close()
    let (session, mutable err) = conn.new_session()
    if err != nil {
        t.fatalf("Unable to request new session: %v", err)
    }
    defer session.close()
    {
        let mutable err_1 = session.shell()
        if err_1 != nil {
            t.fatalf("Unable to execute command: %v", err_1)
        }
    }
    err = session.wait()
    if err != nil {
        t.fatalf("expected nil but got %v", err)
    }
}

// Test exit signal and status are both returned correctly.
export function test_exit_signal_and_status(t: &testing::T) {
    let conn = dial_1(exit_signal_and_status_handler, t)
    defer conn.close()
    let (session, mutable err) = conn.new_session()
    if err != nil {
        t.fatalf("Unable to request new session: %v", err)
    }
    defer session.close()
    {
        let mutable err_1 = session.shell()
        if err_1 != nil {
            t.fatalf("Unable to execute command: %v", err_1)
        }
    }
    err = session.wait()
    if err == nil {
        t.fatalf("expected command to fail but it didn't")
    }
    let (e, ok) = try_as<&ExitError>(err)
    if not ok {
        t.fatalf("expected *ExitError but got %T", err)
    }
    if (e.signal() != "TERM") or (e.exit_status() != 15) {
        t.fatalf("expected command to exit with signal TERM and status 15 but got signal %s and status %v", e.signal(), e.exit_status())
    }
}

// Test exit signal and status are both returned correctly.
export function test_known_exit_signal_only(t: &testing::T) {
    let conn = dial_1(exit_signal_handler, t)
    defer conn.close()
    let (session, mutable err) = conn.new_session()
    if err != nil {
        t.fatalf("Unable to request new session: %v", err)
    }
    defer session.close()
    {
        let mutable err_1 = session.shell()
        if err_1 != nil {
            t.fatalf("Unable to execute command: %v", err_1)
        }
    }
    err = session.wait()
    if err == nil {
        t.fatalf("expected command to fail but it didn't")
    }
    let (e, ok) = try_as<&ExitError>(err)
    if not ok {
        t.fatalf("expected *ExitError but got %T", err)
    }
    if (e.signal() != "TERM") or (e.exit_status() != 143) {
        t.fatalf("expected command to exit with signal TERM and status 143 but got signal %s and status %v", e.signal(), e.exit_status())
    }
}

// Test exit signal and status are both returned correctly.
export function test_unknown_exit_signal(t: &testing::T) {
    let conn = dial_1(exit_signal_unknown_handler, t)
    defer conn.close()
    let (session, mutable err) = conn.new_session()
    if err != nil {
        t.fatalf("Unable to request new session: %v", err)
    }
    defer session.close()
    {
        let mutable err_1 = session.shell()
        if err_1 != nil {
            t.fatalf("Unable to execute command: %v", err_1)
        }
    }
    err = session.wait()
    if err == nil {
        t.fatalf("expected command to fail but it didn't")
    }
    let (e, ok) = try_as<&ExitError>(err)
    if not ok {
        t.fatalf("expected *ExitError but got %T", err)
    }
    if (e.signal() != "SYS") or (e.exit_status() != 128) {
        t.fatalf("expected command to exit with signal SYS and status 128 but got signal %s and status %v", e.signal(), e.exit_status())
    }
}

export function test_exit_signal_sanitizes_error(t: &testing::T) {
    const SIGNAL = "TERM\x1b[2J"
    const ERRMSG = "bye\r\n\x1b]0;title\a"
    let conn = dial_1(function(ch: Channel, in: Channel<&Request>, t_1: &testing::T) {
        defer ch.close()
        let shell = new_server_shell(ch, in, "> ")
        read_line(shell, t_1)
        let sig = ExitSignalMsg { signal: SIGNAL, errmsg: ERRMSG }
        {
            let (_, err) = ch.send_request("exit-signal", false, marshal(&sig))
            if err != nil {
                t_1.errorf("unable to send signal: %v", err)
            }
        }
    }, t)
    defer conn.close()
    let (session, mutable err_1) = conn.new_session()
    if err_1 != nil {
        t.fatalf("Unable to request new session: %v", err_1)
    }
    defer session.close()
    {
        let mutable err_2 = session.shell()
        if err_2 != nil {
            t.fatalf("Unable to execute command: %v", err_2)
        }
    }
    err_1 = session.wait()
    let (e, ok) = try_as<&ExitError>(err_1)
    if not ok {
        t.fatalf("expected *ExitError but got %T", err_1)
    }
    if (e.signal() != SIGNAL) or (e.msg() != ERRMSG) {
        t.errorf("got signal %q and msg %q, want %q and %q", e.signal(), e.msg(), SIGNAL, ERRMSG)
    }
    let got = e.error()
    let want = "Process exited with status 128 from signal \"TERM\\x1b[2J\". Reason was: \"bye\\r\\n\\x1b]0;title\\a\""
    if got != want {
        t.errorf("got %q, want %q", got, want)
    }
    {
        let bad = "\n\r\a\x1b"
        if strings::contains_any(got, bad) {
            t.errorf("got %q, want none of %q", got, bad)
        }
    }
}

export function test_exit_without_status_or_signal(t: &testing::T) {
    let conn = dial_1(exit_without_signal_or_status, t)
    defer conn.close()
    let (session, mutable err) = conn.new_session()
    if err != nil {
        t.fatalf("Unable to request new session: %v", err)
    }
    defer session.close()
    {
        let mutable err_1 = session.shell()
        if err_1 != nil {
            t.fatalf("Unable to execute command: %v", err_1)
        }
    }
    err = session.wait()
    if err == nil {
        t.fatalf("expected command to fail but it didn't")
    }
    {
        let (_, ok) = try_as<&ExitMissingError>(err)
        if not ok {
            t.fatalf("got %T want *ExitMissingError", err)
        }
    }
}

export function test_exit_status_short_payload(t: &testing::T) {
    for payload in ([[byte]]) { nil, ([byte]) { 0 }, ([byte]) { 0, 0 }, ([byte]) { 0, 0, 0 } } {
        let conn = dial_1(exit_status_short_payload_handler(payload), t)
        let (session, mutable err) = conn.new_session()
        if err != nil {
            t.fatalf("unable to request new session: %v", err)
        }
        {
            let mutable err_1 = session.shell()
            if err_1 != nil {
                t.fatalf("unable to execute command: %v", err_1)
            }
        }
        err = session.wait()
        if err == nil {
            t.fatalf("expected error for payload length %d", payload.length())
        }
        session.close()
        conn.close()
    }
}

// windowTestBytes is the number of bytes that we'll send to the SSH server.
const WINDOW_TEST_BYTES = 16000 * 200

// TestServerWindow writes random data to the server. The server is expected to echo
// the same data back, which is compared against the original.
export function test_server_window(t: &testing::T) {
    let orig_buf = bytes::new_buffer(([byte])::with_capacity(WINDOW_TEST_BYTES))
    io::copy_n(orig_buf, crypto_rand::reader, WINDOW_TEST_BYTES)
    let orig_bytes = orig_buf.bytes()
    let conn = dial_1(echo_handler, t)
    defer conn.close()
    let (session, mutable err) = conn.new_session()
    if err != nil {
        t.fatal(err)
    }
    defer session.close()
    let (server_stdin, _tmp) = session.stdin_pipe()
    err = _tmp
    if err != nil {
        t.fatalf("StdinPipe failed: %v", err)
    }
    let mutable result = Channel<[byte]>::new()
    concurrently { function() {
        defer close(result)
        let echoed_buf = bytes::new_buffer(([byte])::with_capacity(WINDOW_TEST_BYTES))
        let (server_stdout, mutable err_1) = session.stdout_pipe()
        if err_1 != nil {
            t.errorf("StdoutPipe failed: %v", err_1)
            return
        }
        let (n, _tmp_1) = copy_n_randomly("stdout", echoed_buf, server_stdout, WINDOW_TEST_BYTES)
        err_1 = _tmp_1
        if (err_1 != nil) and (err_1 != io::eof) {
            t.errorf("Read only %d bytes from server, expected %d: %v", n, WINDOW_TEST_BYTES, err_1)
        }
        result.send(echoed_buf.bytes())
    }() }
    let (written, _tmp_2) = copy_n_randomly("stdin", server_stdin, orig_buf, WINDOW_TEST_BYTES)
    err = _tmp_2
    if err != nil {
        t.errorf("failed to copy origBuf to serverStdin: %v", err)
    } else if written != WINDOW_TEST_BYTES {
        t.errorf("Wrote only %d of %d bytes to server", written, WINDOW_TEST_BYTES)
    }
    let echoed_bytes = result.receive()
    if not bytes::equal(orig_bytes, echoed_bytes) {
        t.fatalf("Echoed buffer differed from original, orig %d, echoed %d", orig_bytes.length(), echoed_bytes.length())
    }
}

// Verify the client can handle a keepalive packet from the server.
export function test_client_handles_keepalives(t: &testing::T) {
    let conn = dial_1(channel_keepalive_sender, t)
    defer conn.close()
    let (session, mutable err) = conn.new_session()
    if err != nil {
        t.fatal(err)
    }
    defer session.close()
    {
        let mutable err_1 = session.shell()
        if err_1 != nil {
            t.fatalf("Unable to execute command: %v", err_1)
        }
    }
    err = session.wait()
    if err != nil {
        t.fatalf("expected nil but got: %v", err)
    }
}

struct ExitStatusMsg {
    export status: uint32 `json:"Status" xml:"Status,xdefault"`,
}

struct ExitSignalMsg {
    export signal: string `json:"Signal" xml:"Signal,xdefault"`,
    export core_dumped: boolean `json:"CoreDumped" xml:"CoreDumped,xdefault"`,
    export errmsg: string `json:"Errmsg" xml:"Errmsg,xdefault"`,
    export lang: string `json:"Lang" xml:"Lang,xdefault"`,
}

function handle_terminal_requests(in: Channel<&Request>) {
    for req in in {
        let mutable ok = false
        when req.type is {
            "shell" => {
                ok = true
                if req.payload.length() > 0 {
                    ok = false
                }
            }
            "env" => {
                ok = true
            }
        }
        req.reply(ok, nil)
    }
}

function new_server_shell(ch: Channel, in: Channel<&Request>, prompt: string) -> &terminal::Terminal {
    let term = terminal::new_terminal(ch, prompt)
    concurrently { handle_terminal_requests(in) }
    return term
}

function exit_status_zero_handler(ch: Channel, in: Channel<&Request>, t: &testing::T) {
    defer ch.close()
    let shell = new_server_shell(ch, in, "> ")
    read_line(shell, t)
    send_status(0, ch, t)
}

function exit_status_non_zero_handler(ch: Channel, in: Channel<&Request>, t: &testing::T) {
    defer ch.close()
    let shell = new_server_shell(ch, in, "> ")
    read_line(shell, t)
    send_status(15, ch, t)
}

function exit_signal_and_status_handler(ch: Channel, in: Channel<&Request>, t: &testing::T) {
    defer ch.close()
    let shell = new_server_shell(ch, in, "> ")
    read_line(shell, t)
    send_status(15, ch, t)
    send_signal("TERM", ch, t)
}

function exit_signal_handler(ch: Channel, in: Channel<&Request>, t: &testing::T) {
    defer ch.close()
    let shell = new_server_shell(ch, in, "> ")
    read_line(shell, t)
    send_signal("TERM", ch, t)
}

function exit_signal_unknown_handler(ch: Channel, in: Channel<&Request>, t: &testing::T) {
    defer ch.close()
    let shell = new_server_shell(ch, in, "> ")
    read_line(shell, t)
    send_signal("SYS", ch, t)
}

function exit_without_signal_or_status(ch: Channel, in: Channel<&Request>, t: &testing::T) {
    defer ch.close()
    let shell = new_server_shell(ch, in, "> ")
    read_line(shell, t)
}

function exit_status_short_payload_handler(payload: [byte]) -> ServerType {
    return function(ch: Channel, in: Channel<&Request>, t: &testing::T) {
        defer ch.close()
        let shell = new_server_shell(ch, in, "> ")
        read_line(shell, t)
        {
            let (_, err) = ch.send_request("exit-status", false, payload)
            if err != nil {
                t.errorf("unable to send status: %v", err)
            }
        }
    }
}

function shell_handler(ch: Channel, in: Channel<&Request>, t: &testing::T) {
    defer ch.close()
    let shell = new_server_shell(ch, in, "golang")
    read_line(shell, t)
    send_status(0, ch, t)
}

// Ignores the command, writes fixed strings to stderr and stdout.
// Strings are "this-is-stdout." and "this-is-stderr.".
function fixed_output_handler(ch: Channel, in: Channel<&Request>, t: &testing::T) {
    defer ch.close()
    let (_, mutable err) = ch.read(nil)
    let (req, ok) = in.receive()
    if not ok {
        t.fatalf("error: expected channel request, got: %#v", err)
        return
    }
    req.reply(true, nil)
    (_, err) = io::write_string(ch, "this-is-stdout.")
    if err != nil {
        t.fatalf("error writing on server: %v", err)
    }
    (_, err) = io::write_string(ch.stderr(), "this-is-stderr.")
    if err != nil {
        t.fatalf("error writing on server: %v", err)
    }
    send_status(0, ch, t)
}

function read_line(shell: &terminal::Terminal, t: &testing::T) {
    {
        let (_, err) = shell.read_line()
        if (err != nil) and (err != io::eof) {
            t.errorf("unable to read line: %v", err)
        }
    }
}

function send_status(status: uint32, ch: Channel, t: &testing::T) {
    let msg = ExitStatusMsg { status: status }
    {
        let (_, err) = ch.send_request("exit-status", false, marshal(&msg))
        if err != nil {
            t.errorf("unable to send status: %v", err)
        }
    }
}

function send_signal(signal: string, ch: Channel, t: &testing::T) {
    let sig = ExitSignalMsg { signal: signal, core_dumped: false, errmsg: "Process terminated", lang: "en-GB-oed" }
    {
        let (_, err) = ch.send_request("exit-signal", false, marshal(&sig))
        if err != nil {
            t.errorf("unable to send signal: %v", err)
        }
    }
}

function discard_handler(ch: Channel, t: &testing::T) {
    defer ch.close()
    io::copy(io::discard, ch)
}

function echo_handler(ch: Channel, in: Channel<&Request>, t: &testing::T) {
    defer ch.close()
    {
        let (n, err) = copy_n_randomly("echohandler", ch, ch, WINDOW_TEST_BYTES)
        if err != nil {
            t.errorf("short write, wrote %d, expected %d: %v ", n, WINDOW_TEST_BYTES, err)
        }
    }
}

// copyNRandomly copies n bytes from src to dst. It uses a variable, and random,
// buffer size to exercise more code paths.
function copy_n_randomly(title: string, dst: io::Writer, src: io::Reader, n: integer) -> (integer, Error) {
    let buf = ([byte])::with_length(32 * 1024)
    let mutable written: integer = 0
    let mutable remaining = n
    while remaining > 0 {
        let mutable l = rand::intn(1 << 15)
        if remaining < l {
            l = remaining
        }
        let (nr, er) = src.read(buf[..<l])
        let (nw, ew) = dst.write(buf[..<nr])
        remaining -= nw
        written += nw
        if ew != nil {
            return (written, ew)
        }
        if nr != nw {
            return (written, io::err_short_write)
        }
        if (er != nil) and (er != io::eof) {
            return (written, er)
        }
    }
    return (written, nil)
}

function channel_keepalive_sender(ch: Channel, in: Channel<&Request>, t: &testing::T) {
    defer ch.close()
    let shell = new_server_shell(ch, in, "> ")
    read_line(shell, t)
    {
        let (_, err) = ch.send_request("keepalive@openssh.com", true, nil)
        if err != nil {
            t.errorf("unable to send channel keepalive request: %v", err)
        }
    }
    send_status(0, ch, t)
}

export function test_client_write_eof(t: &testing::T) {
    let conn = dial_1(simple_echo_handler, t)
    defer conn.close()
    let (session, mutable err) = conn.new_session()
    if err != nil {
        t.fatal(err)
    }
    defer session.close()
    let (stdin, _tmp) = session.stdin_pipe()
    err = _tmp
    if err != nil {
        t.fatalf("StdinPipe failed: %v", err)
    }
    let (stdout, _tmp_1) = session.stdout_pipe()
    err = _tmp_1
    if err != nil {
        t.fatalf("StdoutPipe failed: %v", err)
    }
    let data = ("0000" as [byte])
    (_, err) = stdin.write(data)
    if err != nil {
        t.fatalf("Write failed: %v", err)
    }
    stdin.close()
    let (res, _tmp_2) = io::read_all(stdout)
    err = _tmp_2
    if err != nil {
        t.fatalf("Read failed: %v", err)
    }
    if not bytes::equal(data, res) {
        t.fatalf("Read differed from write, wrote: %v, read: %v", data, res)
    }
}

function simple_echo_handler(ch: Channel, in: Channel<&Request>, t: &testing::T) {
    defer ch.close()
    let (data, mutable err) = io::read_all(ch)
    if err != nil {
        t.errorf("handler read error: %v", err)
    }
    (_, err) = ch.write(data)
    if err != nil {
        t.errorf("handler write error: %v", err)
    }
}

export function test_session_id(t: &testing::T) {
    let (c1, c2, err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let mutable server_id = Channel<[byte]>::new(1)
    let mutable client_id = Channel<[byte]>::new(1)
    let server_conf = &ServerConfig { no_client_auth: true }
    server_conf.add_host_key(test_signers["ecdsa"])
    let client_conf = &ClientConfig { host_key_callback: insecure_ignore_host_key(), user: "user" }
    let wg: sync::WaitGroup = sync::WaitGroup {}
    t.cleanup(wg.wait)
    let mutable srv_err_ch = Channel<Error>::new(1)
    wg.add(1)
    concurrently { function() {
        defer wg.done()
        let (conn, chans, reqs, err_1) = new_server_conn(c1, server_conf)
        srv_err_ch.send(err_1)
        if err_1 != nil {
            return
        }
        server_id.send(conn.session_id())
        wg.add(1)
        concurrently { function() {
            discard_requests(reqs)
            wg.done()
        }() }
        for ch in chans {
            ch.reject(PROHIBITED, "")
        }
    }() }
    let mutable cli_err_ch = Channel<Error>::new(1)
    wg.add(1)
    concurrently { function() {
        defer wg.done()
        let (conn_1, chans_1, reqs_1, err_2) = new_client_conn(c2, "", client_conf)
        cli_err_ch.send(err_2)
        if err_2 != nil {
            return
        }
        client_id.send(conn_1.session_id())
        wg.add(1)
        concurrently { function() {
            discard_requests(reqs_1)
            wg.done()
        }() }
        for ch_1 in chans_1 {
            ch_1.reject(PROHIBITED, "")
        }
    }() }
    {
        let err_3 = srv_err_ch.receive()
        if err_3 != nil {
            t.fatalf("server handshake: %v", err_3)
        }
    }
    {
        let err_4 = cli_err_ch.receive()
        if err_4 != nil {
            t.fatalf("client handshake: %v", err_4)
        }
    }
    let s = server_id.receive()
    let c = client_id.receive()
    if not bytes::equal(s, c) {
        t.errorf("server session ID (%x) != client session ID (%x)", s, c)
    } else if s.length() == 0 {
        t.errorf("client and server SessionID were empty.")
    }
}

struct NoReadConn {
    read_seen: boolean,
    export Conn: net::Conn,
}

export function (recv_target: NoReadConn).local_addr() -> net::Addr {
    return recv_target.Conn.local_addr()
}

export function (recv_target: NoReadConn).remote_addr() -> net::Addr {
    return recv_target.Conn.remote_addr()
}

export function (recv_target: NoReadConn).set_deadline(t: time::Time) -> Error {
    return recv_target.Conn.set_deadline(t)
}

export function (recv_target: NoReadConn).set_read_deadline(t: time::Time) -> Error {
    return recv_target.Conn.set_read_deadline(t)
}

export function (recv_target: NoReadConn).set_write_deadline(t: time::Time) -> Error {
    return recv_target.Conn.set_write_deadline(t)
}

export function (recv_target: NoReadConn).write(b: [byte]) -> (integer, Error) {
    return recv_target.Conn.write(b)
}

export function (c: &NoReadConn).close() -> Error {
    return nil
}

export function (mutable c: &NoReadConn).read(b: [byte]) -> (integer, Error) {
    c.read_seen = true
    return (0, errors::new("noReadConn error"))
}

export function test_invalid_server_configuration(t: &testing::T) {
    let (c1, c2, err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let serve_conn = NoReadConn { Conn: c1 }
    let server_conf = &ServerConfig {}
    new_server_conn(&serve_conn, server_conf)
    if serve_conn.read_seen {
        t.fatalf("NewServerConn attempted to Read() from Conn while configuration is missing host key")
    }
    server_conf.add_host_key(test_signers["ecdsa"])
    new_server_conn(&serve_conn, server_conf)
    if serve_conn.read_seen {
        t.fatalf("NewServerConn attempted to Read() from Conn while configuration is missing authentication method")
    }
}

export function test_host_key_algorithms(t: &testing::T) {
    let server_conf = &ServerConfig { no_client_auth: true }
    server_conf.add_host_key(test_signers["rsa"])
    server_conf.add_host_key(test_signers["ecdsa"])
    let wg: sync::WaitGroup = sync::WaitGroup {}
    t.cleanup(wg.wait)
    let connect = function(mutable client_conf: &ClientConfig, want: string) {
        let mutable alg: string = ""
        client_conf.host_key_callback = function(h: string, a: net::Addr, key: PublicKey) -> Error {
            alg = key.type()
            return nil
        }
        let (c1, c2, mutable err) = net_pipe()
        if err != nil {
            t.fatalf("netPipe: %v", err)
        }
        defer c1.close()
        defer c2.close()
        wg.add(1)
        concurrently { function() {
            new_server_conn(c1, server_conf)
            wg.done()
        }() }
        (_, _, _, err) = new_client_conn(c2, "", client_conf)
        if err != nil {
            t.fatalf("NewClientConn: %v", err)
        }
        if alg != want {
            t.errorf("selected key algorithm %s, want %s", alg, want)
        }
    }
    let mutable client_conf_1 = &ClientConfig { host_key_callback: insecure_ignore_host_key() }
    connect(client_conf_1, KEY_ALGO_ECDSA256)
    client_conf_1.host_key_algorithms = ([string]) { KEY_ALGO_RSA }
    connect(client_conf_1, KEY_ALGO_RSA)
    client_conf_1.host_key_algorithms = ([string]) { KEY_ALGO_RSASHA512 }
    connect(client_conf_1, KEY_ALGO_RSA)
    let (c1_1, c2_1, mutable err_1) = net_pipe()
    if err_1 != nil {
        t.fatalf("netPipe: %v", err_1)
    }
    defer c1_1.close()
    defer c2_1.close()
    wg.add(1)
    concurrently { function() {
        new_server_conn(c1_1, server_conf)
        wg.done()
    }() }
    client_conf_1.host_key_algorithms = ([string]) { "nonexistent-hostkey-algo" }
    (_, _, _, err_1) = new_client_conn(c2_1, "", client_conf_1)
    if err_1 == nil {
        t.fatal("succeeded connecting with unknown hostkey algorithm")
    }
    let (c3, c4, _tmp) = net_pipe()
    err_1 = _tmp
    if err_1 != nil {
        t.fatalf("netPipe: %v", err_1)
    }
    defer c3.close()
    defer c4.close()
    wg.add(1)
    concurrently { function() {
        new_server_conn(c3, server_conf)
        wg.done()
    }() }
    client_conf_1.host_key_algorithms = ([string]) { KEY_ALGO_SKED25519, CERT_ALGO_SKECDSA256V01 }
    (_, _, _, err_1) = new_client_conn(c4, "", client_conf_1)
    if (err_1 == nil) or not strings::contains(err_1.error(), "no common algorithm for host key") {
        t.fatalf("NewClientConn with security key algorithms: got %v, want a negotiation error", err_1)
    }
}

export function test_server_client_auth_callback(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let mutable user_ch = Channel<string>::new(1)
    let server_conf = &ServerConfig { no_client_auth: true, no_client_auth_callback: function(conn: ConnMetadata) -> (&Permissions, Error) {
        user_ch.send(conn.user())
        return (nil, nil)
    } }
    const SOME_USERNAME = "some-username"
    server_conf.add_host_key(test_signers["ecdsa"])
    let client_conf = &ClientConfig { host_key_callback: insecure_ignore_host_key(), user: SOME_USERNAME }
    let wg: sync::WaitGroup = sync::WaitGroup {}
    t.cleanup(wg.wait)
    wg.add(1)
    concurrently { function() {
        defer wg.done()
        let (_, chans, reqs, err_1) = new_server_conn(c1, server_conf)
        if err_1 != nil {
            t.errorf("server handshake: %v", err_1)
            user_ch.send("error")
            return
        }
        wg.add(1)
        concurrently { function() {
            discard_requests(reqs)
            wg.done()
        }() }
        for ch in chans {
            ch.reject(PROHIBITED, "")
        }
    }() }
    let (conn_1, _, _, _tmp) = new_client_conn(c2, "", client_conf)
    err = _tmp
    if err != nil {
        t.fatalf("client handshake: %v", err)
        return
    }
    conn_1.close()
    let got = user_ch.receive()
    if got != SOME_USERNAME {
        t.errorf("username = %q; want %q", got, SOME_USERNAME)
    }
}
