// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module test

import bytes
import errors
import fmt
import io
import net
import os
import os.exec
import path.filepath
import runtime
import strconv
import strings
import sync
import testing
import time
import "golang.org/x/crypto/internal/testenv"
import "golang.org/x/crypto/ssh"
import "golang.org/x/crypto/ssh/testdata"

// serverPort contains the port that OpenSSH will listen on. OpenSSH can't take
// "0" as an argument here so we have to pick a number and hope that it's not in
// use on the machine. Since this only occurs when -update is given and thus
// when there's a human watching the test, this isn't too bad.
const SERVER_PORT = 24222

let mutable store_username_once: sync::Once

struct ClientTest {
    name: string,
    config: &ssh::ClientConfig,
    expect_error: string,
    success_callback: (t: &testing::T, client: &ssh::Client) -> unit,
}

// connFromCommand starts the reference server process, connects to it and
// returns a recordingConn for the connection. It must be closed before Waiting
// for child.
function (test: &ClientTest).conn_from_command(t: &testing::T, config: string) -> &RecordingConn {
    let (sshd, mutable err) = exec::look_path("sshd")
    if err != nil {
        t.skipf("sshd not found, skipping test: %v", err)
    }
    let (dir, _tmp) = os::mkdir_temp("", "sshtest")
    err = _tmp
    if err != nil {
        t.fatal(err)
    }
    let (f, _tmp_1) = os::create(filepath::join(dir, "sshd_config"))
    err = _tmp_1
    if err != nil {
        t.fatal(err)
    }
    {
        let (_, ok) = config_tmpl[config]
        if ok == false {
            t.fatal(fmt::errorf("Invalid server config '%s'", config))
        }
    }
    let config_vars = ({string: string}) { "Dir": dir }
    err = config_tmpl[config].execute(f, config_vars)
    if err != nil {
        t.fatal(err)
    }
    f.close()
    write_file(filepath::join(dir, "banner"), ("Server Banner" as [byte]))
    for (k, v) in testdata::pem_bytes {
        let filename = "id_" + k
        write_file(filepath::join(dir, filename), v)
        write_file(filepath::join(dir, filename + ".pub"), ssh::marshal_authorized_key(test_public_keys[k]))
    }
    let authkeys: bytes::Buffer = bytes::Buffer {}
    for (k_1, _) in testdata::pem_bytes {
        authkeys.write(ssh::marshal_authorized_key(test_public_keys[k_1]))
    }
    write_file(filepath::join(dir, "authorized_keys"), authkeys.bytes())
    let mutable cmd = testenv::command(t, sshd, "-D", "-e", "-f", f.name(), "-p", strconv::itoa(SERVER_PORT))
    cmd.stdin = nil
    let output: bytes::Buffer = bytes::Buffer {}
    cmd.stdout = &output
    cmd.stderr = &output
    {
        let mutable err_1 = cmd.start()
        if err_1 != nil {
            t.fatal(err_1)
        }
    }
    t.cleanup(function() {
        {
            let err_2 = os::remove_all(dir)
            if err_2 != nil {
                t.error(err_2)
            }
        }
        cmd.process.signal(os::interrupt)
        cmd.wait()
        if t.failed() {
            t.logf("OpenSSH output:\n\n%s", cmd.stdout)
        }
    })
    let mutable tcp_conn: net::Conn = nil
    {
        let mutable i = (0 as uint)
        while i < 5 {
            (tcp_conn, err) = net::dial_tcp("tcp", nil, &net::TCPAddr { ip: net::i_pv4(127, 0, 0, 1), port: SERVER_PORT })
            if err == nil {
                break
            }
            time::sleep((1 << i) * 5 * time::MILLISECOND)
            i += 1
        }
    }
    if err != nil {
        t.fatalf("error connecting to the OpenSSH server: %v (%v)\n\n%s", err, cmd.wait(), output.bytes())
    }
    let record = &RecordingConn { Conn: tcp_conn, client_to_server: true }
    return record
}

function (test: &ClientTest).data_path() -> string {
    return filepath::join("..", "testdata", "Client-" + test.name)
}

function (test: &ClientTest).username_data_path() -> string {
    return filepath::join("..", "testdata", "Client-username")
}

function (test: &ClientTest).load_data() -> ([[byte]], Error) {
    let mutable flows: [[byte]] = nil
    let mutable err: Error = nil
    function() {
        let (in, _tmp) = os::open(test.data_path())
        err = _tmp
        if err != nil {
            (flows, err) = (nil, err)
            return
        }
        defer in.close()
        (flows, err) = parse_test_data(in)
        return
    }()
    return (flows, err)
}

function (test: &ClientTest).store_username() -> Error {
    let mutable err: Error = nil
    _ = err
    store_username_once.do(function() {
        err = os::write_file(test.username_data_path(), (username() as [byte]), 0666)
    })
    return err
}

function (test: &ClientTest).load_username() -> (string, Error) {
    let (data, err) = os::read_file(test.username_data_path())
    return ((data as string), err)
}

function (mutable test: &ClientTest).run(t: &testing::T, write: boolean) {
    let mutable client_conn: net::Conn = nil
    let mutable recording_conn: &RecordingConn = nil
    set_deterministic_random_source(&test.config.Config)
    if write {
        {
            let mutable err = test.store_username()
            if err != nil {
                t.fatalf("failed to store username to %q: %v", test.username_data_path(), err)
            }
        }
        recording_conn = test.conn_from_command(t, "default")
        client_conn = recording_conn
    } else {
        let (username_1, mutable err_1) = test.load_username()
        if err_1 != nil {
            t.fatalf("failed to load username from %q: %v", test.username_data_path(), err_1)
        }
        test.config.user = username_1
        let timer = time::after_func(10 * time::SECOND, function() {
            fmt::println("This test may be stuck, try running using -timeout 10s")
        })
        t.cleanup(function() {
            timer.stop()
        })
        let (flows, _tmp) = test.load_data()
        err_1 = _tmp
        if err_1 != nil {
            t.fatalf("failed to load data from %s: %v", test.data_path(), err_1)
        }
        client_conn = new_replaying_conn(t, flows)
    }
    let (c, chans, reqs, mutable err_2) = ssh::new_client_conn(client_conn, "", test.config)
    if err_2 != nil {
        if test.expect_error == "" {
            t.fatal(err_2)
        } else {
            if not strings::contains(err_2.error(), test.expect_error) {
                t.fatalf("%q not found in %v", test.expect_error, err_2)
            }
        }
    } else {
        if test.expect_error != "" {
            t.error("dial should have failed.")
        }
        let client = ssh::new_client(c, chans, reqs)
        if test.success_callback != nil {
            test.success_callback(t, client)
        }
        {
            let mutable err_3 = client.close()
            if err_3 != nil {
                t.fatal(err_3)
            }
        }
    }
    if write {
        let path = test.data_path()
        let (out, mutable err_4) = os::open_file(path, os::O_WRONLY | os::O_CREATE | os::O_TRUNC, 0644)
        if err_4 != nil {
            t.fatalf("Failed to create output file: %v", err_4)
        }
        defer out.close()
        recording_conn.close()
        recording_conn.write_to(out)
        t.logf("Wrote %s\n", path)
    }
}

function recordings_client_config() -> &ssh::ClientConfig {
    let mutable config = client_config()
    config.key_exchanges = recordings_key_exchanges
    config.set_defaults()
    config.auth = ([ssh::AuthMethod]) { ssh::public_keys(test_signers["rsa"]) }
    return config
}

export function test_client_key_exchanges(t: &testing::T) {
    let config = ssh::ClientConfig {}
    config.set_defaults()
    let mutable key_exchanges: [string] = nil
    for kex in config.key_exchanges {
        if not strings::has_prefix(kex, "ecdh-") {
            key_exchanges = key_exchanges.appending(kex)
        }
    }
    key_exchanges = key_exchanges.appending_all(["diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512"])
    for kex_1 in key_exchanges {
        let mutable c = recordings_client_config()
        c.key_exchanges = ([string]) { kex_1 }
        let test = ClientTest { name: "KEX-" + kex_1, config: c }
        run_test_and_update_if_needed(t, test.name, test.run)
    }
}

export function test_client_ciphers(t: &testing::T) {
    let config = ssh::ClientConfig {}
    config.set_defaults()
    for ciph in config.ciphers {
        let mutable c = recordings_client_config()
        c.ciphers = ([string]) { ciph }
        let test = ClientTest { name: "Cipher-" + ciph, config: c }
        run_test_and_update_if_needed(t, test.name, test.run)
    }
}

export function test_client_ma_cs(t: &testing::T) {
    let config = ssh::ClientConfig {}
    config.set_defaults()
    for mac in config.ma_cs {
        let mutable c = recordings_client_config()
        c.ma_cs = ([string]) { mac }
        let test = ClientTest { name: "MAC-" + mac, config: c }
        run_test_and_update_if_needed(t, test.name, test.run)
    }
}

export function test_banner_callback(t: &testing::T) {
    let mutable received_banner: string = ""
    let mutable config = recordings_client_config()
    config.banner_callback = function(message: string) -> Error {
        received_banner = message
        return nil
    }
    let test = ClientTest { name: "BannerCallback", config: config, success_callback: function(t_1: &testing::T, client: &ssh::Client) {
        let expected = "Server Banner"
        if received_banner != expected {
            t_1.fatalf("got %v; want %v", received_banner, expected)
        }
    } }
    run_test_and_update_if_needed(t, test.name, test.run)
}

export function test_run_command_success(t: &testing::T) {
    if runtime::GOARCH == "wasm" {
        t.skip("skipping test, executing a command, session.Run(), is not supported on wasm")
    }
    let test = ClientTest { name: "RunCommandSuccess", config: recordings_client_config(), success_callback: function(t_1: &testing::T, client: &ssh::Client) {
        let (session, mutable err) = client.new_session()
        if err != nil {
            t_1.fatalf("session failed: %v", err)
        }
        defer session.close()
        err = session.run("true")
        if err != nil {
            t_1.fatalf("session failed: %v", err)
        }
    } }
    run_test_and_update_if_needed(t, test.name, test.run)
}

export function test_host_key_check(t: &testing::T) {
    let mutable config = recordings_client_config()
    let mutable host_db = host_key_db()
    config.host_key_callback = host_db.check
    host_db.keys[ssh::KEY_ALGO_RSA][25] += 1
    host_db.keys[ssh::KEY_ALGO_ECDSA256][25] += 1
    let test = ClientTest { name: "HostKeyCheck", config: config, expect_error: "host key mismatch" }
    run_test_and_update_if_needed(t, test.name, test.run)
}

export function test_run_command_stdin(t: &testing::T) {
    if runtime::GOARCH == "wasm" {
        t.skip("skipping test, executing a command, session.Run(), is not supported on wasm")
    }
    let test = ClientTest { name: "RunCommandStdin", config: recordings_client_config(), success_callback: function(t_1: &testing::T, client: &ssh::Client) {
        let (mutable session, mutable err) = client.new_session()
        if err != nil {
            t_1.fatalf("session failed: %v", err)
        }
        defer session.close()
        let (r, w) = io::pipe()
        defer r.close()
        defer w.close()
        session.stdin_field = r
        err = session.run("true")
        if err != nil {
            t_1.fatalf("session failed: %v", err)
        }
    } }
    run_test_and_update_if_needed(t, test.name, test.run)
}

export function test_run_command_stdin_error(t: &testing::T) {
    if runtime::GOARCH == "wasm" {
        t.skip("skipping test, executing a command, session.Run(), is not supported on wasm")
    }
    let test = ClientTest { name: "RunCommandStdinError", config: recordings_client_config(), success_callback: function(t_1: &testing::T, client: &ssh::Client) {
        let (mutable session, mutable err) = client.new_session()
        if err != nil {
            t_1.fatalf("session failed: %v", err)
        }
        defer session.close()
        let (r, w) = io::pipe()
        defer r.close()
        session.stdin_field = r
        let pipe_err = errors::new("closing write end of pipe")
        w.close_with_error(pipe_err)
        err = session.run("true")
        if err != pipe_err {
            t_1.fatalf("expected %v, found %v", pipe_err, err)
        }
    } }
    run_test_and_update_if_needed(t, test.name, test.run)
}

export function test_run_command_failed(t: &testing::T) {
    if runtime::GOARCH == "wasm" {
        t.skip("skipping test, executing a command, session.Run(), is not supported on wasm")
    }
    let test = ClientTest { name: "RunCommandFailed", config: recordings_client_config(), success_callback: function(t_1: &testing::T, client: &ssh::Client) {
        let (session, mutable err) = client.new_session()
        if err != nil {
            t_1.fatalf("session failed: %v", err)
        }
        defer session.close()
        err = session.run("non-existent command")
        if err == nil {
            t_1.fatalf("session succeeded: %v", err)
        }
    } }
    run_test_and_update_if_needed(t, test.name, test.run)
}

export function test_window_change(t: &testing::T) {
    if runtime::GOARCH == "wasm" {
        t.skip("skipping test, stdin/out are not supported on wasm")
    }
    let test = ClientTest { name: "WindowChange", config: recordings_client_config(), success_callback: function(t_1: &testing::T, client: &ssh::Client) {
        let (session, mutable err) = client.new_session()
        if err != nil {
            t_1.fatalf("session failed: %v", err)
        }
        defer session.close()
        let (stdout, _tmp) = session.stdout_pipe()
        err = _tmp
        if err != nil {
            t_1.fatalf("unable to acquire stdout pipe: %s", err)
        }
        let (stdin, _tmp_1) = session.stdin_pipe()
        err = _tmp_1
        if err != nil {
            t_1.fatalf("unable to acquire stdin pipe: %s", err)
        }
        let tm = ssh::TerminalModes { ssh::ECHO: 0 }
        {
            err = session.request_pty("xterm", 80, 40, tm)
            if err != nil {
                t_1.fatalf("req-pty failed: %s", err)
            }
        }
        {
            let mutable err_1 = session.window_change(100, 100)
            if err_1 != nil {
                t_1.fatalf("window-change failed: %s", err_1)
            }
        }
        err = session.shell()
        if err != nil {
            t_1.fatalf("session failed: %s", err)
        }
        stdin.write(("stty size && exit\n" as [byte]))
        let buf: bytes::Buffer = bytes::Buffer {}
        {
            let (_, mutable err_2) = io::copy(&buf, stdout)
            if err_2 != nil {
                t_1.fatalf("reading failed: %s", err_2)
            }
        }
        {
            let stty_output = buf.string()
            if not strings::contains(stty_output, "100 100") {
                t_1.fatalf("terminal WindowChange failure: expected \"100 100\" stty output, got %s", stty_output)
            }
        }
    } }
    run_test_and_update_if_needed(t, test.name, test.run)
}
