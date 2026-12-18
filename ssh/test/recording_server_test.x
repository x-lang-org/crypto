// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module test

import bytes
import errors
import fmt
import net
import os
import os.exec
import path.filepath
import slices
import strconv
import strings
import testing
import time
import "golang.org/x/crypto/internal/testenv"
import "golang.org/x/crypto/ssh"
import "golang.org/x/crypto/ssh/testdata"

struct ServerTest {
    name: string,
    config: &ssh::ServerConfig,
}

// connFromCommand starts opens a listening socket and starts the reference
// client to connect to it. It returns a recordingConn that wraps the resulting
// connection.
function (test: &ServerTest).conn_from_command(t: &testing::T) -> (&RecordingConn, Error) {
    let mutable conn: &RecordingConn = nil
    let mutable err: Error = nil
    function() {
        let (ssh_cli, _tmp) = exec::look_path("ssh")
        err = _tmp
        if err != nil {
            t.skipf("skipping test: %v", err)
        }
        let (l, _tmp_1) = net::listen_tcp("tcp", &net::TCPAddr { ip: net::i_pv4(127, 0, 0, 1), port: 0 })
        err = _tmp_1
        if err != nil {
            (conn, err) = (nil, err)
            return
        }
        defer l.close()
        let port = assert_as<&net::TCPAddr>(l.addr()).port
        let (dir, _tmp_2) = os::mkdir_temp("", "sshtest")
        err = _tmp_2
        if err != nil {
            t.fatal(err)
        }
        let filename = "id_ed25519"
        write_file(filepath::join(dir, filename), testdata::pem_bytes["ed25519"])
        write_file(filepath::join(dir, filename + ".pub"), ssh::marshal_authorized_key(test_public_keys["ed25519"]))
        let mutable args: [string] = nil
        args = args.appending_all(["-v", "-i", filepath::join(dir, filename), "-o", "StrictHostKeyChecking=no"])
        args = args.appending("-oKexAlgorithms=+diffie-hellman-group14-sha1")
        args = args.appending_all(["-p", strconv::itoa(port)])
        args = args.appending("testuser@127.0.0.1")
        args = args.appending("true")
        let mutable cmd = testenv::command(t, ssh_cli, args...)
        cmd.stdin = nil
        let output: bytes::Buffer = bytes::Buffer {}
        cmd.stdout = &output
        cmd.stderr = &output
        {
            let mutable err_1 = cmd.start()
            if err_1 != nil {
                (conn, err) = (nil, err_1)
                return
            }
        }
        t.cleanup(function() {
            {
                let err_2 = os::remove_all(dir)
                if err_2 != nil {
                    t.error(err_2)
                }
            }
            cmd.process.kill()
            cmd.wait()
            if t.failed() {
                t.logf("OpenSSH output:\n\n%s", cmd.stdout)
            }
        })
        let mutable conn_chan = Channel<any>::new(1)
        concurrently { function() {
            let (tcp_conn, err_3) = l.accept()
            if err_3 != nil {
                conn_chan.send(err_3)
                return
            }
            conn_chan.send(tcp_conn)
        }() }
        let mutable tcp_conn_1: net::Conn = nil
        wait race {
            let conn_or_error = conn_chan.receive() => {
                {
                    let (mutable err_4, ok) = try_as<Error>(conn_or_error)
                    if ok {
                        (conn, err) = (nil, err_4)
                        return
                    }
                }
                tcp_conn_1 = assert_as<net::Conn>(conn_or_error)
            }
            time::after(2 * time::SECOND).receive() => {
                (conn, err) = (nil, errors::new("timed out waiting for connection from child process"))
                return
            }
        }
        let record = &RecordingConn { Conn: tcp_conn_1, client_to_server: false }
        (conn, err) = (record, nil)
        return
    }()
    return (conn, err)
}

function (test: &ServerTest).data_path() -> string {
    return filepath::join("..", "testdata", "Server-" + test.name)
}

function (test: &ServerTest).load_data() -> ([[byte]], Error) {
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

function (test: &ServerTest).run(t: &testing::T, write: boolean) {
    let mutable server_conn: net::Conn = nil
    let mutable recording_conn: &RecordingConn = nil
    set_deterministic_random_source(&test.config.Config)
    if write {
        let mutable err: Error = nil
        (recording_conn, err) = test.conn_from_command(t)
        if err != nil {
            t.fatalf("Failed to start subcommand: %v", err)
        }
        server_conn = recording_conn
    } else {
        let timer = time::after_func(10 * time::SECOND, function() {
            fmt::println("This test may be stuck, try running using -timeout 10s")
        })
        t.cleanup(function() {
            timer.stop()
        })
        let (flows, mutable err_1) = test.load_data()
        if err_1 != nil {
            t.fatalf("Failed to load data from %s", test.data_path())
        }
        server_conn = new_replaying_conn(t, flows)
    }
    let (server, chans, reqs, mutable err_2) = ssh::new_server_conn(server_conn, test.config)
    if err_2 != nil {
        t.fatalf("Failed to create server conn: %v", err_2)
    }
    defer server.close()
    concurrently { ssh::discard_requests(reqs) }
    let mutable done = Channel<boolean>::new()
    for new_channel in chans {
        if new_channel.channel_type() != "session" {
            new_channel.reject(ssh::UNKNOWN_CHANNEL_TYPE, "unknown channel type")
            continue
        }
        let (channel, requests, mutable err_3) = new_channel.accept()
        if err_3 != nil {
            continue
        }
        concurrently { function(in: Channel<&ssh::Request>) {
                for req in in {
                    when req.type is {
                        "exec" => {
                            if req.want_reply {
                                req.reply(true, nil)
                            }
                            channel.send_request("exit-status", false, ssh::marshal(&ExitStatusMsg { status: 0 }))
                            channel.close()
                            done.send(true)
                        }
                        _ => {
                            if req.want_reply {
                                req.reply(false, nil)
                            }
                        }
                    }
                }
            }(requests) }
    }
    done.receive()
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

function remove_mldsa(algos: [string]) -> [string] {
    return slices::delete_func(algos, function(algo: string) -> boolean {
        when algo is {
            ssh::KEY_ALGO_MLDSA44 | ssh::KEY_ALGO_MLDSA65 | ssh::KEY_ALGO_MLDSA87 | ssh::KEY_ALGO_MLDSA44_ED25519 => {
                return true
            }
        }
        return false
    })
}

function recordings_server_config() -> &ssh::ServerConfig {
    let mutable config = &ssh::ServerConfig { public_key_callback: function(conn: ssh::ConnMetadata, key: ssh::PublicKey) -> (&ssh::Permissions, Error) {
        return (nil, nil)
    } }
    config.key_exchanges = recordings_key_exchanges
    config.set_defaults()
    config.public_key_auth_algorithms = remove_mldsa(ssh::supported_algorithms().public_key_auths.extend(ssh::insecure_algorithms().public_key_auths))
    config.add_host_key(test_signers["rsa"])
    return config
}

export function test_server_key_exchanges(t: &testing::T) {
    let config = ssh::ClientConfig {}
    config.set_defaults()
    let mutable key_exchanges: [string] = nil
    for kex in config.key_exchanges {
        if not strings::has_prefix(kex, "ecdh-") and not strings::has_prefix(kex, "mlkem") {
            key_exchanges = key_exchanges.appending(kex)
        }
    }
    key_exchanges = key_exchanges.appending("diffie-hellman-group16-sha512")
    for kex_1 in key_exchanges {
        let mutable c = recordings_server_config()
        c.key_exchanges = ([string]) { kex_1 }
        let test = ServerTest { name: "KEX-" + kex_1, config: c }
        run_test_and_update_if_needed(t, test.name, test.run)
    }
}

export function test_server_ciphers(t: &testing::T) {
    let config = ssh::ClientConfig {}
    config.set_defaults()
    for ciph in config.ciphers {
        let mutable c = recordings_server_config()
        c.ciphers = ([string]) { ciph }
        let test = ServerTest { name: "Cipher-" + ciph, config: c }
        run_test_and_update_if_needed(t, test.name, test.run)
    }
}

export function test_server_ma_cs(t: &testing::T) {
    let config = ssh::ClientConfig {}
    config.set_defaults()
    for mac in config.ma_cs {
        let mutable c = recordings_server_config()
        c.ma_cs = ([string]) { mac }
        let test = ServerTest { name: "MAC-" + mac, config: c }
        run_test_and_update_if_needed(t, test.name, test.run)
    }
}
