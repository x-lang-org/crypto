// Copyright 2014 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import context
import io
import net
import testing
import time

export function test_auto_port_listen_broken(t: &testing::T) {
    let broken = "SSH-2.0-OpenSSH_5.9hh11"
    let works = "SSH-2.0-OpenSSH_6.1"
    if not is_broken_open_ssh_version(broken) {
        t.errorf("version %q not marked as broken", broken)
    }
    if is_broken_open_ssh_version(works) {
        t.errorf("version %q marked as broken", works)
    }
}

export function test_client_implements_dial_context(t: &testing::T) {
    interface ContextDialer {
        function dial_context(context::Context, string, string) -> (net::Conn, Error)
    }
    _ = &net::Dialer {}
    _ = &Client {}
}

export function test_client_dial_context_with_cancel(t: &testing::T) {
    let c = &Client {}
    let (ctx, cancel) = context::with_cancel(context::background())
    cancel()
    let (_, err) = c.dial_context(ctx, "tcp", "localhost:1000")
    if err != context::canceled {
        t.errorf("DialContext: got nil error, expected %v", context::canceled)
    }
}

export function test_client_dial_context_with_deadline(t: &testing::T) {
    let c = &Client {}
    let (ctx, cancel) = context::with_deadline(context::background(), time::now())
    defer cancel()
    let (_, err) = c.dial_context(ctx, "tcp", "localhost:1000")
    if err != context::deadline_exceeded {
        t.errorf("DialContext: got nil error, expected %v", context::deadline_exceeded)
    }
}

// forwardingPair establishes a client/server connection pair over an
// in-memory pipe. The server grants all global requests and accepts all
// channels opened by the client, delivering them on the returned channel.
function forwarding_pair(t: &testing::T) -> (&Client, &ServerConn, Channel<Channel>) {
    t.helper()
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    let server_done = Channel<struct {}>::new()
    t.cleanup(function() {
        server_done.receive()
    })
    t.cleanup(function() {
        c1.close()
        c2.close()
    })
    let server_conf = ServerConfig { no_client_auth: true }
    server_conf.add_host_key(test_signers["rsa"])
    let mutable incoming = Channel<&ServerConn>::new(1)
    let mutable server_chans = Channel<Channel>::new(1)
    concurrently { function() {
        defer close(server_done)
        let (conn, chans, reqs, err_1) = new_server_conn(c1, &server_conf)
        incoming.send(conn)
        if err_1 != nil {
            t.errorf("NewServerConn error: %v", err_1)
            return
        }
        concurrently { function() {
            for r in reqs {
                r.reply(true, nil)
            }
        }() }
        for new_ch in chans {
            let (ch, chan_reqs, err_2) = new_ch.accept()
            if err_2 != nil {
                t.errorf("Accept: %v", err_2)
                continue
            }
            concurrently { discard_requests(chan_reqs) }
            server_chans.send(ch)
        }
    }() }
    let conf = ClientConfig { host_key_callback: insecure_ignore_host_key() }
    let (conn_1, chans_1, reqs_1, _tmp) = new_client_conn(c2, "", &conf)
    err = _tmp
    if err != nil {
        t.fatalf("NewClientConn: %v", err)
    }
    let client = new_client(conn_1, chans_1, reqs_1)
    t.cleanup(function() {
        client.close()
    })
    let server = incoming.receive()
    if server == nil {
        t.fatal("Unable to get server")
    }
    t.cleanup(function() {
        server.close()
    })
    return (client, server, server_chans)
}

// floodStderr writes more than the default channel receive window (2 MiB)
// to w, which must be the stderr stream of an SSH channel. Stderr data is
// buffered and its window credit is only returned when the stream is
// read, so if the peer does not drain the stream the write blocks forever
// once the remote window is exhausted.
function flood_stderr(t: &testing::T, w: io::Writer) {
    t.helper()
    const PAYLOAD = 4 * 1024 * 1024
    let mutable done = Channel<Error>::new(1)
    concurrently { function() {
        let buf = ([byte])::with_length(32 * 1024)
        let mutable remaining = PAYLOAD
        while remaining > 0 {
            let n = min(buf.length(), remaining)
            let (nw, err) = w.write(buf[..<n])
            if err != nil {
                done.send(err)
                return
            }
            remaining -= nw
        }
        done.send(nil)
    }() }
    wait race {
        let err_1 = done.receive() => {
            if err_1 != nil {
                t.fatalf("write to stderr: %v", err_1)
            }
        }
        time::after(10 * time::SECOND).receive() => {
            t.fatal("write to stderr blocked: the stderr stream is not drained")
        }
    }
}

// verifyMainStream checks that the main stream is still usable after
// stderr traffic by sending a payload from the server channel and
// reading it back from the client connection.
function verify_main_stream(t: &testing::T, server_ch: Channel, client_conn: net::Conn) {
    t.helper()
    let want = ("main stream after stderr flood" as [byte])
    {
        let (_, err) = server_ch.write(want)
        if err != nil {
            t.fatalf("write to main stream: %v", err)
        }
    }
    let got = ([byte])::with_length(want.length())
    {
        let (_, err_1) = io::read_full(client_conn, got)
        if err_1 != nil {
            t.fatalf("read from main stream: %v", err_1)
        }
    }
    if (got as string) != (want as string) {
        t.fatalf("read %q from main stream, want %q", got, want)
    }
}

export function test_client_dial_discards_stderr(t: &testing::T) {
    for network in ([string]) { "tcp", "unix" } {
        t.run(network, function(t_1: &testing::T) {
            let (client, _, server_chans) = forwarding_pair(t_1)
            let mutable addr = "127.0.0.1:8022"
            if network == "unix" {
                addr = "/tmp/forwarded.sock"
            }
            let (conn, err) = client.dial(network, addr)
            if err != nil {
                t_1.fatalf("Dial(%q, %q): %v", network, addr, err)
            }
            defer conn.close()
            let server_ch = server_chans.receive()
            defer server_ch.close()
            flood_stderr(t_1, server_ch.stderr())
            verify_main_stream(t_1, server_ch, conn)
        })
    }
}

export function test_client_listener_discards_stderr(t: &testing::T) {
    for network in ([string]) { "tcp", "unix" } {
        t.run(network, function(t_1: &testing::T) {
            let (client, server, _) = forwarding_pair(t_1)
            let mutable ln: net::Listener = nil
            let mutable payload: [byte] = nil
            let mutable ch_type: string = ""
            let mutable err: Error = nil
            if network == "tcp" {
                (ln, err) = client.listen("tcp", "127.0.0.1:8022")
                if err != nil {
                    t_1.fatalf("Listen: %v", err)
                }
                ch_type = "forwarded-tcpip"
                payload = marshal(&ForwardedTCPPayload { addr: "127.0.0.1", port: 8022, origin_addr: "127.0.0.5", origin_port: 1234 })
            } else {
                (ln, err) = client.listen_unix("/tmp/forwarded.sock")
                if err != nil {
                    t_1.fatalf("ListenUnix: %v", err)
                }
                ch_type = "forwarded-streamlocal@openssh.com"
                payload = marshal(&ForwardedStreamLocalPayload { socket_path: "/tmp/forwarded.sock" })
            }
            defer ln.close()
            let mutable accepted = Channel<net::Conn>::new(1)
            concurrently { function() {
                let (conn, err_1) = ln.accept()
                if err_1 != nil {
                    t_1.errorf("Accept: %v", err_1)
                    close(accepted)
                    return
                }
                accepted.send(conn)
            }() }
            let (server_ch, reqs, _tmp) = server.open_channel(ch_type, payload)
            err = _tmp
            if err != nil {
                t_1.fatalf("OpenChannel(%q): %v", ch_type, err)
            }
            concurrently { discard_requests(reqs) }
            defer server_ch.close()
            let conn_1 = accepted.receive()
            if conn_1 == nil {
                t_1.fatal("no connection accepted")
            }
            defer conn_1.close()
            flood_stderr(t_1, server_ch.stderr())
            verify_main_stream(t_1, server_ch, conn_1)
        })
    }
}
