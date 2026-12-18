// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

module test

import bytes
import fmt
import io
import math.rand
import net
import testing
import time

interface CloseWriter {
    function close_write() -> Error
}

function test_port_forward(t: &testing::T, n: string, listen_addr: string) {
    let server = new_server(t)
    let conn = server.dial(client_config())
    defer conn.close()
    let (ssh_listener, mutable err) = conn.listen(n, listen_addr)
    if err != nil {
        t.fatal(err)
    }
    let mutable err_ch = Channel<Error>::new(1)
    concurrently { function() {
        defer close(err_ch)
        let (ssh_conn, mutable err_1) = ssh_listener.accept()
        if err_1 != nil {
            err_ch.send(fmt::errorf("listen.Accept failed: %v", err_1))
            return
        }
        defer ssh_conn.close()
        (_, err_1) = io::copy(ssh_conn, ssh_conn)
        if (err_1 != nil) and (err_1 != io::eof) {
            err_ch.send(fmt::errorf("ssh client copy: %v", err_1))
        }
    }() }
    let forwarded_addr = ssh_listener.addr().string()
    let (mutable net_conn, _tmp) = net::dial(n, forwarded_addr)
    err = _tmp
    if err != nil {
        t.fatalf("net dial failed: %v", err)
    }
    let mutable read_chan = Channel<[byte]>::new()
    concurrently { function() {
        let (data, _) = io::read_all(net_conn)
        read_chan.send(data)
    }() }
    let mutable data_1 = ([byte])::with_length(100 * 1000)
    for i in 0..<data_1.length() {
        data_1[i] = ((i % 255) as byte)
    }
    let mutable sent: [byte] = nil
    while sent.length() < (1000 * 1000) {
        let m = rand::intn(data_1.length())
        let (n_1, mutable err_2) = net_conn.write(data_1[..<m])
        if err_2 != nil {
            break
        }
        sent = sent.extend(data_1[..<n_1])
    }
    {
        let mutable err_3 = assert_as<CloseWriter>(net_conn).close_write()
        if err_3 != nil {
            t.errorf("netConn.CloseWrite: %v", err_3)
        }
    }
    err = err_ch.receive()
    if err != nil {
        t.fatalf("server: %v", err)
    }
    let read = read_chan.receive()
    if sent.length() != read.length() {
        t.fatalf("got %d bytes, want %d", read.length(), sent.length())
    }
    if not bytes::equal(sent, read) {
        t.fatalf("read back data does not match")
    }
    {
        let mutable err_4 = ssh_listener.close()
        if err_4 != nil {
            t.fatalf("sshListener.Close: %v", err_4)
        }
    }
    (net_conn, err) = net::dial(n, forwarded_addr)
    if err == nil {
        net_conn.close()
        t.errorf("still listening to %s after closing", forwarded_addr)
    }
}

export function test_port_forward_tcp(t: &testing::T) {
    test_port_forward(t, "tcp", ":0")
    test_port_forward(t, "tcp", "[::]:0")
    test_port_forward(t, "tcp", "localhost:0")
}

export function test_port_forward_unix(t: &testing::T) {
    let (addr, cleanup) = new_temp_socket(t)
    defer cleanup()
    test_port_forward(t, "unix", addr)
}

function test_accept_close(t: &testing::T, n: string, listen_addr: string) {
    let server = new_server(t)
    let conn = server.dial(client_config())
    let (ssh_listener, err) = conn.listen(n, listen_addr)
    if err != nil {
        t.fatal(err)
    }
    let mutable quit = Channel<Error>::new(1)
    concurrently { function() {
        loop {
            let (c, err_1) = ssh_listener.accept()
            if err_1 != nil {
                quit.send(err_1)
                break
            }
            c.close()
        }
    }() }
    ssh_listener.close()
    wait race {
        time::after(1 * time::SECOND).receive() => {
            t.errorf("timeout: listener did not close.")
        }
        let err_2 = quit.receive() => {
            t.logf("quit as expected (error %v)", err_2)
        }
    }
}

export function test_accept_close_tcp(t: &testing::T) {
    test_accept_close(t, "tcp", "localhost:0")
}

export function test_accept_close_unix(t: &testing::T) {
    let (addr, cleanup) = new_temp_socket(t)
    defer cleanup()
    test_accept_close(t, "unix", addr)
}

// Check that listeners exit if the underlying client transport dies.
function test_port_forward_connection_close(t: &testing::T, n: string, listen_addr: string) {
    let server = new_server(t)
    let client = server.dial(client_config())
    let (ssh_listener, mutable err) = client.listen(n, listen_addr)
    if err != nil {
        t.fatal(err)
    }
    let mutable quit = Channel<Error>::new(1)
    concurrently { function() {
        loop {
            let (c, err_1) = ssh_listener.accept()
            if err_1 != nil {
                quit.send(err_1)
                break
            }
            c.close()
        }
    }() }
    server.last_dial_conn.close()
    err = quit.receive()
    t.logf("quit as expected (error %v)", err)
}

export function test_port_forward_connection_close_tcp(t: &testing::T) {
    test_port_forward_connection_close(t, "tcp", "localhost:0")
}

export function test_port_forward_connection_close_unix(t: &testing::T) {
    let (addr, cleanup) = new_temp_socket(t)
    defer cleanup()
    test_port_forward_connection_close(t, "unix", addr)
}
