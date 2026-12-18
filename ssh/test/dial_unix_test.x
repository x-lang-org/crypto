// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build !windows && !js && !wasip1

module test

import context
import fmt
import io
import net
import strings
import testing

interface DialTester {
    function test_server_conn(t: &testing::T, c: net::Conn)
    function test_client_conn(t: &testing::T, c: net::Conn)
}

function test_dial(t: &testing::T, n: string, listen_addr: string, x: DialTester) {
    let server = new_server(t)
    let ssh_conn = server.dial(client_config())
    defer ssh_conn.close()
    let (l, mutable err) = net::listen(n, listen_addr)
    if err != nil {
        t.fatalf("Listen: %v", err)
    }
    defer l.close()
    let test_data = fmt::sprintf("hello from %s, %s", n, listen_addr)
    concurrently { function() {
        loop {
            let (c, err_1) = l.accept()
            if err_1 != nil {
                break
            }
            x.test_server_conn(t, c)
            io::write_string(c, test_data)
            c.close()
        }
    }() }
    let (ctx, cancel) = context::with_cancel(context::background())
    let (conn, _tmp) = ssh_conn.dial_context(ctx, n, l.addr().string())
    err = _tmp
    cancel()
    if err != nil {
        t.fatalf("Dial: %v", err)
    }
    x.test_client_conn(t, conn)
    defer conn.close()
    let (b, _tmp_1) = io::read_all(conn)
    err = _tmp_1
    if err != nil {
        t.fatalf("ReadAll: %v", err)
    }
    t.logf("got %q", (b as string))
    if (b as string) != test_data {
        t.fatalf("expected %q, got %q", test_data, (b as string))
    }
}

struct TcpDialTester {
    listen_addr: string,
}

export function (x: &TcpDialTester).test_server_conn(t: &testing::T, c: net::Conn) {
    let host = strings::split(x.listen_addr, ":")[0]
    let prefix = host + ":"
    if not strings::has_prefix(c.local_addr().string(), prefix) {
        t.fatalf("expected to start with %q, got %q", prefix, c.local_addr().string())
    }
    if not strings::has_prefix(c.remote_addr().string(), prefix) {
        t.fatalf("expected to start with %q, got %q", prefix, c.remote_addr().string())
    }
}

export function (x: &TcpDialTester).test_client_conn(t: &testing::T, c: net::Conn) {
    if c.local_addr().string() != "0.0.0.0:0" {
        t.fatalf("expected \"0.0.0.0:0\", got %q", c.local_addr().string())
    }
    if c.remote_addr().string() != "0.0.0.0:0" {
        t.fatalf("expected \"0.0.0.0:0\", got %q", c.remote_addr().string())
    }
}

export function test_dial_tcp(t: &testing::T) {
    let x = &TcpDialTester { listen_addr: "127.0.0.1:0" }
    test_dial(t, "tcp", x.listen_addr, x)
}

struct UnixDialTester {
    listen_addr: string,
}

export function (x: &UnixDialTester).test_server_conn(t: &testing::T, c: net::Conn) {
    if c.local_addr().string() != x.listen_addr {
        t.fatalf("expected %q, got %q", x.listen_addr, c.local_addr().string())
    }
    if (c.remote_addr().string() != "@") and (c.remote_addr().string() != "") {
        t.fatalf("expected \"@\" or \"\", got %q", c.remote_addr().string())
    }
}

export function (x: &UnixDialTester).test_client_conn(t: &testing::T, c: net::Conn) {
    if c.remote_addr().string() != x.listen_addr {
        t.fatalf("expected %q, got %q", x.listen_addr, c.remote_addr().string())
    }
    if c.local_addr().string() != "@" {
        t.fatalf("expected \"@\", got %q", c.local_addr().string())
    }
}

export function test_dial_unix(t: &testing::T) {
    let (addr, cleanup) = new_temp_socket(t)
    defer cleanup()
    let x = &UnixDialTester { listen_addr: addr }
    test_dial(t, "unix", x.listen_addr, x)
}
