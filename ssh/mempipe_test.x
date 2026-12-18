// Copyright 2013 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import io
import sync
import testing

// An in-memory packetConn. It is safe to call Close and writePacket
// from different goroutines.
struct MemTransport {
    eof: boolean,
    pending: [[byte]],
    write: &MemTransport,
    write_count: uint64,
    export sync::Mutex,
    export &sync::Cond,
}

function (mutable t: &MemTransport).read_packet() -> ([byte], Error) {
    t.lock()
    defer t.unlock()
    loop {
        if t.pending.length() > 0 {
            let r = t.pending[0]
            t.pending = t.pending[1..]
            return (r, nil)
        }
        if t.eof {
            return (nil, io::eof)
        }
        t.Cond.wait()
    }
}

function (mutable t: &MemTransport).close_self() -> Error {
    t.lock()
    defer t.unlock()
    if t.eof {
        return io::eof
    }
    t.eof = true
    t.Cond.broadcast()
    return nil
}

export function (t: &MemTransport).close() -> Error {
    let err = t.write.close_self()
    t.close_self()
    return err
}

function (mutable t: &MemTransport).write_packet(p: [byte]) -> Error {
    t.write.lock()
    defer t.write.unlock()
    if t.write.eof {
        return io::eof
    }
    let c = ([byte])::with_length(p.length())
    c.copy_from(p)
    t.write.pending = t.write.pending.appending(c)
    t.write.Cond.signal()
    t.write_count += 1
    return nil
}

function (t: &MemTransport).get_write_count() -> uint64 {
    t.write.lock()
    defer t.write.unlock()
    return t.write_count
}

function mem_pipe() -> (PacketConn, PacketConn) {
    let mutable t1 = MemTransport {}
    let mutable t2 = MemTransport {}
    t1.write = &t2
    t2.write = &t1
    t1.Cond = sync::new_cond(&t1.Mutex)
    t2.Cond = sync::new_cond(&t2.Mutex)
    return (&t1, &t2)
}

export function test_mem_pipe(t: &testing::T) {
    let (a, b) = mem_pipe()
    {
        let mutable err = a.write_packet(([byte]) { 42 })
        if err != nil {
            t.fatalf("writePacket: %v", err)
        }
    }
    {
        let wc = assert_as<&MemTransport>(a).get_write_count()
        if wc != 1 {
            t.fatalf("got %v, want 1", wc)
        }
    }
    {
        let mutable err_1 = a.close()
        if err_1 != nil {
            t.fatal("Close: ", err_1)
        }
    }
    let (mutable p, mutable err_2) = b.read_packet()
    if err_2 != nil {
        t.fatal("readPacket: ", err_2)
    }
    if (p.length() != 1) or (p[0] != 42) {
        t.fatalf("got %v, want {42}", p)
    }
    (p, err_2) = b.read_packet()
    if err_2 != io::eof {
        t.fatalf("got %v, %v, want EOF", p, err_2)
    }
    {
        let wc_1 = assert_as<&MemTransport>(b).get_write_count()
        if wc_1 != 0 {
            t.fatalf("got %v, want 0", wc_1)
        }
    }
}

export function test_double_close(t: &testing::T) {
    let (a, _) = mem_pipe()
    let mutable err = a.close()
    if err != nil {
        t.errorf("Close: %v", err)
    }
    err = a.close()
    if err != io::eof {
        t.errorf("expect EOF on double close.")
    }
}
