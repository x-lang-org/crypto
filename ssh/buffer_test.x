// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import io
import testing

let alphabet = ("abcdefghijklmnopqrstuvwxyz" as [byte])

export function test_buffer_readwrite(t: &testing::T) {
    let mutable b = new_buffer()
    b.write_1(alphabet[..<10])
    let (mutable r, _) = b.read(([byte])::with_length(10))
    if r != 10 {
        t.fatalf("Expected written == read == 10, written: 10, read %d", r)
    }
    b = new_buffer()
    b.write_1(alphabet[..<5])
    (r, _) = b.read(([byte])::with_length(10))
    if r != 5 {
        t.fatalf("Expected written == read == 5, written: 5, read %d", r)
    }
    b = new_buffer()
    b.write_1(alphabet[..<10])
    (r, _) = b.read(([byte])::with_length(5))
    if r != 5 {
        t.fatalf("Expected written == 10, read == 5, written: 10, read %d", r)
    }
    b = new_buffer()
    b.write_1(alphabet[..<5])
    b.write_1(alphabet[5..<15])
    (r, _) = b.read(([byte])::with_length(10))
    let (r2, _) = b.read(([byte])::with_length(10))
    if (r != 10) or (r2 != 5) or ((r + r2) != 15) {
        t.fatal("Expected written == read == 15")
    }
}

export function test_buffer_close(t: &testing::T) {
    let mutable b = new_buffer()
    b.write_1(alphabet[..<10])
    b.eof()
    let (_, mutable err) = b.read(([byte])::with_length(5))
    if err != nil {
        t.fatal("expected read of 5 to not return EOF")
    }
    b = new_buffer()
    b.write_1(alphabet[..<10])
    b.eof()
    let (mutable r, _tmp) = b.read(([byte])::with_length(5))
    err = _tmp
    let (mutable r2, mutable err2) = b.read(([byte])::with_length(10))
    if (r != 5) or (r2 != 5) or (err != nil) or (err2 != nil) {
        t.fatal("expected reads of 5 and 5")
    }
    b = new_buffer()
    b.write_1(alphabet[..<10])
    b.eof()
    (r, err) = b.read(([byte])::with_length(5))
    (r2, err2) = b.read(([byte])::with_length(10))
    let (mutable r3, mutable err3) = b.read(([byte])::with_length(10))
    if (r != 5) or (r2 != 5) or (r3 != 0) or (err != nil) or (err2 != nil) or (err3 != io::eof) {
        t.fatal("expected reads of 5 and 5 and 0, with EOF")
    }
    b = new_buffer()
    b.write_1(([byte])::with_length(5))
    b.write_1(([byte])::with_length(10))
    b.eof()
    (r, err) = b.read(([byte])::with_length(9))
    (r2, err2) = b.read(([byte])::with_length(3))
    (r3, err3) = b.read(([byte])::with_length(3))
    let (r4, err4) = b.read(([byte])::with_length(10))
    if (err != nil) or (err2 != nil) or (err3 != nil) or (err4 != io::eof) {
        t.fatalf("Expected EOF on forth read only, err=%v, err2=%v, err3=%v, err4=%v", err, err2, err3, err4)
    }
    if (r != 9) or (r2 != 3) or (r3 != 3) or (r4 != 0) {
        t.fatal("Expected written == read == 15", r, r2, r3, r4)
    }
}
