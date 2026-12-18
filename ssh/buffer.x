// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import io
import sync

// buffer provides a linked list buffer for data exchange
// between producer and consumer. Theoretically the buffer is
// of unlimited capacity as it does no allocation of its own.
struct Buffer {
    export &sync::Cond,
    head: &Element,
    tail: &Element,
    closed: boolean,
}

// An element represents a single link in a linked list.
struct Element {
    buf: [byte],
    next: &Element,
}

// newBuffer returns an empty buffer that is not closed.
function new_buffer() -> &Buffer {
    let e = &Element {}
    let b = &Buffer { Cond: new_cond(), head: e, tail: e }
    return b
}

// write makes buf available for Read to receive.
// buf must not be modified after the call to write.
function (mutable b: &Buffer).write_1(buf: [byte]) {
    b.Cond.l.lock()
    let e = &Element { buf: buf }
    b.tail.next = e
    b.tail = e
    b.Cond.signal()
    b.Cond.l.unlock()
}

// eof closes the buffer. Reads from the buffer once all
// the data has been consumed will receive io.EOF.
function (mutable b: &Buffer).eof() {
    b.Cond.l.lock()
    b.closed = true
    b.Cond.signal()
    b.Cond.l.unlock()
}

// Read reads data from the internal buffer in buf.  Reads will block
// if no data is available, or until the buffer is closed.
export function (mutable b: &Buffer).read(mutable buf: [byte]) -> (integer, Error) {
    let mutable n: integer = 0
    let mutable err: Error = nil
    function() {
        b.Cond.l.lock()
        defer b.Cond.l.unlock()
        while buf.length() > 0 {
            if b.head.buf.length() > 0 {
                let r = buf.copy_from(b.head.buf)
                (buf, b.head.buf) = (buf[r..], b.head.buf[r..])
                n += r
                continue
            }
            if (b.head.buf.length() == 0) and (b.head != b.tail) {
                b.head = b.head.next
                continue
            }
            if n > 0 {
                break
            }
            if b.closed {
                err = io::eof
                break
            }
            b.Cond.wait()
        }
        return
    }()
    return (n, err)
}
