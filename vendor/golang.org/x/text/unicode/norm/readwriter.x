// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module norm

import io

struct NormWriter {
    rb: ReorderBuffer,
    w: io::Writer,
    buf: [byte],
}

// Write implements the standard write interface.  If the last characters are
// not at a normalization boundary, the bytes will be buffered for the next
// write. The remaining bytes will be written on close.
export function (mutable w: &NormWriter).write(mutable data: [byte]) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    const CHUNK = 4000
    while data.length() > 0 {
        let mutable m = data.length()
        if m > CHUNK {
            m = CHUNK
        }
        w.rb.src = input_bytes(data[..<m])
        w.rb.nsrc = m
        w.buf = do_append(&w.rb, w.buf, 0)
        data = data[m..]
        n += m
        let mutable i = last_boundary(&w.rb.f, w.buf)
        if i == -1 {
            i = 0
        }
        if i > 0 {
            {
                (_, err) = w.w.write(w.buf[..<i])
                if err != nil {
                    break
                }
            }
            let bn = w.buf.copy_from(w.buf[i..])
            w.buf = w.buf[..<bn]
        }
    }
    return (n, err)
}

// Close forces data that remains in the buffer to be written.
export function (w: &NormWriter).close() -> Error {
    if w.buf.length() > 0 {
        let (_, err) = w.w.write(w.buf)
        if err != nil {
            return err
        }
    }
    return nil
}

// Writer returns a new writer that implements Write(b)
// by writing f(b) to w. The returned writer may use an
// internal buffer to maintain state across Write calls.
// Calling its Close method writes any buffered data to w.
export function (f: Form).writer(w: io::Writer) -> io::WriteCloser {
    let wr = &NormWriter { rb: ReorderBuffer {}, w: w }
    wr.rb.init_1(f, nil)
    return wr
}

struct NormReader {
    rb: ReorderBuffer,
    r: io::Reader,
    inbuf: [byte],
    outbuf: [byte],
    buf_start: integer,
    last_boundary: integer,
    err: Error,
}

// Read implements the standard read interface.
export function (mutable r: &NormReader).read(p: [byte]) -> (integer, Error) {
    loop {
        if (r.last_boundary - r.buf_start) > 0 {
            let n = p.copy_from(r.outbuf[r.buf_start..<r.last_boundary])
            r.buf_start += n
            if (r.last_boundary - r.buf_start) > 0 {
                return (n, nil)
            }
            return (n, r.err)
        }
        if r.err != nil {
            return (0, r.err)
        }
        let outn = r.outbuf.copy_from(r.outbuf[r.last_boundary..])
        r.outbuf = r.outbuf[0..<outn]
        r.buf_start = 0
        let (n_1, err) = r.r.read(r.inbuf)
        r.rb.src = input_bytes(r.inbuf[0..<n_1])
        (r.rb.nsrc, r.err) = (n_1, err)
        if n_1 > 0 {
            r.outbuf = do_append(&r.rb, r.outbuf, 0)
        }
        if err == io::eof {
            r.last_boundary = r.outbuf.length()
        } else {
            r.last_boundary = last_boundary(&r.rb.f, r.outbuf)
            if r.last_boundary == -1 {
                r.last_boundary = 0
            }
        }
    }
}

// Reader returns a new reader that implements Read
// by reading data from r and returning f(data).
export function (f: Form).reader(r: io::Reader) -> io::Reader {
    const CHUNK = 4000
    let buf = ([byte])::with_length(CHUNK)
    let rr = &NormReader { rb: ReorderBuffer {}, r: r, inbuf: buf }
    rr.rb.init_1(f, buf)
    return rr
}
