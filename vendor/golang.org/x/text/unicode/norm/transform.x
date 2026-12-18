// Copyright 2013 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module norm

import unicode.utf8
import "golang.org/x/text/transform"

// Reset implements the Reset method of the transform.Transformer interface.
export function (self_recv: Form).reset() {
}

// Transform implements the Transform method of the transform.Transformer
// interface. It may need to write segments of up to MaxSegmentSize at once.
// Users should either catch ErrShortDst and allow dst to grow or have dst be at
// least of size MaxTransformChunkSize to be guaranteed of progress.
export function (f: Form).transform(dst: [byte], src: [byte], at_eof: boolean) -> (integer, integer, Error) {
    let mutable n_dst: integer = 0
    _ = n_dst
    let mutable n_src: integer = 0
    _ = n_src
    let mutable err: Error = nil
    _ = err
    let mutable b = src
    let mutable eof = at_eof
    {
        let ns = dst.length()
        if ns < b.length() {
            err = transform::err_short_dst
            eof = false
            b = b[..<ns]
        }
    }
    let (i, ok) = form_table[f].quick_span_1(input_bytes(b), 0, b.length(), eof)
    let n = dst.copy_from(b[..<i])
    if not ok {
        (n_dst, n_src, err) = f.transform_1(dst[n..], src[n..], at_eof)
        return (n_dst + n, n_src + n, err)
    }
    if (err == nil) and (n < src.length()) {
        err = transform::err_short_src
    }
    return (n, n, err)
}

function flush_transform(mutable rb: &ReorderBuffer) -> boolean {
    if rb.out.length() < (rb.nrune * utf8::UTF_MAX) {
        return false
    }
    rb.out = rb.out[rb.flush_copy(rb.out)..]
    return true
}

let errs = ([Error]) { nil, transform::err_short_dst, transform::err_short_src }

// transform implements the transform.Transformer interface. It is only called
// when quickSpan does not pass for a given string.
function (f: Form).transform_1(dst: [byte], src: [byte], at_eof: boolean) -> (integer, integer, Error) {
    let mutable n_dst: integer = 0
    _ = n_dst
    let mutable n_src: integer = 0
    _ = n_src
    let rb = ReorderBuffer {}
    rb.init_1(f, src)
    loop {
        rb.set_flusher(dst[n_dst..], flush_transform)
        let mutable end = decompose_segment(&rb, n_src, at_eof)
        if end < 0 {
            return (n_dst, n_src, errs[-end])
        }
        n_dst = dst.length() - rb.out.length()
        n_src = end
        let mutable err_1: Error = nil
        end = rb.nsrc
        let mutable eof = at_eof
        {
            let n = (n_src + dst.length()) - n_dst
            if n < end {
                err_1 = transform::err_short_dst
                end = n
                eof = false
            }
        }
        let (_tmp, ok) = rb.f.quick_span_1(rb.src, n_src, end, eof)
        end = _tmp
        let n_1 = dst[n_dst..].copy_from(rb.src.bytes[n_src..<end])
        n_src += n_1
        n_dst += n_1
        if ok {
            if (err_1 == nil) and (n_src < rb.nsrc) {
                err_1 = transform::err_short_src
            }
            return (n_dst, n_src, err_1)
        }
    }
}
