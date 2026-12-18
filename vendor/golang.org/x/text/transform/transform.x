// Copyright 2013 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package transform provides reader and writer wrappers that transform the
// bytes passing through as well as various transformations. Example
// transformations provided by other packages include normalization and
// conversion between character sets.

module transform

import bytes as bytes_pkg
import errors
import io
import unicode.utf8

// ErrShortDst means that the destination buffer was too short to
// receive all of the transformed bytes.
export let err_short_dst = errors::new("transform: short destination buffer")
// ErrShortSrc means that the source buffer has insufficient data to
// complete the transformation.
export let err_short_src = errors::new("transform: short source buffer")
// ErrEndOfSpan means that the input and output (the transformed input)
// are not identical.
export let err_end_of_span = errors::new("transform: input and output are not identical")
// errInconsistentByteCount means that Transform returned success (nil
// error) but also returned nSrc inconsistent with the src argument.
let err_inconsistent_byte_count = errors::new("transform: inconsistent byte count returned")
// errShortInternal means that an internal buffer is not large enough
// to make progress and the Transform operation must be aborted.
let err_short_internal = errors::new("transform: short internal buffer")

// Transformer transforms bytes.
export interface Transformer {
    function transform(dst: [byte], src: [byte], at_eof: boolean) -> (integer, integer, Error)
    function reset()
}

// SpanningTransformer extends the Transformer interface with a Span method
// that determines how much of the input already conforms to the Transformer.
export interface SpanningTransformer extends Transformer {
    function span(src: [byte], at_eof: boolean) -> (integer, Error)
}

// NopResetter can be embedded by implementations of Transformer to add a nop
// Reset method.
export struct NopResetter {
}

// Reset implements the Reset method of the Transformer interface.
export function (self_recv: NopResetter).reset() {
}

// Reader wraps another io.Reader by transforming the bytes read.
export struct Reader {
    r: io::Reader,
    t: Transformer,
    err: Error,
    dst: [byte],
    dst0: integer,
    dst1: integer,
    src: [byte],
    src0: integer,
    src1: integer,
    transform_complete: boolean,
}

const DEFAULT_BUF_SIZE = 4096

// NewReader returns a new Reader that wraps r by transforming the bytes read
// via t. It calls Reset on t.
export function new_reader(r: io::Reader, t: Transformer) -> &Reader {
    t.reset()
    return &Reader { r: r, t: t, dst: ([byte])::with_length(DEFAULT_BUF_SIZE), src: ([byte])::with_length(DEFAULT_BUF_SIZE) }
}

// Read implements the io.Reader interface.
export function (mutable r: &Reader).read(p: [byte]) -> (integer, Error) {
    let (mutable n, mutable err) = (0, (nil as Error))
    loop {
        if r.dst0 != r.dst1 {
            n = p.copy_from(r.dst[r.dst0..<r.dst1])
            r.dst0 += n
            if (r.dst0 == r.dst1) and r.transform_complete {
                return (n, r.err)
            }
            return (n, nil)
        } else if r.transform_complete {
            return (0, r.err)
        }
        if (r.src0 != r.src1) or (r.err != nil) {
            r.dst0 = 0
            (r.dst1, n, err) = r.t.transform(r.dst, r.src[r.src0..<r.src1], r.err == io::eof)
            r.src0 += n
            when {
                (err == nil) => {
                    if r.src0 != r.src1 {
                        r.err = err_inconsistent_byte_count
                    }
                    r.transform_complete = r.err != nil
                    continue
                }
                ((err == err_short_dst) and ((r.dst1 != 0) or (n != 0))) => {
                    continue
                }
                ((err == err_short_src) and ((r.src1 - r.src0) != r.src.length()) and (r.err == nil)) => {
                }
                _ => {
                    r.transform_complete = true
                    if (r.err == nil) or (r.err == io::eof) {
                        r.err = err
                    }
                    continue
                }
            }
        }
        if r.src0 != 0 {
            (r.src0, r.src1) = (0, r.src.copy_from(r.src[r.src0..<r.src1]))
        }
        (n, r.err) = r.r.read(r.src[r.src1..])
        r.src1 += n
    }
}

// Writer wraps another io.Writer by transforming the bytes read.
// The user needs to call Close to flush unwritten bytes that may
// be buffered.
export struct Writer {
    w: io::Writer,
    t: Transformer,
    dst: [byte],
    src: [byte],
    n: integer,
}

// NewWriter returns a new Writer that wraps w by transforming the bytes written
// via t. It calls Reset on t.
export function new_writer(w: io::Writer, t: Transformer) -> &Writer {
    t.reset()
    return &Writer { w: w, t: t, dst: ([byte])::with_length(DEFAULT_BUF_SIZE), src: ([byte])::with_length(DEFAULT_BUF_SIZE) }
}

// Write implements the io.Writer interface. If there are not enough
// bytes available to complete a Transform, the bytes will be buffered
// for the next write. Call Close to convert the remaining bytes.
export function (mutable w: &Writer).write(data: [byte]) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable src = data
    if w.n > 0 {
        n = w.src[w.n..].copy_from(data)
        w.n += n
        src = w.src[..<w.n]
    }
    loop {
        let (n_dst, n_src, mutable err_1) = w.t.transform(w.dst, src, false)
        {
            let (_, werr) = w.w.write(w.dst[..<n_dst])
            if werr != nil {
                return (n, werr)
            }
        }
        src = src[n_src..]
        if w.n == 0 {
            n += n_src
        } else if src.length() <= n {
            w.n = 0
            n -= src.length()
            src = data[n..]
            if (n < data.length()) and ((err_1 == nil) or (err_1 == err_short_src)) {
                continue
            }
        }
        when err_1 is {
            err_short_dst => {
                if (n_dst > 0) or (n_src > 0) {
                    continue
                }
            }
            err_short_src => {
                if src.length() < w.src.length() {
                    let m = w.src.copy_from(src)
                    if w.n == 0 {
                        n += m
                    }
                    w.n = m
                    err_1 = nil
                } else if (n_dst > 0) or (n_src > 0) {
                    continue
                }
            }
            nil => {
                if w.n > 0 {
                    err_1 = err_inconsistent_byte_count
                }
            }
        }
        return (n, err_1)
    }
}

// Close implements the io.Closer interface.
export function (w: &Writer).close() -> Error {
    let mutable src = w.src[..<w.n]
    loop {
        let (n_dst, n_src, err) = w.t.transform(w.dst, src, true)
        {
            let (_, werr) = w.w.write(w.dst[..<n_dst])
            if werr != nil {
                return werr
            }
        }
        if err != err_short_dst {
            return err
        }
        src = src[n_src..]
    }
}

struct Nop {
    export NopResetter,
}

export function (self_recv: Nop).transform(dst: [byte], src: [byte], at_eof: boolean) -> (integer, integer, Error) {
    let mutable err: Error = nil
    _ = err
    let n = dst.copy_from(src)
    if n < src.length() {
        err = err_short_dst
    }
    return (n, n, err)
}

export function (self_recv: Nop).span(src: [byte], at_eof: boolean) -> (integer, Error) {
    return (src.length(), nil)
}

struct Discard {
    export NopResetter,
}

export function (self_recv: Discard).transform(dst: [byte], src: [byte], at_eof: boolean) -> (integer, integer, Error) {
    return (0, src.length(), nil)
}

// Discard is a Transformer for which all Transform calls succeed
// by consuming all bytes and writing nothing.
export let discard: Transformer = Discard {}
// Nop is a SpanningTransformer that copies src to dst.
export let nop: SpanningTransformer = Nop {}

// chain is a sequence of links. A chain with N Transformers has N+1 links and
// N+1 buffers. Of those N+1 buffers, the first and last are the src and dst
// buffers given to chain.Transform and the middle N-1 buffers are intermediate
// buffers owned by the chain. The i'th link transforms bytes from the i'th
// buffer chain.link[i].b at read offset chain.link[i].p to the i+1'th buffer
// chain.link[i+1].b at write offset chain.link[i+1].n, for i in [0, N).
struct Chain {
    link: [Link],
    err: Error,
    err_start: integer,
}

function (mutable c: &Chain).fatal_error(err_index: integer, err: Error) {
    {
        let i = err_index + 1
        if i > c.err_start {
            c.err_start = i
            c.err = err
        }
    }
}

struct Link {
    t: Transformer,
    b: [byte],
    p: integer,
    n: integer,
}

function (l: &Link).src() -> [byte] {
    return l.b[l.p..<l.n]
}

function (l: &Link).dst() -> [byte] {
    return l.b[l.n..]
}

// Chain returns a Transformer that applies t in sequence.
export function chain(t: [Transformer]...) -> Transformer {
    if t.length() == 0 {
        return Nop {}
    }
    let mutable c = &Chain { link: ([Link])::with_length(t.length() + 1) }
    for (i, tt) in t {
        c.link[i].t = tt
    }
    let b = ([[byte; DEFAULT_BUF_SIZE]])::with_length(t.length() - 1)
    for i_1 in 0..<b.length() {
        c.link[i_1 + 1].b = b[i_1][..]
    }
    return c
}

// Reset resets the state of Chain. It calls Reset on all the Transformers.
export function (mutable c: &Chain).reset() {
    for (i, l) in c.link {
        if l.t != nil {
            l.t.reset()
        }
        (c.link[i].p, c.link[i].n) = (0, 0)
    }
}

// Transform applies the transformers of c in sequence.
export function (mutable c: &Chain).transform(dst: [byte], src: [byte], at_eof: boolean) -> (integer, integer, Error) {
    let mutable err: Error = nil
    _ = err
    let mutable src_l = &c.link[0]
    let mutable dst_l = &c.link[c.link.length() - 1]
    (src_l.b, src_l.p, src_l.n) = (src, 0, src.length())
    (dst_l.b, dst_l.n) = (dst, 0)
    let mutable last_full: boolean = false
    let mutable need_progress: boolean = false
    {
        let (mutable low, mutable i, high) = (c.err_start, c.err_start, c.link.length() - 2)
        while (low <= i) and (i <= high) {
            let (mutable in, mutable out) = (&c.link[i], &c.link[i + 1])
            let (n_dst_1, n_src_1, err0) = in.t.transform(out.dst(), in.src(), at_eof and (low == i))
            out.n += n_dst_1
            in.p += n_src_1
            if (i > 0) and (in.p == in.n) {
                (in.p, in.n) = (0, 0)
            }
            (need_progress, last_full) = (last_full, false)
            when err0 is {
                err_short_dst => {
                    if i == high {
                        return (dst_l.n, src_l.p, err_short_dst)
                    }
                    if out.n != 0 {
                        i += 1
                        last_full = true
                        continue
                    }
                    c.fatal_error(i, err_short_internal)
                }
                err_short_src => {
                    if i == 0 {
                        err = err_short_src
                        break
                    }
                    if (need_progress and (n_src_1 == 0)) or ((in.n - in.p) == in.b.length()) {
                        c.fatal_error(i, err_short_internal)
                        break
                    }
                    (in.p, in.n) = (0, in.b.copy_from(in.src()))
                    {
                        if i > low {
                            i -= 1
                            continue
                        }
                    }
                }
                nil => {
                    if i > low {
                        i -= 1
                        continue
                    }
                }
                _ => {
                    c.fatal_error(i, err0)
                }
            }
            i += 1
            low = i
        }
    }
    if c.err_start > 0 {
        {
            let mutable i_1 = 1
            while i_1 < c.err_start {
                (c.link[i_1].p, c.link[i_1].n) = (0, 0)
                i_1 += 1
            }
        }
        (err, c.err_start, c.err) = (c.err, 0, nil)
    }
    return (dst_l.n, src_l.p, err)
}

// Deprecated: Use runes.Remove instead.
export function remove_func(f: (r: character) -> boolean) -> Transformer {
    return (f as RemoveF)
}

type RemoveF = (r: character) -> boolean

export function (self_recv: RemoveF).reset() {
}

// Transform implements the Transformer interface.
export function (t: RemoveF).transform(dst: [byte], mutable src: [byte], at_eof: boolean) -> (integer, integer, Error) {
    let mutable n_dst: integer = 0
    _ = n_dst
    let mutable n_src: integer = 0
    _ = n_src
    let mutable err: Error = nil
    _ = err
    {
        let (mutable r, mutable sz) = ((0 as character), 0)
        while src.length() > 0 {
            {
                r = (src[0] as character)
                if r < utf8::RUNE_SELF {
                    sz = 1
                } else {
                    (r, sz) = utf8::decode_rune(src)
                    if sz == 1 {
                        if not at_eof and not utf8::full_rune(src) {
                            err = err_short_src
                            break
                        }
                        if not t(r) {
                            if (n_dst + 3) > dst.length() {
                                err = err_short_dst
                                break
                            }
                            n_dst += dst[n_dst..].copy_from("\uFFFD")
                        }
                        n_src += 1
                        src = src[sz..]
                        continue
                    }
                }
            }
            if not t(r) {
                if (n_dst + sz) > dst.length() {
                    err = err_short_dst
                    break
                }
                n_dst += dst[n_dst..].copy_from(src[..<sz])
            }
            n_src += sz
            src = src[sz..]
        }
    }
    return (n_dst, n_src, err)
}

// grow returns a new []byte that is longer than b, and copies the first n bytes
// of b to the start of the new slice.
function grow(b: [byte], n: integer) -> [byte] {
    let mutable m = b.length()
    if m <= 32 {
        m = 64
    } else if m <= 256 {
        m *= 2
    } else {
        m += m >> 1
    }
    let buf = ([byte])::with_length(m)
    buf.copy_from(b[..<n])
    return buf
}

const INITIAL_BUF_SIZE = 128

// String returns a string with the result of converting s[:n] using t, where
// n <= len(s). If err == nil, n will be len(s). It calls Reset on t.
export function string_val(t: Transformer, s: string) -> (string, integer, Error) {
    let mutable err: Error = nil
    _ = err
    t.reset()
    if s == "" {
        {
            let (_, _, mutable err_1) = t.transform(nil, nil, true)
            if err_1 == nil {
                return ("", 0, nil)
            }
        }
    }
    let buf = ([byte; 2 * INITIAL_BUF_SIZE])::zero()
    let mutable dst = buf[..<INITIAL_BUF_SIZE].with_max_capacity(INITIAL_BUF_SIZE)
    let mutable src = buf[INITIAL_BUF_SIZE..<2 * INITIAL_BUF_SIZE]
    let (mutable n_dst, mutable n_src) = (0, 0)
    let (mutable p_dst, mutable p_src) = (0, 0)
    let mutable p_prefix = 0
    loop {
        let n_1 = src.copy_from(s[p_src..])
        (n_dst, n_src, err) = t.transform(dst, src[..<n_1], (p_src + n_1) == s.length())
        p_dst += n_dst
        p_src += n_src
        if not bytes_pkg::equal(dst[..<n_dst], src[..<n_src]) {
            break
        }
        p_prefix = p_src
        if err == err_short_dst {
            break
        } else if err == err_short_src {
            if n_src == 0 {
                break
            }
        } else if (err != nil) or (p_prefix == s.length()) {
            return ((s[..<p_prefix] as string), p_prefix, err)
        }
    }
    if p_prefix != 0 {
        let mutable new_dst = dst
        if p_dst > new_dst.length() {
            new_dst = ([byte])::with_length((s.length() + n_dst) - n_src)
        }
        new_dst[p_prefix..<p_dst].copy_from(dst[..<n_dst])
        new_dst[..<p_prefix].copy_from(s[..<p_prefix])
        dst = new_dst
    }
    if ((err == nil) and (p_src == s.length())) or ((err != nil) and (err != err_short_dst) and (err != err_short_src)) {
        return ((dst[..<p_dst] as string), p_src, err)
    }
    loop {
        let n_2 = src.copy_from(s[p_src..])
        let at_eof = (p_src + n_2) == s.length()
        let (mutable n_dst_1, mutable n_src_1, mutable err_2) = t.transform(dst[p_dst..], src[..<n_2], at_eof)
        p_dst += n_dst_1
        p_src += n_src_1
        if err_2 == err_short_dst {
            if n_dst_1 == 0 {
                dst = grow(dst, p_dst)
            }
        } else if err_2 == err_short_src {
            if at_eof {
                return ((dst[..<p_dst] as string), p_src, err_2)
            }
            if n_src_1 == 0 {
                src = grow(src, 0)
            }
        } else if (err_2 != nil) or (p_src == s.length()) {
            return ((dst[..<p_dst] as string), p_src, err_2)
        }
    }
}

// Bytes returns a new byte slice with the result of converting b[:n] using t,
// where n <= len(b). If err == nil, n will be len(b). It calls Reset on t.
export function bytes(t: Transformer, b: [byte]) -> ([byte], integer, Error) {
    return do_append(t, 0, ([byte])::with_length(b.length()), b)
}

// Append appends the result of converting src[:n] using t to dst, where
// n <= len(src), If err == nil, n will be len(src). It calls Reset on t.
export function append(t: Transformer, mutable dst: [byte], src: [byte]) -> ([byte], integer, Error) {
    if dst.length() == dst.capacity() {
        let n_1 = src.length() + dst.length()
        let b = ([byte])::with_length(n_1)
        dst = b[..<b.copy_from(dst)]
    }
    return do_append(t, dst.length(), dst[..<dst.capacity()], src)
}

function do_append(t: Transformer, mutable p_dst: integer, mutable dst: [byte], src: [byte]) -> ([byte], integer, Error) {
    t.reset()
    let mutable p_src = 0
    loop {
        let (n_dst, n_src, err_1) = t.transform(dst[p_dst..], src[p_src..], true)
        p_dst += n_dst
        p_src += n_src
        if err_1 != err_short_dst {
            return (dst[..<p_dst], p_src, err_1)
        }
        if n_dst == 0 {
            dst = grow(dst, p_dst)
        }
    }
}
