// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Note: the file data_test.go that is generated should not be checked in.
//x:generate go run maketables.go triegen.go
//x:generate go test -tags test

// Package norm contains types and functions for normalizing Unicode strings.

module norm

import unicode.utf8
import "golang.org/x/text/transform"

// A Form denotes a canonical representation of Unicode code points.
// The Unicode-defined normalization and equivalence forms are:
//
//	NFC   Unicode Normalization Form C
//	NFD   Unicode Normalization Form D
//	NFKC  Unicode Normalization Form KC
//	NFKD  Unicode Normalization Form KD
//
// For a Form f, this documentation uses the notation f(x) to mean
// the bytes or string x converted to the given form.
// A position n in x is called a boundary if conversion to the form can
// proceed independently on both sides:
//
//	f(x) == append(f(x[0:n]), f(x[n:])...)
//
// References: https://unicode.org/reports/tr15/ and
// https://unicode.org/notes/tn5/.
export type Form = integer

export const NFC: Form = 0
export const NFD: Form = 1
export const NFKC: Form = 2
export const NFKD: Form = 3

// Bytes returns f(b). May return b if f(b) = b.
export function (f: Form).bytes(b: [byte]) -> [byte] {
    let src = input_bytes(b)
    let ft = form_table[f]
    let (n, ok) = ft.quick_span_1(src, 0, b.length(), true)
    if ok {
        return b
    }
    let out = ([byte])::with_length_and_capacity(n, b.length())
    out.copy_from(b[0..<n])
    let rb = ReorderBuffer { f: *ft, src: src, nsrc: b.length(), out: out, flush_f: append_flush }
    return do_append_inner(&rb, n)
}

// String returns f(s).
export function (f: Form).string(s: string) -> string {
    let src = input_string(s)
    let ft = form_table[f]
    let (n, ok) = ft.quick_span_1(src, 0, s.length(), true)
    if ok {
        return s
    }
    let out = ([byte])::with_length_and_capacity(n, s.length())
    out.copy_from(s[0..<n])
    let rb = ReorderBuffer { f: *ft, src: src, nsrc: s.length(), out: out, flush_f: append_flush }
    return (do_append_inner(&rb, n) as string)
}

// IsNormal returns true if b == f(b).
export function (f: Form).is_normal(b: [byte]) -> boolean {
    let src = input_bytes(b)
    let ft = form_table[f]
    let (mutable bp, ok) = ft.quick_span_1(src, 0, b.length(), true)
    if ok {
        return true
    }
    let mutable rb = ReorderBuffer { f: *ft, src: src, nsrc: b.length() }
    rb.set_flusher(nil, cmp_normal_bytes)
    while bp < b.length() {
        rb.out = b[bp..]
        {
            bp = decompose_segment(&rb, bp, true)
            if bp < 0 {
                return false
            }
        }
        (bp, _) = rb.f.quick_span_1(rb.src, bp, b.length(), true)
    }
    return true
}

function cmp_normal_bytes(rb: &ReorderBuffer) -> boolean {
    let mutable b = rb.out
    {
        let mutable i = 0
        while i < rb.nrune {
            let info = rb.rune[i]
            if (info.size_field as integer) > b.length() {
                return false
            }
            let mutable p = info.pos
            let pe = p + info.size_field
            while p < pe {
                if b[0] != rb.byte[p] {
                    return false
                }
                b = b[1..]
                p += 1
            }
            i += 1
        }
    }
    return true
}

// IsNormalString returns true if s == f(s).
export function (f: Form).is_normal_string(s: string) -> boolean {
    let src = input_string(s)
    let ft = form_table[f]
    let (mutable bp, ok) = ft.quick_span_1(src, 0, s.length(), true)
    if ok {
        return true
    }
    let rb = ReorderBuffer { f: *ft, src: src, nsrc: s.length() }
    rb.set_flusher(nil, function(rb_1: &ReorderBuffer) -> boolean {
        {
            let mutable i = 0
            while i < rb_1.nrune {
                let info = rb_1.rune[i]
                if (bp + (info.size_field as integer)) > s.length() {
                    return false
                }
                let mutable p = info.pos
                let pe = p + info.size_field
                while p < pe {
                    if s[bp] != rb_1.byte[p] {
                        return false
                    }
                    bp += 1
                    p += 1
                }
                i += 1
            }
        }
        return true
    })
    while bp < s.length() {
        {
            bp = decompose_segment(&rb, bp, true)
            if bp < 0 {
                return false
            }
        }
        (bp, _) = rb.f.quick_span_1(rb.src, bp, s.length(), true)
    }
    return true
}

// patchTail fixes a case where a rune may be incorrectly normalized
// if it is followed by illegal continuation bytes. It returns the
// patched buffer and whether the decomposition is still in progress.
function patch_tail(mutable rb: &ReorderBuffer) -> boolean {
    let (info, p) = last_rune_start(&rb.f, rb.out)
    if (p == -1) or info.is_invalid() {
        return true
    }
    let end = p + (info.size_field as integer)
    let extra = rb.out.length() - end
    if extra > 0 {
        let mutable x = ([byte])::with_length(0)
        x = x.extend(rb.out[rb.out.length() - extra..])
        rb.out = rb.out[..<end]
        decompose_to_last_boundary(rb)
        rb.do_flush()
        rb.out = rb.out.extend(x)
        return false
    }
    let buf = rb.out[p..]
    rb.out = rb.out[..<p]
    decompose_to_last_boundary(rb)
    {
        let s = rb.ss.next_1(info)
        if s == SS_STARTER {
            rb.do_flush()
            rb.ss.first(info)
        } else if s == SS_OVERFLOW {
            rb.do_flush()
            rb.insert_cgj()
            rb.ss = 0
        }
    }
    rb.insert_unsafe(input_bytes(buf), 0, info)
    return true
}

function append_quick(mutable rb: &ReorderBuffer, i: integer) -> integer {
    if rb.nsrc == i {
        return i
    }
    let (end, _) = rb.f.quick_span_1(rb.src, i, rb.nsrc, true)
    rb.out = rb.src.append_slice(rb.out, i, end)
    return end
}

// Append returns f(append(out, b...)).
// The buffer out must be nil, empty, or equal to f(out).
export function (f: Form).append(out: [byte], src: [byte]...) -> [byte] {
    return f.do_append(out, input_bytes(src), src.length())
}

function (f: Form).do_append(mutable out: [byte], src: Input, n: integer) -> [byte] {
    if n == 0 {
        return out
    }
    let ft = form_table[f]
    if out.length() == 0 {
        let (p, _) = ft.quick_span_1(src, 0, n, true)
        out = src.append_slice(out, 0, p)
        if p == n {
            return out
        }
        let rb = ReorderBuffer { f: *ft, src: src, nsrc: n, out: out, flush_f: append_flush }
        return do_append_inner(&rb, p)
    }
    let rb_1 = ReorderBuffer { f: *ft, src: src, nsrc: n }
    return do_append(&rb_1, out, 0)
}

function do_append(mutable rb: &ReorderBuffer, out: [byte], mutable p: integer) -> [byte] {
    rb.set_flusher(out, append_flush)
    let (src, n) = (rb.src, rb.nsrc)
    let mutable do_merge = out.length() > 0
    {
        let q = src.skip_continuation_bytes(p)
        if q > p {
            rb.out = src.append_slice(rb.out, p, q)
            p = q
            do_merge = patch_tail(rb)
        }
    }
    let fd = &rb.f
    if do_merge {
        let mutable info = Properties { flags: 0x80, size_field: 1 }
        if p < n {
            info = fd.info(src, p)
            if not info.boundary_before() or (info.n_leading_non_starters() > 0) {
                if p == 0 {
                    decompose_to_last_boundary(rb)
                }
                p = decompose_segment(rb, p, true)
            }
        }
        if info.is_invalid() {
            rb.do_flush()
            return src.append_slice(rb.out, p, n)
        }
        if rb.nrune > 0 {
            return do_append_inner(rb, p)
        }
    }
    p = append_quick(rb, p)
    return do_append_inner(rb, p)
}

function do_append_inner(rb: &ReorderBuffer, mutable p: integer) -> [byte] {
    {
        let n = rb.nsrc
        while p < n {
            p = decompose_segment(rb, p, true)
            p = append_quick(rb, p)
        }
    }
    return rb.out
}

// AppendString returns f(append(out, []byte(s))).
// The buffer out must be nil, empty, or equal to f(out).
export function (f: Form).append_string(out: [byte], src: string) -> [byte] {
    return f.do_append(out, input_string(src), src.length())
}

// QuickSpan returns a boundary n such that b[0:n] == f(b[0:n]).
// It is not guaranteed to return the largest such n.
export function (f: Form).quick_span(b: [byte]) -> integer {
    let (n, _) = form_table[f].quick_span_1(input_bytes(b), 0, b.length(), true)
    return n
}

// Span implements transform.SpanningTransformer. It returns a boundary n such
// that b[0:n] == f(b[0:n]). It is not guaranteed to return the largest such n.
export function (f: Form).span(b: [byte], at_eof: boolean) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    let (_tmp, ok) = form_table[f].quick_span_1(input_bytes(b), 0, b.length(), at_eof)
    n = _tmp
    if n < b.length() {
        if not ok {
            err = transform::err_end_of_span
        } else {
            err = transform::err_short_src
        }
    }
    return (n, err)
}

// SpanString returns a boundary n such that s[0:n] == f(s[0:n]).
// It is not guaranteed to return the largest such n.
export function (f: Form).span_string(s: string, at_eof: boolean) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    let (_tmp, ok) = form_table[f].quick_span_1(input_string(s), 0, s.length(), at_eof)
    n = _tmp
    if n < s.length() {
        if not ok {
            err = transform::err_end_of_span
        } else {
            err = transform::err_short_src
        }
    }
    return (n, err)
}

// quickSpan returns a boundary n such that src[0:n] == f(src[0:n]) and
// whether any non-normalized parts were found. If atEOF is false, n will
// not point past the last segment if this segment might be become
// non-normalized by appending other runes.
function (f: &FormInfo).quick_span_1(src: Input, mutable i: integer, end: integer, at_eof: boolean) -> (integer, boolean) {
    let mutable n: integer = 0
    _ = n
    let mutable last_cc: uint8 = 0
    let mutable ss = (0 as StreamSafe)
    let mutable last_seg_start = i
    {
        n = end
        while i < n {
            {
                let j = src.skip_ascii(i, n)
                if i != j {
                    i = j
                    last_seg_start = i - 1
                    last_cc = 0
                    ss = 0
                    continue
                }
            }
            let info = f.info(src, i)
            if info.is_invalid() {
                if at_eof {
                    return (n, true)
                }
                return (last_seg_start, true)
            }
            when ss.next_1(info) is {
                SS_STARTER => {
                    last_seg_start = i
                }
                SS_OVERFLOW => {
                    return (last_seg_start, false)
                }
                SS_SUCCESS => {
                    if last_cc > info.ccc_field {
                        return (last_seg_start, false)
                    }
                }
            }
            if f.composing {
                if not info.is_yes_c() {
                    break
                }
            } else {
                if not info.is_yes_d() {
                    break
                }
            }
            last_cc = info.ccc_field
            i += (info.size_field as integer)
        }
    }
    if i == n {
        if not at_eof {
            n = last_seg_start
        }
        return (n, true)
    }
    return (last_seg_start, false)
}

// QuickSpanString returns a boundary n such that s[0:n] == f(s[0:n]).
// It is not guaranteed to return the largest such n.
export function (f: Form).quick_span_string(s: string) -> integer {
    let (n, _) = form_table[f].quick_span_1(input_string(s), 0, s.length(), true)
    return n
}

// FirstBoundary returns the position i of the first boundary in b
// or -1 if b contains no boundary.
export function (f: Form).first_boundary(b: [byte]) -> integer {
    return f.first_boundary_1(input_bytes(b), b.length())
}

function (f: Form).first_boundary_1(src: Input, nsrc: integer) -> integer {
    let mutable i = src.skip_continuation_bytes(0)
    if i >= nsrc {
        return -1
    }
    let fd = form_table[f]
    let ss = (0 as StreamSafe)
    loop {
        let info = fd.info(src, i)
        if info.is_invalid() {
            return -1
        }
        {
            let s = ss.next_1(info)
            if s != SS_SUCCESS {
                return i
            }
        }
        i += (info.size_field as integer)
        if i >= nsrc {
            if not info.boundary_after() and not ss.is_max() {
                return -1
            }
            return nsrc
        }
    }
}

// FirstBoundaryInString returns the position i of the first boundary in s
// or -1 if s contains no boundary.
export function (f: Form).first_boundary_in_string(s: string) -> integer {
    return f.first_boundary_1(input_string(s), s.length())
}

// NextBoundary reports the index of the boundary between the first and next
// segment in b or -1 if atEOF is false and there are not enough bytes to
// determine this boundary.
export function (f: Form).next_boundary(b: [byte], at_eof: boolean) -> integer {
    return f.next_boundary_1(input_bytes(b), b.length(), at_eof)
}

// NextBoundaryInString reports the index of the boundary between the first and
// next segment in b or -1 if atEOF is false and there are not enough bytes to
// determine this boundary.
export function (f: Form).next_boundary_in_string(s: string, at_eof: boolean) -> integer {
    return f.next_boundary_1(input_string(s), s.length(), at_eof)
}

function (f: Form).next_boundary_1(src: Input, nsrc: integer, at_eof: boolean) -> integer {
    if nsrc == 0 {
        if at_eof {
            return 0
        }
        return -1
    }
    let fd = form_table[f]
    let mutable info = fd.info(src, 0)
    if info.is_invalid() {
        if at_eof {
            return 1
        }
        return -1
    }
    let ss = (0 as StreamSafe)
    ss.first(info)
    {
        let mutable i = (info.size_field as integer)
        while i < nsrc {
            info = fd.info(src, i)
            if info.is_invalid() {
                if at_eof {
                    return i
                }
                return -1
            }
            {
                let s = ss.next_1(info)
                if s != SS_SUCCESS {
                    return i
                }
            }
            i += (info.size_field as integer)
        }
    }
    if not at_eof and not info.boundary_after() and not ss.is_max() {
        return -1
    }
    return nsrc
}

// LastBoundary returns the position i of the last boundary in b
// or -1 if b contains no boundary.
export function (f: Form).last_boundary(b: [byte]) -> integer {
    return last_boundary(form_table[f], b)
}

function last_boundary(fd: &FormInfo, b: [byte]) -> integer {
    let mutable i = b.length()
    let (mutable info, mutable p) = last_rune_start(fd, b)
    if p == -1 {
        return -1
    }
    if info.is_invalid() {
        if p == 0 {
            return -1
        }
        i = p
        (info, p) = last_rune_start(fd, b[..<i])
        if p == -1 {
            return i
        }
    }
    if (p + (info.size_field as integer)) != i {
        return i
    }
    if info.boundary_after() {
        return i
    }
    let ss = (0 as StreamSafe)
    let mutable v = ss.backwards(info)
    {
        i = p
        while (i >= 0) and (v != SS_STARTER) {
            (info, p) = last_rune_start(fd, b[..<i])
            {
                v = ss.backwards(info)
                if v == SS_OVERFLOW {
                    break
                }
            }
            if (p + (info.size_field as integer)) != i {
                if p == -1 {
                    return -1
                }
                return i
            }
            i = p
        }
    }
    return i
}

// decomposeSegment scans the first segment in src into rb. It inserts 0x034f
// (Grapheme Joiner) when it encounters a sequence of more than 30 non-starters
// and returns the number of bytes consumed from src or iShortDst or iShortSrc.
function decompose_segment(rb: &ReorderBuffer, mutable sp: integer, at_eof: boolean) -> integer {
    let mutable info = rb.f.info(rb.src, sp)
    if info.is_invalid() {
        return sp + 1
    }
    {
        let s = rb.ss.next_1(info)
        if s == SS_STARTER {
            if rb.nrune > 0 {
                jump 'end
            }
        } else if s == SS_OVERFLOW {
            rb.insert_cgj()
            jump 'end
        }
    }
    {
        let err = rb.insert_flush(rb.src, sp, info)
        if err != I_SUCCESS {
            return (err as integer)
        }
    }
    loop {
        sp += (info.size_field as integer)
        if sp >= rb.nsrc {
            if not at_eof and not info.boundary_after() {
                return (I_SHORT_SRC as integer)
            }
            break
        }
        info = rb.f.info(rb.src, sp)
        if info.is_invalid() {
            if not at_eof {
                return (I_SHORT_SRC as integer)
            }
            break
        }
        {
            let s_1 = rb.ss.next_1(info)
            if s_1 == SS_STARTER {
                break
            } else if s_1 == SS_OVERFLOW {
                rb.insert_cgj()
                break
            }
        }
        {
            let err_1 = rb.insert_flush(rb.src, sp, info)
            if err_1 != I_SUCCESS {
                return (err_1 as integer)
            }
        }
    }
    label 'end:
    if not rb.do_flush() {
        return (I_SHORT_DST as integer)
    }
    return sp
}

// lastRuneStart returns the runeInfo and position of the last
// rune in buf or the zero runeInfo and -1 if no rune was found.
function last_rune_start(fd: &FormInfo, buf: [byte]) -> (Properties, integer) {
    let mutable p = buf.length() - 1
    while (p >= 0) and not utf8::rune_start(buf[p]) {
        p -= 1
    }
    if p < 0 {
        return (Properties {}, -1)
    }
    return (fd.info(input_bytes(buf), p), p)
}

// decomposeToLastBoundary finds an open segment at the end of the buffer
// and scans it into rb. Returns the buffer minus the last segment.
function decompose_to_last_boundary(mutable rb: &ReorderBuffer) {
    let fd = &rb.f
    let (mutable info, mutable i) = last_rune_start(fd, rb.out)
    if (info.size_field as integer) != (rb.out.length() - i) {
        return
    }
    if info.boundary_after() {
        return
    }
    let mutable add: [Properties; MAX_NON_STARTERS + 1] = ([Properties; MAX_NON_STARTERS + 1])::zero()
    let mutable padd = 0
    let ss = (0 as StreamSafe)
    let mutable p = rb.out.length()
    loop {
        add[padd] = info
        let v = ss.backwards(info)
        if v == SS_OVERFLOW {
            break
        }
        padd += 1
        p -= (info.size_field as integer)
        if (v == SS_STARTER) or (p < 0) {
            break
        }
        (info, i) = last_rune_start(fd, rb.out[..<p])
        if (info.size_field as integer) != (p - i) {
            break
        }
    }
    rb.ss = ss
    let buf: [byte; MAX_BUFFER_SIZE * utf8::UTF_MAX] = ([byte; MAX_BUFFER_SIZE * utf8::UTF_MAX])::zero()
    let mutable cp = buf[..<buf[..].copy_from(rb.out[p..])]
    rb.out = rb.out[..<p]
    {
        padd -= 1
        while padd >= 0 {
            info = add[padd]
            rb.insert_unsafe(input_bytes(cp), 0, info)
            cp = cp[info.size_field..]
            padd -= 1
        }
    }
}
