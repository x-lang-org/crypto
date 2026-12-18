// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module norm

import fmt
import unicode.utf8

// MaxSegmentSize is the maximum size of a byte buffer needed to consider any
// sequence of starter and non-starter runes for the purpose of normalization.
export const MAX_SEGMENT_SIZE = MAX_BYTE_BUFFER_SIZE

// An Iter iterates over a string or byte slice, while normalizing it
// to a given Form.
export struct Iter {
    rb: ReorderBuffer,
    buf: [byte; MAX_BYTE_BUFFER_SIZE],
    info: Properties,
    next_field: IterFunc,
    ascii_f: IterFunc,
    p: integer,
    multi_seg: [byte],
}

type IterFunc = (&Iter) -> [byte]

// Init initializes i to iterate over src after normalizing it to Form f.
export function (mutable i: &Iter).init(f: Form, src: [byte]) {
    i.p = 0
    if src.length() == 0 {
        i.set_done()
        i.rb.nsrc = 0
        return
    }
    i.multi_seg = nil
    i.rb.init_1(f, src)
    i.next_field = i.rb.f.next_main
    i.ascii_f = next_ascii_bytes
    i.info = i.rb.f.info(i.rb.src, i.p)
    i.rb.ss.first(i.info)
}

// InitString initializes i to iterate over src after normalizing it to Form f.
export function (mutable i: &Iter).init_string(f: Form, src: string) {
    i.p = 0
    if src.length() == 0 {
        i.set_done()
        i.rb.nsrc = 0
        return
    }
    i.multi_seg = nil
    i.rb.init_string_1(f, src)
    i.next_field = i.rb.f.next_main
    i.ascii_f = next_ascii_string
    i.info = i.rb.f.info(i.rb.src, i.p)
    i.rb.ss.first(i.info)
}

// Seek sets the segment to be returned by the next call to Next to start
// at position p.  It is the responsibility of the caller to set p to the
// start of a segment.
export function (mutable i: &Iter).seek(offset: int64, whence: integer) -> (int64, Error) {
    let mutable abs: int64 = 0
    when whence is {
        0 => {
            abs = offset
        }
        1 => {
            abs = (i.p as int64) + offset
        }
        2 => {
            abs = (i.rb.nsrc as int64) + offset
        }
        _ => {
            return (0, fmt::errorf("norm: invalid whence"))
        }
    }
    if abs < 0 {
        return (0, fmt::errorf("norm: negative position"))
    }
    if (abs as integer) >= i.rb.nsrc {
        i.set_done()
        return ((i.p as int64), nil)
    }
    i.p = (abs as integer)
    i.multi_seg = nil
    i.next_field = i.rb.f.next_main
    i.info = i.rb.f.info(i.rb.src, i.p)
    i.rb.ss.first(i.info)
    return (abs, nil)
}

// returnSlice returns a slice of the underlying input type as a byte slice.
// If the underlying is of type []byte, it will simply return a slice.
// If the underlying is of type string, it will copy the slice to the buffer
// and return that.
function (i: &Iter).return_slice(a: integer, b: integer) -> [byte] {
    if i.rb.src.bytes == nil {
        return i.buf[..<i.buf[..].copy_from(i.rb.src.str[a..<b])]
    }
    return i.rb.src.bytes[a..<b]
}

// Pos returns the byte position at which the next call to Next will commence processing.
export function (i: &Iter).pos() -> integer {
    return i.p
}

function (mutable i: &Iter).set_done() {
    i.next_field = next_done
    i.p = i.rb.nsrc
}

// Done returns true if there is no more input to process.
export function (i: &Iter).done() -> boolean {
    return i.p >= i.rb.nsrc
}

// Next returns f(i.input[i.Pos():n]), where n is a boundary of i.input.
// For any input a and b for which f(a) == f(b), subsequent calls
// to Next will return the same segments.
// Modifying runes are grouped together with the preceding starter, if such a starter exists.
// Although not guaranteed, n will typically be the smallest possible n.
export function (i: &Iter).next() -> [byte] {
    return i.next_field(i)
}

function next_ascii_bytes(mutable i: &Iter) -> [byte] {
    let p = i.p + 1
    if p >= i.rb.nsrc {
        let p0 = i.p
        i.set_done()
        return i.rb.src.bytes[p0..<p]
    }
    if i.rb.src.bytes[p] < utf8::RUNE_SELF {
        let p0_1 = i.p
        i.p = p
        return i.rb.src.bytes[p0_1..<p]
    }
    i.info = i.rb.f.info(i.rb.src, i.p)
    i.next_field = i.rb.f.next_main
    return i.next_field(i)
}

function next_ascii_string(mutable i: &Iter) -> [byte] {
    let p = i.p + 1
    if p >= i.rb.nsrc {
        i.buf[0] = i.rb.src.str[i.p]
        i.set_done()
        return i.buf[..<1]
    }
    if i.rb.src.str[p] < utf8::RUNE_SELF {
        i.buf[0] = i.rb.src.str[i.p]
        i.p = p
        return i.buf[..<1]
    }
    i.info = i.rb.f.info(i.rb.src, i.p)
    i.next_field = i.rb.f.next_main
    return i.next_field(i)
}

function next_hangul(mutable i: &Iter) -> [byte] {
    let p = i.p
    let next = p + HANGUL_UTF8_SIZE
    if next >= i.rb.nsrc {
        i.set_done()
    } else if i.rb.src.hangul(next) == 0 {
        i.rb.ss.next_1(i.info)
        i.info = i.rb.f.info(i.rb.src, i.p)
        i.next_field = i.rb.f.next_main
        return i.next_field(i)
    }
    i.p = next
    return i.buf[..<decompose_hangul(i.buf[..], i.rb.src.hangul(p))]
}

function next_done(i: &Iter) -> [byte] {
    return nil
}

// nextMulti is used for iterating over multi-segment decompositions
// for decomposing normal forms.
function next_multi(mutable i: &Iter) -> [byte] {
    let mutable j = 0
    let d = i.multi_seg
    {
        j = 1
        while (j < d.length()) and not utf8::rune_start(d[j]) {
            j += 1
        }
    }
    while j < d.length() {
        let info = i.rb.f.info(Input { bytes: d }, j)
        if info.boundary_before() {
            i.multi_seg = d[j..]
            return d[..<j]
        }
        j += (info.size_field as integer)
    }
    i.next_field = i.rb.f.next_main
    return i.next_field(i)
}

// nextMultiNorm is used for iterating over multi-segment decompositions
// for composing normal forms.
function next_multi_norm(mutable i: &Iter) -> [byte] {
    let mutable j = 0
    let d = i.multi_seg
    while j < d.length() {
        let info = i.rb.f.info(Input { bytes: d }, j)
        if info.boundary_before() {
            i.rb.compose()
            let seg = i.buf[..<i.rb.flush_copy(i.buf[..])]
            i.rb.insert_unsafe(Input { bytes: d }, j, info)
            i.multi_seg = d[j + (info.size_field as integer)..]
            return seg
        }
        i.rb.insert_unsafe(Input { bytes: d }, j, info)
        j += (info.size_field as integer)
    }
    i.multi_seg = nil
    i.next_field = next_composed
    return do_norm_composed(i)
}

// nextDecomposed is the implementation of Next for forms NFD and NFKD.
function next_decomposed(mutable i: &Iter) -> [byte] {
    let mutable outp = 0
    let (mutable in_copy_start, mutable out_copy_start) = (i.p, 0)
    loop {
        {
            let sz = (i.info.size_field as integer)
            if sz <= 1 {
                i.rb.ss = 0
                let mutable p = i.p
                i.p += 1
                if i.p >= i.rb.nsrc {
                    i.set_done()
                    return i.return_slice(p, i.p)
                } else if i.rb.src.byte(i.p) < utf8::RUNE_SELF {
                    i.next_field = i.ascii_f
                    return i.return_slice(p, i.p)
                }
                outp += 1
            } else {
                {
                    let mutable d = i.info.decomposition()
                    if d != nil {
                        let mutable p_1 = outp + d.length()
                        if outp > 0 {
                            i.rb.src.copy_slice(i.buf[out_copy_start..], in_copy_start, i.p)
                            if p_1 > i.buf.length() {
                                return i.buf[..<outp]
                            }
                        } else if i.info.multi_segment() {
                            if i.multi_seg == nil {
                                i.multi_seg = d
                                i.next_field = next_multi
                                return next_multi(i)
                            }
                            d = i.multi_seg
                            i.multi_seg = nil
                            p_1 = d.length()
                        }
                        let prev_cc = i.info.tccc
                        {
                            i.p += sz
                            if i.p >= i.rb.nsrc {
                                i.set_done()
                                i.info = Properties {}
                            } else {
                                i.info = i.rb.f.info(i.rb.src, i.p)
                            }
                        }
                        when i.rb.ss.next_1(i.info) is {
                            SS_OVERFLOW => {
                                i.next_field = next_cgj_decompose
                                {
                                    if outp > 0 {
                                        i.buf[outp..].copy_from(d)
                                        return i.buf[..<p_1]
                                    }
                                    return d
                                }
                            }
                            SS_STARTER => {
                                if outp > 0 {
                                    i.buf[outp..].copy_from(d)
                                    return i.buf[..<p_1]
                                }
                                return d
                            }
                        }
                        i.buf[outp..].copy_from(d)
                        outp = p_1
                        (in_copy_start, out_copy_start) = (i.p, outp)
                        if i.info.ccc_field < prev_cc {
                            jump 'do_norm
                        }
                        continue
                    } else {
                        {
                            let r = i.rb.src.hangul(i.p)
                            if r != 0 {
                                outp = decompose_hangul(i.buf[..], r)
                                i.p += HANGUL_UTF8_SIZE
                                (in_copy_start, out_copy_start) = (i.p, outp)
                                if i.p >= i.rb.nsrc {
                                    i.set_done()
                                    break
                                } else if i.rb.src.hangul(i.p) != 0 {
                                    i.next_field = next_hangul
                                    return i.buf[..<outp]
                                }
                            } else {
                                let mutable p_2 = outp + sz
                                if p_2 > i.buf.length() {
                                    break
                                }
                                outp = p_2
                                i.p += sz
                            }
                        }
                    }
                }
            }
        }
        if i.p >= i.rb.nsrc {
            i.set_done()
            break
        }
        let prev_cc_1 = i.info.tccc
        i.info = i.rb.f.info(i.rb.src, i.p)
        {
            let v = i.rb.ss.next_1(i.info)
            if v == SS_STARTER {
                break
            } else if v == SS_OVERFLOW {
                i.next_field = next_cgj_decompose
                break
            }
        }
        if i.info.ccc_field < prev_cc_1 {
            jump 'do_norm
        }
    }
    if out_copy_start == 0 {
        return i.return_slice(in_copy_start, i.p)
    } else if in_copy_start < i.p {
        i.rb.src.copy_slice(i.buf[out_copy_start..], in_copy_start, i.p)
    }
    return i.buf[..<outp]
    label 'do_norm:
    i.rb.src.copy_slice(i.buf[out_copy_start..], in_copy_start, i.p)
    i.rb.insert_decomposed(i.buf[0..<outp])
    return do_norm_decomposed(i)
}

function do_norm_decomposed(mutable i: &Iter) -> [byte] {
    loop {
        i.rb.insert_unsafe(i.rb.src, i.p, i.info)
        {
            i.p += (i.info.size_field as integer)
            if i.p >= i.rb.nsrc {
                i.set_done()
                break
            }
        }
        i.info = i.rb.f.info(i.rb.src, i.p)
        if i.info.ccc_field == 0 {
            break
        }
        {
            let s = i.rb.ss.next_1(i.info)
            if s == SS_OVERFLOW {
                i.next_field = next_cgj_decompose
                break
            }
        }
    }
    return i.buf[..<i.rb.flush_copy(i.buf[..])]
}

function next_cgj_decompose(mutable i: &Iter) -> [byte] {
    i.rb.ss = 0
    i.rb.insert_cgj()
    i.next_field = next_decomposed
    i.rb.ss.first(i.info)
    let buf = do_norm_decomposed(i)
    return buf
}

// nextComposed is the implementation of Next for forms NFC and NFKC.
function next_composed(mutable i: &Iter) -> [byte] {
    let (mutable outp, startp) = (0, i.p)
    let mutable prev_cc: uint8 = 0
    loop {
        if not i.info.is_yes_c() {
            jump 'do_norm
        }
        prev_cc = i.info.tccc
        let p = outp + (i.info.size_field as integer)
        if p > i.buf.length() {
            break
        }
        outp = p
        i.p += (i.info.size_field as integer)
        if i.p >= i.rb.nsrc {
            i.set_done()
            break
        } else if i.rb.src.byte(i.p) < utf8::RUNE_SELF {
            i.rb.ss = 0
            i.next_field = i.ascii_f
            break
        }
        i.info = i.rb.f.info(i.rb.src, i.p)
        {
            let v = i.rb.ss.next_1(i.info)
            if v == SS_STARTER {
                break
            } else if v == SS_OVERFLOW {
                i.next_field = next_cgj_compose
                break
            }
        }
        if i.info.ccc_field < prev_cc {
            jump 'do_norm
        }
    }
    return i.return_slice(startp, i.p)
    label 'do_norm:
    i.p = startp
    i.info = i.rb.f.info(i.rb.src, i.p)
    i.rb.ss.first(i.info)
    if i.info.multi_segment() {
        let d = i.info.decomposition()
        let info = i.rb.f.info(Input { bytes: d }, 0)
        i.rb.insert_unsafe(Input { bytes: d }, 0, info)
        i.multi_seg = d[(info.size_field as integer)..]
        i.next_field = next_multi_norm
        return next_multi_norm(i)
    }
    i.rb.ss.first(i.info)
    i.rb.insert_unsafe(i.rb.src, i.p, i.info)
    return do_norm_composed(i)
}

function do_norm_composed(mutable i: &Iter) -> [byte] {
    loop {
        {
            i.p += (i.info.size_field as integer)
            if i.p >= i.rb.nsrc {
                i.set_done()
                break
            }
        }
        i.info = i.rb.f.info(i.rb.src, i.p)
        {
            let s = i.rb.ss.next_1(i.info)
            if s == SS_STARTER {
                break
            } else if s == SS_OVERFLOW {
                i.next_field = next_cgj_compose
                break
            }
        }
        i.rb.insert_unsafe(i.rb.src, i.p, i.info)
    }
    i.rb.compose()
    let seg = i.buf[..<i.rb.flush_copy(i.buf[..])]
    return seg
}

function next_cgj_compose(mutable i: &Iter) -> [byte] {
    i.rb.ss = 0
    i.rb.insert_cgj()
    i.next_field = next_composed
    i.rb.ss.first(i.info)
    i.rb.insert_unsafe(i.rb.src, i.p, i.info)
    return do_norm_composed(i)
}
