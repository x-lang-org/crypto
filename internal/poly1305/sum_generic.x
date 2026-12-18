// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// This file provides the generic implementation of Sum and MAC. Other files
// might provide optimized assembly implementations of some of this code.

module poly1305

import encoding.binary
import math.bits

function sum_generic(out: &[byte; TAG_SIZE], msg: [byte], key: &[byte; 32]) {
    let h = new_mac_generic(key)
    h.write(msg)
    h.sum(out)
}

function new_mac_generic(key: &[byte; 32]) -> MacGeneric {
    let m = MacGeneric {}
    initialize(key, &m.MacState)
    return m
}

// macState holds numbers in saturated 64-bit little-endian limbs. That is,
// the value of [x0, x1, x2] is x[0] + x[1] * 2⁶⁴ + x[2] * 2¹²⁸.
struct MacState {
    h: [uint64; 3],
    r: [uint64; 2],
    s: [uint64; 2],
}

struct MacGeneric {
    private MacState,
    buffer: [byte; TAG_SIZE],
    offset: integer,
}

// Write splits the incoming message into TagSize chunks, and passes them to
// update. It buffers incomplete chunks.
export function (mutable h: &MacGeneric).write(mutable p: [byte]) -> (integer, Error) {
    let nn = p.length()
    if h.offset > 0 {
        let n = h.buffer[h.offset..].copy_from(p)
        if (h.offset + n) < TAG_SIZE {
            h.offset += n
            return (nn, nil)
        }
        p = p[n..]
        h.offset = 0
        update_generic(&h.MacState, h.buffer[..])
    }
    {
        let n_1 = p.length() - (p.length() % TAG_SIZE)
        if n_1 > 0 {
            update_generic(&h.MacState, p[..<n_1])
            p = p[n_1..]
        }
    }
    if p.length() > 0 {
        h.offset += h.buffer[h.offset..].copy_from(p)
    }
    return (nn, nil)
}

// Sum flushes the last incomplete chunk from the buffer, if any, and generates
// the MAC output. It does not modify its state, in order to allow for multiple
// calls to Sum, even if no Write is allowed after Sum.
export function (h: &MacGeneric).sum(out: &[byte; TAG_SIZE]) {
    let state = h.MacState
    if h.offset > 0 {
        update_generic(&state, h.buffer[..<h.offset])
    }
    finalize(out, &state.h, &state.s)
}

// [rMask0, rMask1] is the specified Poly1305 clamping mask in little-endian. It
// clears some bits of the secret coefficient to make it possible to implement
// multiplication more efficiently.
const R_MASK0 = 0x0FFFFFFC0FFFFFFF
const R_MASK1 = 0x0FFFFFFC0FFFFFFC

// initialize loads the 256-bit key into the two 128-bit secret values r and s.
function initialize(key: &[byte; 32], mutable m: &MacState) {
    m.r[0] = binary::little_endian.uint64(key[0..<8]) & R_MASK0
    m.r[1] = binary::little_endian.uint64(key[8..<16]) & R_MASK1
    m.s[0] = binary::little_endian.uint64(key[16..<24])
    m.s[1] = binary::little_endian.uint64(key[24..<32])
}

// uint128 holds a 128-bit number as two 64-bit limbs, for use with the
// bits.Mul64 and bits.Add64 intrinsics.
struct Uint128 {
    lo: uint64,
    hi: uint64,
}

function mul64(a: uint64, b: uint64) -> Uint128 {
    let (hi, lo) = bits::mul64(a, b)
    return Uint128 { lo: lo, hi: hi }
}

function add128(a: Uint128, b: Uint128) -> Uint128 {
    let (lo, mutable c) = bits::add64(a.lo, b.lo, 0)
    let (hi, _tmp) = bits::add64(a.hi, b.hi, c)
    c = _tmp
    if c != 0 {
        panic("poly1305: unexpected overflow")
    }
    return Uint128 { lo: lo, hi: hi }
}

function shift_right_by2(mutable a: Uint128) -> Uint128 {
    a.lo = (a.lo >> 2) | ((a.hi & 3) << 62)
    a.hi = a.hi >> 2
    return a
}

// updateGeneric absorbs msg into the state.h accumulator. For each chunk m of
// 128 bits of message, it computes
//
//	h₊ = (h + m) * r  mod  2¹³⁰ - 5
//
// If the msg length is not a multiple of TagSize, it assumes the last
// incomplete chunk is the final one.
function update_generic(mutable state: &MacState, mutable msg: [byte]) {
    let (mutable h0, mutable h1, mutable h2) = (state.h[0], state.h[1], state.h[2])
    let (r0, r1) = (state.r[0], state.r[1])
    while msg.length() > 0 {
        let mutable c: uint64 = 0
        if msg.length() >= TAG_SIZE {
            (h0, c) = bits::add64(h0, binary::little_endian.uint64(msg[0..<8]), 0)
            (h1, c) = bits::add64(h1, binary::little_endian.uint64(msg[8..<16]), c)
            h2 += c + 1
            msg = msg[TAG_SIZE..]
        } else {
            let mutable buf: [byte; TAG_SIZE] = ([byte; TAG_SIZE])::zero()
            buf[..].copy_from(msg)
            buf[msg.length()] = 1
            (h0, c) = bits::add64(h0, binary::little_endian.uint64(buf[0..<8]), 0)
            (h1, c) = bits::add64(h1, binary::little_endian.uint64(buf[8..<16]), c)
            h2 += c
            msg = nil
        }
        let h0r0 = mul64(h0, r0)
        let h1r0 = mul64(h1, r0)
        let h2r0 = mul64(h2, r0)
        let h0r1 = mul64(h0, r1)
        let h1r1 = mul64(h1, r1)
        let h2r1 = mul64(h2, r1)
        if h2r0.hi != 0 {
            panic("poly1305: unexpected overflow")
        }
        if h2r1.hi != 0 {
            panic("poly1305: unexpected overflow")
        }
        let m0 = h0r0
        let m1 = add128(h1r0, h0r1)
        let m2 = add128(h2r0, h1r1)
        let m3 = h2r1
        let t0 = m0.lo
        let (t1, _tmp) = bits::add64(m1.lo, m0.hi, 0)
        c = _tmp
        let (t2, _tmp_1) = bits::add64(m2.lo, m1.hi, c)
        c = _tmp_1
        let (t3, _) = bits::add64(m3.lo, m2.hi, c)
        (h0, h1, h2) = (t0, t1, t2 & MASK_LOW2_BITS)
        let mutable cc = Uint128 { lo: t2 & MASK_NOT_LOW2_BITS, hi: t3 }
        (h0, c) = bits::add64(h0, cc.lo, 0)
        (h1, c) = bits::add64(h1, cc.hi, c)
        h2 += c
        cc = shift_right_by2(cc)
        (h0, c) = bits::add64(h0, cc.lo, 0)
        (h1, c) = bits::add64(h1, cc.hi, c)
        h2 += c
    }
    (state.h[0], state.h[1], state.h[2]) = (h0, h1, h2)
}

const MASK_LOW2_BITS: uint64 = 0x0000000000000003
const MASK_NOT_LOW2_BITS: uint64 = ~MASK_LOW2_BITS

// select64 returns x if v == 1 and y if v == 0, in constant time.
function select64(v: uint64, x: uint64, y: uint64) -> uint64 {
    return (~(v - 1) & x) | ((v - 1) & y)
}

// [p0, p1, p2] is 2¹³⁰ - 5 in little endian order.
const P0 = 0xFFFFFFFFFFFFFFFB
const P1 = 0xFFFFFFFFFFFFFFFF
const P2 = 0x0000000000000003

// finalize completes the modular reduction of h and computes
//
//	out = h + s  mod  2¹²⁸
function finalize(out: &[byte; TAG_SIZE], h: &[uint64; 3], s: &[uint64; 2]) {
    let (mutable h0, mutable h1, h2) = (h[0], h[1], h[2])
    let (h_minus_p0, mutable b) = bits::sub64(h0, P0, 0)
    let (h_minus_p1, _tmp) = bits::sub64(h1, P1, b)
    b = _tmp
    (_, b) = bits::sub64(h2, P2, b)
    h0 = select64(b, h0, h_minus_p0)
    h1 = select64(b, h1, h_minus_p1)
    let (_tmp_1, c) = bits::add64(h0, s[0], 0)
    h0 = _tmp_1
    (h1, _) = bits::add64(h1, s[1], c)
    binary::little_endian.put_uint64(out[0..<8], h0)
    binary::little_endian.put_uint64(out[8..<16], h1)
}
