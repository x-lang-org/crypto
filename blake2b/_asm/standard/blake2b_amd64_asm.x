// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module main

import "github.com/mmcloughlin/avo/build" as .
import "github.com/mmcloughlin/avo/operand" as .
import "github.com/mmcloughlin/avo/reg" as .
import "golang.org/x/crypto/blake2b" as _

export const THAT_PESKY_UNICODE_DOT = "\u00b7"

let mutable iv0_data_ptr: &Mem
let mutable iv1_data_ptr: &Mem
let mutable iv2_data_ptr: &Mem
let mutable iv3_data_ptr: &Mem
let mutable c40_data_ptr: &Mem
let mutable c48_data_ptr: &Mem

function main() {
    package("golang.org/x/crypto/blake2b")
    constraint_expr("amd64,gc,!purego")
    hash_blocks_sse4()
    generate()
}

export function shuffle(v2: VecPhysical, v3: VecPhysical, v4: VecPhysical, v5: VecPhysical, v6: VecPhysical, v7: VecPhysical, t1: VecPhysical, t2: VecPhysical) {
    movo(v4, t1)
    movo(v5, v4)
    movo(t1, v5)
    movo(v6, t1)
    punpcklqdq(v6, t2)
    punpckhqdq(v7, v6)
    punpckhqdq(t2, v6)
    punpcklqdq(v7, t2)
    movo(t1, v7)
    movo(v2, t1)
    punpckhqdq(t2, v7)
    punpcklqdq(v3, t2)
    punpckhqdq(t2, v2)
    punpcklqdq(t1, t2)
    punpckhqdq(t2, v3)
}

export function shuffle_inv(v2: VecPhysical, v3: VecPhysical, v4: VecPhysical, v5: VecPhysical, v6: VecPhysical, v7: VecPhysical, t1: VecPhysical, t2: VecPhysical) {
    movo(v4, t1)
    movo(v5, v4)
    movo(t1, v5)
    movo(v2, t1)
    punpcklqdq(v2, t2)
    punpckhqdq(v3, v2)
    punpckhqdq(t2, v2)
    punpcklqdq(v3, t2)
    movo(t1, v3)
    movo(v6, t1)
    punpckhqdq(t2, v3)
    punpcklqdq(v7, t2)
    punpckhqdq(t2, v6)
    punpcklqdq(t1, t2)
    punpckhqdq(t2, v7)
}

export function half_round(v0: VecPhysical, v1: VecPhysical, v2: VecPhysical, v3: VecPhysical, v4: VecPhysical, v5: VecPhysical, v6: VecPhysical, v7: VecPhysical, m0: Op, m1: Op, m2: Op, m3: Op, t0: VecPhysical, c40: VecPhysical, c48: VecPhysical) {
    paddq(m0, v0)
    paddq(m1, v1)
    paddq(v2, v0)
    paddq(v3, v1)
    pxor(v0, v6)
    pxor(v1, v7)
    pshufd(imm(0xB1), v6, v6)
    pshufd(imm(0xB1), v7, v7)
    paddq(v6, v4)
    paddq(v7, v5)
    pxor(v4, v2)
    pxor(v5, v3)
    pshufb(c40, v2)
    pshufb(c40, v3)
    paddq(m2, v0)
    paddq(m3, v1)
    paddq(v2, v0)
    paddq(v3, v1)
    pxor(v0, v6)
    pxor(v1, v7)
    pshufb(c48, v6)
    pshufb(c48, v7)
    paddq(v6, v4)
    paddq(v7, v5)
    pxor(v4, v2)
    pxor(v5, v3)
    movou(v2, t0)
    paddq(v2, t0)
    psrlq(imm(63), v2)
    pxor(t0, v2)
    movou(v3, t0)
    paddq(v3, t0)
    psrlq(imm(63), v3)
    pxor(t0, v3)
}

export function load_msg(m0: VecPhysical, m1: VecPhysical, m2: VecPhysical, m3: VecPhysical, src: GPPhysical, i0: integer, i1: integer, i2: integer, i3: integer, i4: integer, i5: integer, i6: integer, i7: integer) {
    movq(Mem { base: src }.offset(i0 * 8), m0)
    pinsrq(imm(1), Mem { base: src }.offset(i1 * 8), m0)
    movq(Mem { base: src }.offset(i2 * 8), m1)
    pinsrq(imm(1), Mem { base: src }.offset(i3 * 8), m1)
    movq(Mem { base: src }.offset(i4 * 8), m2)
    pinsrq(imm(1), Mem { base: src }.offset(i5 * 8), m2)
    movq(Mem { base: src }.offset(i6 * 8), m3)
    pinsrq(imm(1), Mem { base: src }.offset(i7 * 8), m3)
}

function hash_blocks_sse4() {
    implement("hashBlocksSSE4")
    attributes(4)
    alloc_local(288)
    load(param("h"), rax)
    load(param("c"), rbx)
    load(param("flag"), rcx)
    load(param("blocks").base(), rsi)
    load(param("blocks").len(), rdi)
    movq(rsp, r10)
    addq(imm(15), r10)
    andq(i32(-16), r10)
    let iv3 = iv3_data()
    movou(iv3, x0)
    movo(x0, Mem { base: r10 }.offset(0))
    xorq(rcx, Mem { base: r10 }.offset(0))
    let c40 = c40_data()
    let c48 = c48_data()
    movou(c40, x13)
    movou(c48, x14)
    movou(Mem { base: ax }.offset(0), x12)
    movou(Mem { base: ax }.offset(16), x15)
    movq(Mem { base: bx }.offset(0), r8)
    movq(Mem { base: bx }.offset(8), r9)
    label_("loop")
    addq(imm(128), r8)
    cmpq(r8, imm(128))
    jge(label_ref("noinc"))
    incq(r9)
    label_("noinc")
    movq(r8, x8)
    pinsrq(imm(1), r9, x8)
    let iv0 = iv0_data()
    let iv1 = iv1_data()
    let iv2 = iv2_data()
    movo(x12, x0)
    movo(x15, x1)
    movou(Mem { base: ax }.offset(32), x2)
    movou(Mem { base: ax }.offset(48), x3)
    movou(iv0, x4)
    movou(iv1, x5)
    movou(iv2, x6)
    pxor(x8, x6)
    movo(Mem { base: r10 }.offset(0), x7)
    load_msg(x8, x9, x10, x11, si, 0, 2, 4, 6, 1, 3, 5, 7)
    movo(x8, Mem { base: r10 }.offset(16))
    movo(x9, Mem { base: r10 }.offset(32))
    movo(x10, Mem { base: r10 }.offset(48))
    movo(x11, Mem { base: r10 }.offset(64))
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x11, x13, x14)
    shuffle(x2, x3, x4, x5, x6, x7, x8, x9)
    load_msg(x8, x9, x10, x11, si, 8, 10, 12, 14, 9, 11, 13, 15)
    movo(x8, Mem { base: r10 }.offset(80))
    movo(x9, Mem { base: r10 }.offset(96))
    movo(x10, Mem { base: r10 }.offset(112))
    movo(x11, Mem { base: r10 }.offset(128))
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x11, x13, x14)
    shuffle_inv(x2, x3, x4, x5, x6, x7, x8, x9)
    load_msg(x8, x9, x10, x11, si, 14, 4, 9, 13, 10, 8, 15, 6)
    movo(x8, Mem { base: r10 }.offset(144))
    movo(x9, Mem { base: r10 }.offset(160))
    movo(x10, Mem { base: r10 }.offset(176))
    movo(x11, Mem { base: r10 }.offset(192))
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x11, x13, x14)
    shuffle(x2, x3, x4, x5, x6, x7, x8, x9)
    load_msg(x8, x9, x10, x11, si, 1, 0, 11, 5, 12, 2, 7, 3)
    movo(x8, Mem { base: r10 }.offset(208))
    movo(x9, Mem { base: r10 }.offset(224))
    movo(x10, Mem { base: r10 }.offset(240))
    movo(x11, Mem { base: r10 }.offset(256))
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x11, x13, x14)
    shuffle_inv(x2, x3, x4, x5, x6, x7, x8, x9)
    load_msg(x8, x9, x10, x11, si, 11, 12, 5, 15, 8, 0, 2, 13)
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x11, x13, x14)
    shuffle(x2, x3, x4, x5, x6, x7, x8, x9)
    load_msg(x8, x9, x10, x11, si, 10, 3, 7, 9, 14, 6, 1, 4)
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x11, x13, x14)
    shuffle_inv(x2, x3, x4, x5, x6, x7, x8, x9)
    load_msg(x8, x9, x10, x11, si, 7, 3, 13, 11, 9, 1, 12, 14)
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x11, x13, x14)
    shuffle(x2, x3, x4, x5, x6, x7, x8, x9)
    load_msg(x8, x9, x10, x11, si, 2, 5, 4, 15, 6, 10, 0, 8)
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x11, x13, x14)
    shuffle_inv(x2, x3, x4, x5, x6, x7, x8, x9)
    load_msg(x8, x9, x10, x11, si, 9, 5, 2, 10, 0, 7, 4, 15)
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x11, x13, x14)
    shuffle(x2, x3, x4, x5, x6, x7, x8, x9)
    load_msg(x8, x9, x10, x11, si, 14, 11, 6, 3, 1, 12, 8, 13)
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x11, x13, x14)
    shuffle_inv(x2, x3, x4, x5, x6, x7, x8, x9)
    load_msg(x8, x9, x10, x11, si, 2, 6, 0, 8, 12, 10, 11, 3)
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x11, x13, x14)
    shuffle(x2, x3, x4, x5, x6, x7, x8, x9)
    load_msg(x8, x9, x10, x11, si, 4, 7, 15, 1, 13, 5, 14, 9)
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x11, x13, x14)
    shuffle_inv(x2, x3, x4, x5, x6, x7, x8, x9)
    load_msg(x8, x9, x10, x11, si, 12, 1, 14, 4, 5, 15, 13, 10)
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x11, x13, x14)
    shuffle(x2, x3, x4, x5, x6, x7, x8, x9)
    load_msg(x8, x9, x10, x11, si, 0, 6, 9, 8, 7, 3, 2, 11)
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x11, x13, x14)
    shuffle_inv(x2, x3, x4, x5, x6, x7, x8, x9)
    load_msg(x8, x9, x10, x11, si, 13, 7, 12, 3, 11, 14, 1, 9)
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x11, x13, x14)
    shuffle(x2, x3, x4, x5, x6, x7, x8, x9)
    load_msg(x8, x9, x10, x11, si, 5, 15, 8, 2, 0, 4, 6, 10)
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x11, x13, x14)
    shuffle_inv(x2, x3, x4, x5, x6, x7, x8, x9)
    load_msg(x8, x9, x10, x11, si, 6, 14, 11, 0, 15, 9, 3, 8)
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x11, x13, x14)
    shuffle(x2, x3, x4, x5, x6, x7, x8, x9)
    load_msg(x8, x9, x10, x11, si, 12, 13, 1, 10, 2, 7, 4, 5)
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x11, x13, x14)
    shuffle_inv(x2, x3, x4, x5, x6, x7, x8, x9)
    load_msg(x8, x9, x10, x11, si, 10, 8, 7, 1, 2, 4, 6, 5)
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x11, x13, x14)
    shuffle(x2, x3, x4, x5, x6, x7, x8, x9)
    load_msg(x8, x9, x10, x11, si, 15, 9, 3, 13, 11, 14, 12, 0)
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x11, x13, x14)
    shuffle_inv(x2, x3, x4, x5, x6, x7, x8, x9)
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, Mem { base: r10 }.offset(16), Mem { base: r10 }.offset(32), Mem { base: r10 }.offset(48), Mem { base: r10 }.offset(64), x11, x13, x14)
    shuffle(x2, x3, x4, x5, x6, x7, x8, x9)
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, Mem { base: r10 }.offset(80), Mem { base: r10 }.offset(96), Mem { base: r10 }.offset(112), Mem { base: r10 }.offset(128), x11, x13, x14)
    shuffle_inv(x2, x3, x4, x5, x6, x7, x8, x9)
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, Mem { base: r10 }.offset(144), Mem { base: r10 }.offset(160), Mem { base: r10 }.offset(176), Mem { base: r10 }.offset(192), x11, x13, x14)
    shuffle(x2, x3, x4, x5, x6, x7, x8, x9)
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, Mem { base: r10 }.offset(208), Mem { base: r10 }.offset(224), Mem { base: r10 }.offset(240), Mem { base: r10 }.offset(256), x11, x13, x14)
    shuffle_inv(x2, x3, x4, x5, x6, x7, x8, x9)
    movou(Mem { base: ax }.offset(32), x10)
    movou(Mem { base: ax }.offset(48), x11)
    pxor(x0, x12)
    pxor(x1, x15)
    pxor(x2, x10)
    pxor(x3, x11)
    pxor(x4, x12)
    pxor(x5, x15)
    pxor(x6, x10)
    pxor(x7, x11)
    movou(x10, Mem { base: ax }.offset(32))
    movou(x11, Mem { base: ax }.offset(48))
    leaq(Mem { base: si }.offset(128), rsi)
    subq(imm(128), rdi)
    jne(label_ref("loop"))
    movou(x12, Mem { base: ax }.offset(0))
    movou(x15, Mem { base: ax }.offset(16))
    movq(r8, Mem { base: bx }.offset(0))
    movq(r9, Mem { base: bx }.offset(8))
    ret()
}

function iv0_data() -> Mem {
    if iv0_data_ptr != nil {
        return *iv0_data_ptr
    }
    let iv0 = globl(THAT_PESKY_UNICODE_DOT + "iv0", noptr | rodata)
    iv0_data_ptr = &iv0
    data(0x00, u64(0x6a09e667f3bcc908))
    data(0x08, u64(0xbb67ae8584caa73b))
    return iv0
}

function iv1_data() -> Mem {
    if iv1_data_ptr != nil {
        return *iv1_data_ptr
    }
    let iv1 = globl(THAT_PESKY_UNICODE_DOT + "iv1", noptr | rodata)
    iv1_data_ptr = &iv1
    data(0x00, u64(0x3c6ef372fe94f82b))
    data(0x08, u64(0xa54ff53a5f1d36f1))
    return iv1
}

function iv2_data() -> Mem {
    if iv2_data_ptr != nil {
        return *iv2_data_ptr
    }
    let iv2 = globl(THAT_PESKY_UNICODE_DOT + "iv2", noptr | rodata)
    iv2_data_ptr = &iv2
    data(0x00, u64(0x510e527fade682d1))
    data(0x08, u64(0x9b05688c2b3e6c1f))
    return iv2
}

function iv3_data() -> Mem {
    if iv3_data_ptr != nil {
        return *iv3_data_ptr
    }
    let iv3 = globl(THAT_PESKY_UNICODE_DOT + "iv3", noptr | rodata)
    iv3_data_ptr = &iv3
    data(0x00, u64(0x1f83d9abfb41bd6b))
    data(0x08, u64(0x5be0cd19137e2179))
    return iv3
}

function c40_data() -> Mem {
    if c40_data_ptr != nil {
        return *c40_data_ptr
    }
    let c40 = globl(THAT_PESKY_UNICODE_DOT + "c40", noptr | rodata)
    c40_data_ptr = &c40
    data(0x00, u64(0x0201000706050403))
    data(0x08, u64(0x0a09080f0e0d0c0b))
    return c40
}

function c48_data() -> Mem {
    if c48_data_ptr != nil {
        return *c48_data_ptr
    }
    let c48 = globl(THAT_PESKY_UNICODE_DOT + "c48", noptr | rodata)
    c48_data_ptr = &c48
    data(0x00, u64(0x0100070605040302))
    data(0x08, u64(0x09080f0e0d0c0b0a))
    return c48
}
