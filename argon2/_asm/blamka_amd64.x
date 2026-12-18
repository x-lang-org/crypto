// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module main

import "github.com/mmcloughlin/avo/build" as .
import "github.com/mmcloughlin/avo/operand" as .
import "github.com/mmcloughlin/avo/reg" as .
import "golang.org/x/crypto/argon2" as _

function main() {
    package("golang.org/x/crypto/argon2")
    constraint_expr("amd64,gc,!purego")
    blamka_sse4()
    mix_blocks_sse2()
    xor_blocks_sse2()
    generate()
}

function blamka_sse4() {
    implement("blamkaSSE4")
    attributes(nosplit)
    alloc_local(0)
    load(param("b"), rax)
    let c40 = c40_data()
    let c48 = c48_data()
    movou(c40, x10)
    movou(c48, x11)
    blamka_round0(ax, 0, x8, x9, x10, x11)
    blamka_round0(ax, 16, x8, x9, x10, x11)
    blamka_round0(ax, 32, x8, x9, x10, x11)
    blamka_round0(ax, 48, x8, x9, x10, x11)
    blamka_round0(ax, 64, x8, x9, x10, x11)
    blamka_round0(ax, 80, x8, x9, x10, x11)
    blamka_round0(ax, 96, x8, x9, x10, x11)
    blamka_round0(ax, 112, x8, x9, x10, x11)
    blamka_round1(ax, 0, x8, x9, x10, x11)
    blamka_round1(ax, 2, x8, x9, x10, x11)
    blamka_round1(ax, 4, x8, x9, x10, x11)
    blamka_round1(ax, 6, x8, x9, x10, x11)
    blamka_round1(ax, 8, x8, x9, x10, x11)
    blamka_round1(ax, 10, x8, x9, x10, x11)
    blamka_round1(ax, 12, x8, x9, x10, x11)
    blamka_round1(ax, 14, x8, x9, x10, x11)
    ret()
}

function mix_blocks_sse2() {
    implement("mixBlocksSSE2")
    attributes(nosplit)
    alloc_local(0)
    load(param("out"), rdx)
    load(param("a"), rax)
    load(param("b"), rbx)
    load(param("c"), rcx)
    movq(u32(128), rdi)
    label_("loop")
    movou(Mem { base: ax }.offset(0), x0)
    movou(Mem { base: bx }.offset(0), x1)
    movou(Mem { base: cx }.offset(0), x2)
    pxor(x1, x0)
    pxor(x2, x0)
    movou(x0, Mem { base: dx }.offset(0))
    addq(imm(16), rax)
    addq(imm(16), rbx)
    addq(imm(16), rcx)
    addq(imm(16), rdx)
    subq(imm(2), rdi)
    ja(label_ref("loop"))
    ret()
}

function xor_blocks_sse2() {
    implement("xorBlocksSSE2")
    attributes(nosplit)
    alloc_local(0)
    load(param("out"), rdx)
    load(param("a"), rax)
    load(param("b"), rbx)
    load(param("c"), rcx)
    movq(u32(128), rdi)
    label_("loop")
    movou(Mem { base: ax }.offset(0), x0)
    movou(Mem { base: bx }.offset(0), x1)
    movou(Mem { base: cx }.offset(0), x2)
    movou(Mem { base: dx }.offset(0), x3)
    pxor(x1, x0)
    pxor(x2, x0)
    pxor(x3, x0)
    movou(x0, Mem { base: dx }.offset(0))
    addq(imm(16), rax)
    addq(imm(16), rbx)
    addq(imm(16), rcx)
    addq(imm(16), rdx)
    subq(imm(2), rdi)
    ja(label_ref("loop"))
    ret()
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

export function half_round(v0: VecPhysical, v1: VecPhysical, v2: VecPhysical, v3: VecPhysical, v4: VecPhysical, v5: VecPhysical, v6: VecPhysical, v7: VecPhysical, t0: VecPhysical, c40: VecPhysical, c48: VecPhysical) {
    movo(v0, t0)
    pmululq(v2, t0)
    paddq(v2, v0)
    paddq(t0, v0)
    paddq(t0, v0)
    pxor(v0, v6)
    pshufd(imm(0xB1), v6, v6)
    movo(v4, t0)
    pmululq(v6, t0)
    paddq(v6, v4)
    paddq(t0, v4)
    paddq(t0, v4)
    pxor(v4, v2)
    pshufb(c40, v2)
    movo(v0, t0)
    pmululq(v2, t0)
    paddq(v2, v0)
    paddq(t0, v0)
    paddq(t0, v0)
    pxor(v0, v6)
    pshufb(c48, v6)
    movo(v4, t0)
    pmululq(v6, t0)
    paddq(v6, v4)
    paddq(t0, v4)
    paddq(t0, v4)
    pxor(v4, v2)
    movo(v2, t0)
    paddq(v2, t0)
    psrlq(imm(63), v2)
    pxor(t0, v2)
    movo(v1, t0)
    pmululq(v3, t0)
    paddq(v3, v1)
    paddq(t0, v1)
    paddq(t0, v1)
    pxor(v1, v7)
    pshufd(imm(0xB1), v7, v7)
    movo(v5, t0)
    pmululq(v7, t0)
    paddq(v7, v5)
    paddq(t0, v5)
    paddq(t0, v5)
    pxor(v5, v3)
    pshufb(c40, v3)
    movo(v1, t0)
    pmululq(v3, t0)
    paddq(v3, v1)
    paddq(t0, v1)
    paddq(t0, v1)
    pxor(v1, v7)
    pshufb(c48, v7)
    movo(v5, t0)
    pmululq(v7, t0)
    paddq(v7, v5)
    paddq(t0, v5)
    paddq(t0, v5)
    pxor(v5, v3)
    movo(v3, t0)
    paddq(v3, t0)
    psrlq(imm(63), v3)
    pxor(t0, v3)
}

export function load_msg0(block: GPPhysical, off: integer) {
    let registers = ([VecPhysical]) { x0, x1, x2, x3, x4, x5, x6, x7 }
    for (i, r) in registers {
        movou(Mem { base: block }.offset(8 * (off + (i * 2))), r)
    }
}

export function store_msg0(block: GPPhysical, off: integer) {
    let registers = ([VecPhysical]) { x0, x1, x2, x3, x4, x5, x6, x7 }
    for (i, r) in registers {
        movou(r, Mem { base: block }.offset(8 * (off + (i * 2))))
    }
}

export function load_msg1(block: GPPhysical, off: integer) {
    let registers = ([VecPhysical]) { x0, x1, x2, x3, x4, x5, x6, x7 }
    for (i, r) in registers {
        movou(Mem { base: block }.offset((8 * off) + (i * 16 * 8)), r)
    }
}

export function store_msg1(block: GPPhysical, off: integer) {
    let registers = ([VecPhysical]) { x0, x1, x2, x3, x4, x5, x6, x7 }
    for (i, r) in registers {
        movou(r, Mem { base: block }.offset((8 * off) + (i * 16 * 8)))
    }
}

export function blamka_round0(block: GPPhysical, off: integer, t0: VecPhysical, t1: VecPhysical, c40: VecPhysical, c48: VecPhysical) {
    load_msg0(block, off)
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, t0, c40, c48)
    shuffle(x2, x3, x4, x5, x6, x7, t0, t1)
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, t0, c40, c48)
    shuffle_inv(x2, x3, x4, x5, x6, x7, t0, t1)
    store_msg0(block, off)
}

export function blamka_round1(block: GPPhysical, off: integer, t0: VecPhysical, t1: VecPhysical, c40: VecPhysical, c48: VecPhysical) {
    load_msg1(block, off)
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, t0, c40, c48)
    shuffle(x2, x3, x4, x5, x6, x7, t0, t1)
    half_round(x0, x1, x2, x3, x4, x5, x6, x7, t0, c40, c48)
    shuffle_inv(x2, x3, x4, x5, x6, x7, t0, t1)
    store_msg1(block, off)
}

let mutable c40_data_ptr: &Mem
let mutable c48_data_ptr: &Mem

function c40_data() -> Mem {
    if c40_data_ptr != nil {
        return *c40_data_ptr
    }
    let c40_data_1 = globl("·c40", noptr | rodata)
    c40_data_ptr = &c40_data_1
    data(0x00, u64(0x0201000706050403))
    data(0x08, u64(0x0a09080f0e0d0c0b))
    return c40_data_1
}

function c48_data() -> Mem {
    if c48_data_ptr != nil {
        return *c48_data_ptr
    }
    let c48_data_1 = globl("·c48", noptr | rodata)
    c48_data_ptr = &c48_data_1
    data(0x00, u64(0x0100070605040302))
    data(0x08, u64(0x09080f0e0d0c0b0a))
    return c48_data_1
}
