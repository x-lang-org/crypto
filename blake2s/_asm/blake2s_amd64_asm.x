// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module main

import "github.com/mmcloughlin/avo/build" as .
import "github.com/mmcloughlin/avo/ir"
import "github.com/mmcloughlin/avo/operand" as .
import "github.com/mmcloughlin/avo/reg" as .
import "golang.org/x/crypto/blake2s" as _

function main() {
    package("golang.org/x/crypto/blake2s")
    constraint_expr("amd64,gc,!purego")
    hash_blocks_sse2()
    hash_blocks_ssse3()
    hash_blocks_sse4()
    generate()
}

export function rotl_sse2(n: uint64, t: VecPhysical, v: VecPhysical) {
    movo(v, t)
    pslll(imm(n), t)
    psrll(imm(32 - n), v)
    pxor(t, v)
}

export function rotl_ssse3(c: VecPhysical, v: VecPhysical) {
    pshufb(c, v)
}

export function round_sse2(v0: VecPhysical, v1: VecPhysical, v2: VecPhysical, v3: VecPhysical, m0: Mem, m1: Mem, m2: Mem, m3: Mem, t: VecPhysical) {
    paddl(m0, v0)
    paddl(v1, v0)
    pxor(v0, v3)
    rotl_sse2(16, t, v3)
    paddl(v3, v2)
    pxor(v2, v1)
    rotl_sse2(20, t, v1)
    paddl(m1, v0)
    paddl(v1, v0)
    pxor(v0, v3)
    rotl_sse2(24, t, v3)
    paddl(v3, v2)
    pxor(v2, v1)
    rotl_sse2(25, t, v1)
    pshufl(imm(0x39), v1, v1)
    pshufl(imm(0x4E), v2, v2)
    pshufl(imm(0x93), v3, v3)
    paddl(m2, v0)
    paddl(v1, v0)
    pxor(v0, v3)
    rotl_sse2(16, t, v3)
    paddl(v3, v2)
    pxor(v2, v1)
    rotl_sse2(20, t, v1)
    paddl(m3, v0)
    paddl(v1, v0)
    pxor(v0, v3)
    rotl_sse2(24, t, v3)
    paddl(v3, v2)
    pxor(v2, v1)
    rotl_sse2(25, t, v1)
    pshufl(imm(0x39), v3, v3)
    pshufl(imm(0x4E), v2, v2)
    pshufl(imm(0x93), v1, v1)
}

export function round_ssse3(v0: VecPhysical, v1: VecPhysical, v2: VecPhysical, v3: VecPhysical, m0: Op, m1: Op, m2: Op, m3: Op, t: VecPhysical, c16: VecPhysical, c8: VecPhysical) {
    paddl(m0, v0)
    paddl(v1, v0)
    pxor(v0, v3)
    rotl_ssse3(c16, v3)
    paddl(v3, v2)
    pxor(v2, v1)
    rotl_sse2(20, t, v1)
    paddl(m1, v0)
    paddl(v1, v0)
    pxor(v0, v3)
    rotl_ssse3(c8, v3)
    paddl(v3, v2)
    pxor(v2, v1)
    rotl_sse2(25, t, v1)
    pshufl(imm(0x39), v1, v1)
    pshufl(imm(0x4E), v2, v2)
    pshufl(imm(0x93), v3, v3)
    paddl(m2, v0)
    paddl(v1, v0)
    pxor(v0, v3)
    rotl_ssse3(c16, v3)
    paddl(v3, v2)
    pxor(v2, v1)
    rotl_sse2(20, t, v1)
    paddl(m3, v0)
    paddl(v1, v0)
    pxor(v0, v3)
    rotl_ssse3(c8, v3)
    paddl(v3, v2)
    pxor(v2, v1)
    rotl_sse2(25, t, v1)
    pshufl(imm(0x39), v3, v3)
    pshufl(imm(0x4E), v2, v2)
    pshufl(imm(0x93), v1, v1)
}

export function load_msg_sse4(m0: VecPhysical, m1: VecPhysical, m2: VecPhysical, m3: VecPhysical, src: GPPhysical, i0: integer, i1: integer, i2: integer, i3: integer, i4: integer, i5: integer, i6: integer, i7: integer, i8: integer, i9: integer, i10: integer, i11: integer, i12: integer, i13: integer, i14: integer, i15: integer) {
    instruction((function() -> &ir::Instruction { let mutable v = ir::Instruction { opcode: "MOVL", operands: ([Op]) { Mem { base: src }.offset(i0 * 4), m0 } }; return &v })())
    pinsrd(imm(1), Mem { base: src }.offset(i1 * 4), m0)
    pinsrd(imm(2), Mem { base: src }.offset(i2 * 4), m0)
    pinsrd(imm(3), Mem { base: src }.offset(i3 * 4), m0)
    instruction((function() -> &ir::Instruction { let mutable v = ir::Instruction { opcode: "MOVL", operands: ([Op]) { Mem { base: src }.offset(i4 * 4), m1 } }; return &v })())
    pinsrd(imm(1), Mem { base: src }.offset(i5 * 4), m1)
    pinsrd(imm(2), Mem { base: src }.offset(i6 * 4), m1)
    pinsrd(imm(3), Mem { base: src }.offset(i7 * 4), m1)
    instruction((function() -> &ir::Instruction { let mutable v = ir::Instruction { opcode: "MOVL", operands: ([Op]) { Mem { base: src }.offset(i8 * 4), m2 } }; return &v })())
    pinsrd(imm(1), Mem { base: src }.offset(i9 * 4), m2)
    pinsrd(imm(2), Mem { base: src }.offset(i10 * 4), m2)
    pinsrd(imm(3), Mem { base: src }.offset(i11 * 4), m2)
    instruction((function() -> &ir::Instruction { let mutable v = ir::Instruction { opcode: "MOVL", operands: ([Op]) { Mem { base: src }.offset(i12 * 4), m3 } }; return &v })())
    pinsrd(imm(1), Mem { base: src }.offset(i13 * 4), m3)
    pinsrd(imm(2), Mem { base: src }.offset(i14 * 4), m3)
    pinsrd(imm(3), Mem { base: src }.offset(i15 * 4), m3)
}

export function precompute_msg(dst: GPPhysical, off: integer, src: GPPhysical, r8: GPPhysical, r9: GPPhysical, r10: GPPhysical, r11: GPPhysical, r12: GPPhysical, r13: GPPhysical, r14: GPPhysical, r15: GPPhysical) {
    movq(Mem { base: src }.offset(0 * 4), r8)
    movq(Mem { base: src }.offset(2 * 4), r9)
    movq(Mem { base: src }.offset(4 * 4), r10)
    movq(Mem { base: src }.offset(6 * 4), r11)
    movq(Mem { base: src }.offset(8 * 4), r12)
    movq(Mem { base: src }.offset(10 * 4), r13)
    movq(Mem { base: src }.offset(12 * 4), r14)
    movq(Mem { base: src }.offset(14 * 4), r15)
    movl(r8_l, Mem { base: dst }.offset((0 * 4) + off + 0))
    movl(r8_l, Mem { base: dst }.offset((9 * 4) + off + 64))
    movl(r8_l, Mem { base: dst }.offset((5 * 4) + off + 128))
    movl(r8_l, Mem { base: dst }.offset((14 * 4) + off + 192))
    movl(r8_l, Mem { base: dst }.offset((4 * 4) + off + 256))
    movl(r8_l, Mem { base: dst }.offset((2 * 4) + off + 320))
    movl(r8_l, Mem { base: dst }.offset((8 * 4) + off + 384))
    movl(r8_l, Mem { base: dst }.offset((12 * 4) + off + 448))
    movl(r8_l, Mem { base: dst }.offset((3 * 4) + off + 512))
    movl(r8_l, Mem { base: dst }.offset((15 * 4) + off + 576))
    shrq(imm(32), r8)
    movl(r8_l, Mem { base: dst }.offset((4 * 4) + off + 0))
    movl(r8_l, Mem { base: dst }.offset((8 * 4) + off + 64))
    movl(r8_l, Mem { base: dst }.offset((14 * 4) + off + 128))
    movl(r8_l, Mem { base: dst }.offset((5 * 4) + off + 192))
    movl(r8_l, Mem { base: dst }.offset((12 * 4) + off + 256))
    movl(r8_l, Mem { base: dst }.offset((11 * 4) + off + 320))
    movl(r8_l, Mem { base: dst }.offset((1 * 4) + off + 384))
    movl(r8_l, Mem { base: dst }.offset((6 * 4) + off + 448))
    movl(r8_l, Mem { base: dst }.offset((10 * 4) + off + 512))
    movl(r8_l, Mem { base: dst }.offset((3 * 4) + off + 576))
    movl(r9_l, Mem { base: dst }.offset((1 * 4) + off + 0))
    movl(r9_l, Mem { base: dst }.offset((13 * 4) + off + 64))
    movl(r9_l, Mem { base: dst }.offset((6 * 4) + off + 128))
    movl(r9_l, Mem { base: dst }.offset((8 * 4) + off + 192))
    movl(r9_l, Mem { base: dst }.offset((2 * 4) + off + 256))
    movl(r9_l, Mem { base: dst }.offset((0 * 4) + off + 320))
    movl(r9_l, Mem { base: dst }.offset((14 * 4) + off + 384))
    movl(r9_l, Mem { base: dst }.offset((11 * 4) + off + 448))
    movl(r9_l, Mem { base: dst }.offset((12 * 4) + off + 512))
    movl(r9_l, Mem { base: dst }.offset((4 * 4) + off + 576))
    shrq(imm(32), r9)
    movl(r9_l, Mem { base: dst }.offset((5 * 4) + off + 0))
    movl(r9_l, Mem { base: dst }.offset((15 * 4) + off + 64))
    movl(r9_l, Mem { base: dst }.offset((9 * 4) + off + 128))
    movl(r9_l, Mem { base: dst }.offset((1 * 4) + off + 192))
    movl(r9_l, Mem { base: dst }.offset((11 * 4) + off + 256))
    movl(r9_l, Mem { base: dst }.offset((7 * 4) + off + 320))
    movl(r9_l, Mem { base: dst }.offset((13 * 4) + off + 384))
    movl(r9_l, Mem { base: dst }.offset((3 * 4) + off + 448))
    movl(r9_l, Mem { base: dst }.offset((6 * 4) + off + 512))
    movl(r9_l, Mem { base: dst }.offset((10 * 4) + off + 576))
    movl(r10_l, Mem { base: dst }.offset((2 * 4) + off + 0))
    movl(r10_l, Mem { base: dst }.offset((1 * 4) + off + 64))
    movl(r10_l, Mem { base: dst }.offset((15 * 4) + off + 128))
    movl(r10_l, Mem { base: dst }.offset((10 * 4) + off + 192))
    movl(r10_l, Mem { base: dst }.offset((6 * 4) + off + 256))
    movl(r10_l, Mem { base: dst }.offset((8 * 4) + off + 320))
    movl(r10_l, Mem { base: dst }.offset((3 * 4) + off + 384))
    movl(r10_l, Mem { base: dst }.offset((13 * 4) + off + 448))
    movl(r10_l, Mem { base: dst }.offset((14 * 4) + off + 512))
    movl(r10_l, Mem { base: dst }.offset((5 * 4) + off + 576))
    shrq(imm(32), r10)
    movl(r10_l, Mem { base: dst }.offset((6 * 4) + off + 0))
    movl(r10_l, Mem { base: dst }.offset((11 * 4) + off + 64))
    movl(r10_l, Mem { base: dst }.offset((2 * 4) + off + 128))
    movl(r10_l, Mem { base: dst }.offset((9 * 4) + off + 192))
    movl(r10_l, Mem { base: dst }.offset((1 * 4) + off + 256))
    movl(r10_l, Mem { base: dst }.offset((13 * 4) + off + 320))
    movl(r10_l, Mem { base: dst }.offset((4 * 4) + off + 384))
    movl(r10_l, Mem { base: dst }.offset((8 * 4) + off + 448))
    movl(r10_l, Mem { base: dst }.offset((15 * 4) + off + 512))
    movl(r10_l, Mem { base: dst }.offset((7 * 4) + off + 576))
    movl(r11_l, Mem { base: dst }.offset((3 * 4) + off + 0))
    movl(r11_l, Mem { base: dst }.offset((7 * 4) + off + 64))
    movl(r11_l, Mem { base: dst }.offset((13 * 4) + off + 128))
    movl(r11_l, Mem { base: dst }.offset((12 * 4) + off + 192))
    movl(r11_l, Mem { base: dst }.offset((10 * 4) + off + 256))
    movl(r11_l, Mem { base: dst }.offset((1 * 4) + off + 320))
    movl(r11_l, Mem { base: dst }.offset((9 * 4) + off + 384))
    movl(r11_l, Mem { base: dst }.offset((14 * 4) + off + 448))
    movl(r11_l, Mem { base: dst }.offset((0 * 4) + off + 512))
    movl(r11_l, Mem { base: dst }.offset((6 * 4) + off + 576))
    shrq(imm(32), r11)
    movl(r11_l, Mem { base: dst }.offset((7 * 4) + off + 0))
    movl(r11_l, Mem { base: dst }.offset((14 * 4) + off + 64))
    movl(r11_l, Mem { base: dst }.offset((10 * 4) + off + 128))
    movl(r11_l, Mem { base: dst }.offset((0 * 4) + off + 192))
    movl(r11_l, Mem { base: dst }.offset((5 * 4) + off + 256))
    movl(r11_l, Mem { base: dst }.offset((9 * 4) + off + 320))
    movl(r11_l, Mem { base: dst }.offset((12 * 4) + off + 384))
    movl(r11_l, Mem { base: dst }.offset((1 * 4) + off + 448))
    movl(r11_l, Mem { base: dst }.offset((13 * 4) + off + 512))
    movl(r11_l, Mem { base: dst }.offset((2 * 4) + off + 576))
    movl(r12_l, Mem { base: dst }.offset((8 * 4) + off + 0))
    movl(r12_l, Mem { base: dst }.offset((5 * 4) + off + 64))
    movl(r12_l, Mem { base: dst }.offset((4 * 4) + off + 128))
    movl(r12_l, Mem { base: dst }.offset((15 * 4) + off + 192))
    movl(r12_l, Mem { base: dst }.offset((14 * 4) + off + 256))
    movl(r12_l, Mem { base: dst }.offset((3 * 4) + off + 320))
    movl(r12_l, Mem { base: dst }.offset((11 * 4) + off + 384))
    movl(r12_l, Mem { base: dst }.offset((10 * 4) + off + 448))
    movl(r12_l, Mem { base: dst }.offset((7 * 4) + off + 512))
    movl(r12_l, Mem { base: dst }.offset((1 * 4) + off + 576))
    shrq(imm(32), r12)
    movl(r12_l, Mem { base: dst }.offset((12 * 4) + off + 0))
    movl(r12_l, Mem { base: dst }.offset((2 * 4) + off + 64))
    movl(r12_l, Mem { base: dst }.offset((11 * 4) + off + 128))
    movl(r12_l, Mem { base: dst }.offset((4 * 4) + off + 192))
    movl(r12_l, Mem { base: dst }.offset((0 * 4) + off + 256))
    movl(r12_l, Mem { base: dst }.offset((15 * 4) + off + 320))
    movl(r12_l, Mem { base: dst }.offset((10 * 4) + off + 384))
    movl(r12_l, Mem { base: dst }.offset((7 * 4) + off + 448))
    movl(r12_l, Mem { base: dst }.offset((5 * 4) + off + 512))
    movl(r12_l, Mem { base: dst }.offset((9 * 4) + off + 576))
    movl(r13_l, Mem { base: dst }.offset((9 * 4) + off + 0))
    movl(r13_l, Mem { base: dst }.offset((4 * 4) + off + 64))
    movl(r13_l, Mem { base: dst }.offset((8 * 4) + off + 128))
    movl(r13_l, Mem { base: dst }.offset((13 * 4) + off + 192))
    movl(r13_l, Mem { base: dst }.offset((3 * 4) + off + 256))
    movl(r13_l, Mem { base: dst }.offset((5 * 4) + off + 320))
    movl(r13_l, Mem { base: dst }.offset((7 * 4) + off + 384))
    movl(r13_l, Mem { base: dst }.offset((15 * 4) + off + 448))
    movl(r13_l, Mem { base: dst }.offset((11 * 4) + off + 512))
    movl(r13_l, Mem { base: dst }.offset((0 * 4) + off + 576))
    shrq(imm(32), r13)
    movl(r13_l, Mem { base: dst }.offset((13 * 4) + off + 0))
    movl(r13_l, Mem { base: dst }.offset((10 * 4) + off + 64))
    movl(r13_l, Mem { base: dst }.offset((0 * 4) + off + 128))
    movl(r13_l, Mem { base: dst }.offset((3 * 4) + off + 192))
    movl(r13_l, Mem { base: dst }.offset((9 * 4) + off + 256))
    movl(r13_l, Mem { base: dst }.offset((6 * 4) + off + 320))
    movl(r13_l, Mem { base: dst }.offset((15 * 4) + off + 384))
    movl(r13_l, Mem { base: dst }.offset((4 * 4) + off + 448))
    movl(r13_l, Mem { base: dst }.offset((2 * 4) + off + 512))
    movl(r13_l, Mem { base: dst }.offset((12 * 4) + off + 576))
    movl(r14_l, Mem { base: dst }.offset((10 * 4) + off + 0))
    movl(r14_l, Mem { base: dst }.offset((12 * 4) + off + 64))
    movl(r14_l, Mem { base: dst }.offset((1 * 4) + off + 128))
    movl(r14_l, Mem { base: dst }.offset((6 * 4) + off + 192))
    movl(r14_l, Mem { base: dst }.offset((13 * 4) + off + 256))
    movl(r14_l, Mem { base: dst }.offset((4 * 4) + off + 320))
    movl(r14_l, Mem { base: dst }.offset((0 * 4) + off + 384))
    movl(r14_l, Mem { base: dst }.offset((2 * 4) + off + 448))
    movl(r14_l, Mem { base: dst }.offset((8 * 4) + off + 512))
    movl(r14_l, Mem { base: dst }.offset((14 * 4) + off + 576))
    shrq(imm(32), r14)
    movl(r14_l, Mem { base: dst }.offset((14 * 4) + off + 0))
    movl(r14_l, Mem { base: dst }.offset((3 * 4) + off + 64))
    movl(r14_l, Mem { base: dst }.offset((7 * 4) + off + 128))
    movl(r14_l, Mem { base: dst }.offset((2 * 4) + off + 192))
    movl(r14_l, Mem { base: dst }.offset((15 * 4) + off + 256))
    movl(r14_l, Mem { base: dst }.offset((12 * 4) + off + 320))
    movl(r14_l, Mem { base: dst }.offset((6 * 4) + off + 384))
    movl(r14_l, Mem { base: dst }.offset((0 * 4) + off + 448))
    movl(r14_l, Mem { base: dst }.offset((9 * 4) + off + 512))
    movl(r14_l, Mem { base: dst }.offset((11 * 4) + off + 576))
    movl(r15_l, Mem { base: dst }.offset((11 * 4) + off + 0))
    movl(r15_l, Mem { base: dst }.offset((0 * 4) + off + 64))
    movl(r15_l, Mem { base: dst }.offset((12 * 4) + off + 128))
    movl(r15_l, Mem { base: dst }.offset((7 * 4) + off + 192))
    movl(r15_l, Mem { base: dst }.offset((8 * 4) + off + 256))
    movl(r15_l, Mem { base: dst }.offset((14 * 4) + off + 320))
    movl(r15_l, Mem { base: dst }.offset((2 * 4) + off + 384))
    movl(r15_l, Mem { base: dst }.offset((5 * 4) + off + 448))
    movl(r15_l, Mem { base: dst }.offset((1 * 4) + off + 512))
    movl(r15_l, Mem { base: dst }.offset((13 * 4) + off + 576))
    shrq(imm(32), r15)
    movl(r15_l, Mem { base: dst }.offset((15 * 4) + off + 0))
    movl(r15_l, Mem { base: dst }.offset((6 * 4) + off + 64))
    movl(r15_l, Mem { base: dst }.offset((3 * 4) + off + 128))
    movl(r15_l, Mem { base: dst }.offset((11 * 4) + off + 192))
    movl(r15_l, Mem { base: dst }.offset((7 * 4) + off + 256))
    movl(r15_l, Mem { base: dst }.offset((10 * 4) + off + 320))
    movl(r15_l, Mem { base: dst }.offset((5 * 4) + off + 384))
    movl(r15_l, Mem { base: dst }.offset((9 * 4) + off + 448))
    movl(r15_l, Mem { base: dst }.offset((4 * 4) + off + 512))
    movl(r15_l, Mem { base: dst }.offset((8 * 4) + off + 576))
}

export function blake2s_sse2() {
    precompute_msg(bp, 16, si, r8, r9, r10, r11, r12, r13, r14, r15)
    {
        let mutable i = 0
        while i < 10 {
            round_sse2(x4, x5, x6, x7, Mem { base: bp }.offset(16 + (64 * i)), Mem { base: bp }.offset(32 + (64 * i)), Mem { base: bp }.offset(48 + (64 * i)), Mem { base: bp }.offset(64 + (64 * i)), x8)
            i += 1
        }
    }
}

export function blake2s_ssse3() {
    precompute_msg(bp, 16, si, r8, r9, r10, r11, r12, r13, r14, r15)
    {
        let mutable i = 0
        while i < 10 {
            round_ssse3(x4, x5, x6, x7, Mem { base: bp }.offset(16 + (64 * i)), Mem { base: bp }.offset(32 + (64 * i)), Mem { base: bp }.offset(48 + (64 * i)), Mem { base: bp }.offset(64 + (64 * i)), x8, x13, x14)
            i += 1
        }
    }
}

export function blake2s_sse4() {
    load_msg_sse4(x8, x9, x10, x11, si, 0, 2, 4, 6, 1, 3, 5, 7, 8, 10, 12, 14, 9, 11, 13, 15)
    round_ssse3(x4, x5, x6, x7, x8, x9, x10, x11, x8, x13, x14)
    load_msg_sse4(x8, x9, x10, x11, si, 14, 4, 9, 13, 10, 8, 15, 6, 1, 0, 11, 5, 12, 2, 7, 3)
    round_ssse3(x4, x5, x6, x7, x8, x9, x10, x11, x8, x13, x14)
    load_msg_sse4(x8, x9, x10, x11, si, 11, 12, 5, 15, 8, 0, 2, 13, 10, 3, 7, 9, 14, 6, 1, 4)
    round_ssse3(x4, x5, x6, x7, x8, x9, x10, x11, x8, x13, x14)
    load_msg_sse4(x8, x9, x10, x11, si, 7, 3, 13, 11, 9, 1, 12, 14, 2, 5, 4, 15, 6, 10, 0, 8)
    round_ssse3(x4, x5, x6, x7, x8, x9, x10, x11, x8, x13, x14)
    load_msg_sse4(x8, x9, x10, x11, si, 9, 5, 2, 10, 0, 7, 4, 15, 14, 11, 6, 3, 1, 12, 8, 13)
    round_ssse3(x4, x5, x6, x7, x8, x9, x10, x11, x8, x13, x14)
    load_msg_sse4(x8, x9, x10, x11, si, 2, 6, 0, 8, 12, 10, 11, 3, 4, 7, 15, 1, 13, 5, 14, 9)
    round_ssse3(x4, x5, x6, x7, x8, x9, x10, x11, x8, x13, x14)
    load_msg_sse4(x8, x9, x10, x11, si, 12, 1, 14, 4, 5, 15, 13, 10, 0, 6, 9, 8, 7, 3, 2, 11)
    round_ssse3(x4, x5, x6, x7, x8, x9, x10, x11, x8, x13, x14)
    load_msg_sse4(x8, x9, x10, x11, si, 13, 7, 12, 3, 11, 14, 1, 9, 5, 15, 8, 2, 0, 4, 6, 10)
    round_ssse3(x4, x5, x6, x7, x8, x9, x10, x11, x8, x13, x14)
    load_msg_sse4(x8, x9, x10, x11, si, 6, 14, 11, 0, 15, 9, 3, 8, 12, 13, 1, 10, 2, 7, 4, 5)
    round_ssse3(x4, x5, x6, x7, x8, x9, x10, x11, x8, x13, x14)
    load_msg_sse4(x8, x9, x10, x11, si, 10, 8, 7, 1, 2, 4, 6, 5, 15, 9, 3, 13, 11, 14, 12, 0)
    round_ssse3(x4, x5, x6, x7, x8, x9, x10, x11, x8, x13, x14)
}

export function hash_blocks(h: Mem, c: Mem, flag: Mem, blocks_base: Mem, blocks_len: Mem, blake2s_func: () -> unit) {
    movq(h, rax)
    movq(c, rbx)
    movl(flag, ecx)
    movq(blocks_base, rsi)
    movq(blocks_len, rdx)
    movq(rsp, rbp)
    addq(imm(15), rbp)
    andq(i32(~15), rbp)
    movq(Mem { base: bx }.offset(0), r9)
    movq(r9, Mem { base: bp }.offset(0))
    movq(rcx, Mem { base: bp }.offset(8))
    movou(Mem { base: ax }.offset(0), x0)
    movou(Mem { base: ax }.offset(16), x1)
    let iv0 = iv0_data()
    let iv1 = iv1_data()
    movou(iv0, x2)
    movou(iv1, x3)
    let counter = counter_data()
    let rol16 = rol16_data()
    let rol8 = rol8_data()
    movou(counter, x12)
    movou(rol16, x13)
    movou(rol8, x14)
    movo(Mem { base: bp }.offset(0), x15)
    label_("loop")
    movo(x0, x4)
    movo(x1, x5)
    movo(x2, x6)
    movo(x3, x7)
    paddq(x12, x15)
    pxor(x15, x7)
    blake2s_func()
    pxor(x4, x0)
    pxor(x5, x1)
    pxor(x6, x0)
    pxor(x7, x1)
    leaq(Mem { base: si }.offset(64), rsi)
    subq(imm(64), rdx)
    jne(label_ref("loop"))
    movo(x15, Mem { base: bp }.offset(0))
    movq(Mem { base: bp }.offset(0), r9)
    movq(r9, Mem { base: bx }.offset(0))
    movou(x0, Mem { base: ax }.offset(0))
    movou(x1, Mem { base: ax }.offset(16))
}

function hash_blocks_sse2() {
    implement("hashBlocksSSE2")
    attributes(0)
    alloc_local(672)
    let h = new_param_addr("h", 0)
    let c = new_param_addr("c", 8)
    let flag = new_param_addr("flag", 16)
    let blocks_base = new_param_addr("blocks_base", 24)
    let blocks_len = new_param_addr("blocks_len", 32)
    hash_blocks(h, c, flag, blocks_base, blocks_len, blake2s_sse2)
    ret()
}

function hash_blocks_ssse3() {
    implement("hashBlocksSSSE3")
    attributes(0)
    alloc_local(672)
    let h = new_param_addr("h", 0)
    let c = new_param_addr("c", 8)
    let flag = new_param_addr("flag", 16)
    let blocks_base = new_param_addr("blocks_base", 24)
    let blocks_len = new_param_addr("blocks_len", 32)
    hash_blocks(h, c, flag, blocks_base, blocks_len, blake2s_ssse3)
    ret()
}

function hash_blocks_sse4() {
    implement("hashBlocksSSE4")
    attributes(0)
    alloc_local(32)
    let h = new_param_addr("h", 0)
    let c = new_param_addr("c", 8)
    let flag = new_param_addr("flag", 16)
    let blocks_base = new_param_addr("blocks_base", 24)
    let blocks_len = new_param_addr("blocks_len", 32)
    hash_blocks(h, c, flag, blocks_base, blocks_len, blake2s_sse4)
    ret()
}

let mutable iv0_data_ptr: &Mem
let mutable iv1_data_ptr: &Mem
let mutable rol16_data_ptr: &Mem
let mutable rol8_data_ptr: &Mem
let mutable counter_data_ptr: &Mem

function iv0_data() -> Mem {
    if iv0_data_ptr != nil {
        return *iv0_data_ptr
    }
    let iv0_data_1 = globl("iv0", noptr | rodata)
    iv0_data_ptr = &iv0_data_1
    data(0x00, u32(0x6a09e667))
    data(0x04, u32(0xbb67ae85))
    data(0x08, u32(0x3c6ef372))
    data(0x0c, u32(0xa54ff53a))
    return iv0_data_1
}

function iv1_data() -> Mem {
    if iv1_data_ptr != nil {
        return *iv1_data_ptr
    }
    let iv1_data_1 = globl("iv1", noptr | rodata)
    iv1_data_ptr = &iv1_data_1
    data(0x00, u32(0x510e527f))
    data(0x04, u32(0x9b05688c))
    data(0x08, u32(0x1f83d9ab))
    data(0x0c, u32(0x5be0cd19))
    return iv1_data_1
}

function rol16_data() -> Mem {
    if rol16_data_ptr != nil {
        return *rol16_data_ptr
    }
    let rol16_data_1 = globl("rol16", noptr | rodata)
    rol16_data_ptr = &rol16_data_1
    data(0x00, u64(0x0504070601000302))
    data(0x08, u64(0x0D0C0F0E09080B0A))
    return rol16_data_1
}

function rol8_data() -> Mem {
    if rol8_data_ptr != nil {
        return *rol8_data_ptr
    }
    let rol8_data_1 = globl("rol8", noptr | rodata)
    rol8_data_ptr = &rol8_data_1
    data(0x00, u64(0x0407060500030201))
    data(0x08, u64(0x0C0F0E0D080B0A09))
    return rol8_data_1
}

function counter_data() -> Mem {
    if counter_data_ptr != nil {
        return *counter_data_ptr
    }
    let counter_data_1 = globl("counter", noptr | rodata)
    counter_data_ptr = &counter_data_1
    data(0x00, u64(0x0000000000000040))
    data(0x08, u64(0x0000000000000000))
    return counter_data_1
}
