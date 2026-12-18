// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module main

import "github.com/mmcloughlin/avo/build" as .
import "github.com/mmcloughlin/avo/ir"
import "github.com/mmcloughlin/avo/operand" as .
import "github.com/mmcloughlin/avo/reg" as .
import "golang.org/x/crypto/blake2b" as _

export const THAT_PESKY_UNICODE_DOT = "\u00b7"

function main() {
    package("golang.org/x/crypto/blake2b")
    constraint_expr("amd64,gc,!purego")
    hash_blocks_avx2()
    hash_blocks_avx()
    generate()
}

// Utility function to emit a BYTE instruction
export function byte_val(imm: Op) {
    instruction((function() -> &ir::Instruction { let mutable v = ir::Instruction { opcode: "BYTE", operands: ([Op]) { imm } }; return &v })())
}

export function vpermq0x39_y1_y1() {
    byte_val(u8(0xc4))
    byte_val(u8(0xe3))
    byte_val(u8(0xfd))
    byte_val(u8(0x00))
    byte_val(u8(0xc9))
    byte_val(u8(0x39))
}

export function vpermq0x93_y1_y1() {
    byte_val(u8(0xc4))
    byte_val(u8(0xe3))
    byte_val(u8(0xfd))
    byte_val(u8(0x00))
    byte_val(u8(0xc9))
    byte_val(u8(0x93))
}

export function vpermq0x4_e_y2_y2() {
    byte_val(u8(0xc4))
    byte_val(u8(0xe3))
    byte_val(u8(0xfd))
    byte_val(u8(0x00))
    byte_val(u8(0xd2))
    byte_val(u8(0x4e))
}

export function vpermq0x93_y3_y3() {
    byte_val(u8(0xc4))
    byte_val(u8(0xe3))
    byte_val(u8(0xfd))
    byte_val(u8(0x00))
    byte_val(u8(0xdb))
    byte_val(u8(0x93))
}

export function vpermq0x39_y3_y3() {
    byte_val(u8(0xc4))
    byte_val(u8(0xe3))
    byte_val(u8(0xfd))
    byte_val(u8(0x00))
    byte_val(u8(0xdb))
    byte_val(u8(0x39))
}

export function round_avx2(m0: Op, m1: Op, m2: Op, m3: Op, t: VecPhysical, c40: VecPhysical, c48: VecPhysical) {
    vpaddq(m0, y0, y0)
    vpaddq(y1, y0, y0)
    vpxor(y0, y3, y3)
    vpshufd(i8(-79), y3, y3)
    vpaddq(y3, y2, y2)
    vpxor(y2, y1, y1)
    vpshufb(c40, y1, y1)
    vpaddq(m1, y0, y0)
    vpaddq(y1, y0, y0)
    vpxor(y0, y3, y3)
    vpshufb(c48, y3, y3)
    vpaddq(y3, y2, y2)
    vpxor(y2, y1, y1)
    vpaddq(y1, y1, t)
    vpsrlq(imm(63), y1, y1)
    vpxor(t, y1, y1)
    vpermq0x39_y1_y1()
    vpermq0x4_e_y2_y2()
    vpermq0x93_y3_y3()
    vpaddq(m2, y0, y0)
    vpaddq(y1, y0, y0)
    vpxor(y0, y3, y3)
    vpshufd(i8(-79), y3, y3)
    vpaddq(y3, y2, y2)
    vpxor(y2, y1, y1)
    vpshufb(c40, y1, y1)
    vpaddq(m3, y0, y0)
    vpaddq(y1, y0, y0)
    vpxor(y0, y3, y3)
    vpshufb(c48, y3, y3)
    vpaddq(y3, y2, y2)
    vpxor(y2, y1, y1)
    vpaddq(y1, y1, t)
    vpsrlq(imm(63), y1, y1)
    vpxor(t, y1, y1)
    vpermq0x39_y3_y3()
    vpermq0x4_e_y2_y2()
    vpermq0x93_y1_y1()
}

export function vmovq_si_x11_0() {
    byte_val(u8(0xC5))
    byte_val(u8(0x7A))
    byte_val(u8(0x7E))
    byte_val(u8(0x1E))
}

export function vmovq_si_x12_0() {
    byte_val(u8(0xC5))
    byte_val(u8(0x7A))
    byte_val(u8(0x7E))
    byte_val(u8(0x26))
}

export function vmovq_si_x13_0() {
    byte_val(u8(0xC5))
    byte_val(u8(0x7A))
    byte_val(u8(0x7E))
    byte_val(u8(0x2E))
}

export function vmovq_si_x14_0() {
    byte_val(u8(0xC5))
    byte_val(u8(0x7A))
    byte_val(u8(0x7E))
    byte_val(u8(0x36))
}

export function vmovq_si_x15_0() {
    byte_val(u8(0xC5))
    byte_val(u8(0x7A))
    byte_val(u8(0x7E))
    byte_val(u8(0x3E))
}

export function vmovq_si_x11(n: uint8) {
    byte_val(u8(0xC5))
    byte_val(u8(0x7A))
    byte_val(u8(0x7E))
    byte_val(u8(0x5E))
    byte_val(u8(n))
}

export function vmovq_si_x12(n: uint8) {
    byte_val(u8(0xC5))
    byte_val(u8(0x7A))
    byte_val(u8(0x7E))
    byte_val(u8(0x66))
    byte_val(u8(n))
}

export function vmovq_si_x13(n: uint8) {
    byte_val(u8(0xC5))
    byte_val(u8(0x7A))
    byte_val(u8(0x7E))
    byte_val(u8(0x6E))
    byte_val(u8(n))
}

export function vmovq_si_x14(n: uint8) {
    byte_val(u8(0xC5))
    byte_val(u8(0x7A))
    byte_val(u8(0x7E))
    byte_val(u8(0x76))
    byte_val(u8(n))
}

export function vmovq_si_x15(n: uint8) {
    byte_val(u8(0xC5))
    byte_val(u8(0x7A))
    byte_val(u8(0x7E))
    byte_val(u8(0x7E))
    byte_val(u8(n))
}

export function vpinsrq1_si_x11_0() {
    byte_val(u8(0xC4))
    byte_val(u8(0x63))
    byte_val(u8(0xA1))
    byte_val(u8(0x22))
    byte_val(u8(0x1E))
    byte_val(u8(0x01))
}

export function vpinsrq1_si_x12_0() {
    byte_val(u8(0xC4))
    byte_val(u8(0x63))
    byte_val(u8(0x99))
    byte_val(u8(0x22))
    byte_val(u8(0x26))
    byte_val(u8(0x01))
}

export function vpinsrq1_si_x13_0() {
    byte_val(u8(0xC4))
    byte_val(u8(0x63))
    byte_val(u8(0x91))
    byte_val(u8(0x22))
    byte_val(u8(0x2E))
    byte_val(u8(0x01))
}

export function vpinsrq1_si_x14_0() {
    byte_val(u8(0xC4))
    byte_val(u8(0x63))
    byte_val(u8(0x89))
    byte_val(u8(0x22))
    byte_val(u8(0x36))
    byte_val(u8(0x01))
}

export function vpinsrq1_si_x15_0() {
    byte_val(u8(0xC4))
    byte_val(u8(0x63))
    byte_val(u8(0x81))
    byte_val(u8(0x22))
    byte_val(u8(0x3E))
    byte_val(u8(0x01))
}

export function vpinsrq1_si_x11(n: uint8) {
    byte_val(u8(0xC4))
    byte_val(u8(0x63))
    byte_val(u8(0xA1))
    byte_val(u8(0x22))
    byte_val(u8(0x5E))
    byte_val(u8(n))
    byte_val(u8(0x01))
}

export function vpinsrq1_si_x12(n: uint8) {
    byte_val(u8(0xC4))
    byte_val(u8(0x63))
    byte_val(u8(0x99))
    byte_val(u8(0x22))
    byte_val(u8(0x66))
    byte_val(u8(n))
    byte_val(u8(0x01))
}

export function vpinsrq1_si_x13(n: uint8) {
    byte_val(u8(0xC4))
    byte_val(u8(0x63))
    byte_val(u8(0x91))
    byte_val(u8(0x22))
    byte_val(u8(0x6E))
    byte_val(u8(n))
    byte_val(u8(0x01))
}

export function vpinsrq1_si_x14(n: uint8) {
    byte_val(u8(0xC4))
    byte_val(u8(0x63))
    byte_val(u8(0x89))
    byte_val(u8(0x22))
    byte_val(u8(0x76))
    byte_val(u8(n))
    byte_val(u8(0x01))
}

export function vpinsrq1_si_x15(n: uint8) {
    byte_val(u8(0xC4))
    byte_val(u8(0x63))
    byte_val(u8(0x81))
    byte_val(u8(0x22))
    byte_val(u8(0x7E))
    byte_val(u8(n))
    byte_val(u8(0x01))
}

export function vmovq_r8_x15() {
    byte_val(u8(0xC4))
    byte_val(u8(0x41))
    byte_val(u8(0xF9))
    byte_val(u8(0x6E))
    byte_val(u8(0xF8))
}

export function vpinsrq1_r9_x15() {
    byte_val(u8(0xC4))
    byte_val(u8(0x43))
    byte_val(u8(0x81))
    byte_val(u8(0x22))
    byte_val(u8(0xF9))
    byte_val(u8(0x01))
}

// load msg:
//
//	Y12 = (i0, i1, i2, i3)
//
// i0, i1, i2, i3 must not be 0
export function load_msg_avx2_y12(i0: uint8, i1: uint8, i2: uint8, i3: uint8) {
    vmovq_si_x12(i0 * 8)
    vmovq_si_x11(i2 * 8)
    vpinsrq1_si_x12(i1 * 8)
    vpinsrq1_si_x11(i3 * 8)
    vinserti128(imm(1), x11, y12, y12)
}

// load msg:
//
//	Y13 = (i0, i1, i2, i3)
//
// i0, i1, i2, i3 must not be 0
export function load_msg_avx2_y13(i0: uint8, i1: uint8, i2: uint8, i3: uint8) {
    vmovq_si_x13(i0 * 8)
    vmovq_si_x11(i2 * 8)
    vpinsrq1_si_x13(i1 * 8)
    vpinsrq1_si_x11(i3 * 8)
    vinserti128(imm(1), x11, y13, y13)
}

// load msg:
//
//	Y14 = (i0, i1, i2, i3)
//
// i0, i1, i2, i3 must not be 0
export function load_msg_avx2_y14(i0: uint8, i1: uint8, i2: uint8, i3: uint8) {
    vmovq_si_x14(i0 * 8)
    vmovq_si_x11(i2 * 8)
    vpinsrq1_si_x14(i1 * 8)
    vpinsrq1_si_x11(i3 * 8)
    vinserti128(imm(1), x11, y14, y14)
}

// load msg:
//
//	Y15 = (i0, i1, i2, i3)
//
// i0, i1, i2, i3 must not be 0
export function load_msg_avx2_y15(i0: uint8, i1: uint8, i2: uint8, i3: uint8) {
    vmovq_si_x15(i0 * 8)
    vmovq_si_x11(i2 * 8)
    vpinsrq1_si_x15(i1 * 8)
    vpinsrq1_si_x11(i3 * 8)
    vinserti128(imm(1), x11, y15, y15)
}

export function load_msg_avx2_0_2_4_6_1_3_5_7_8_10_12_14_9_11_13_15() {
    vmovq_si_x12_0()
    vmovq_si_x11(4 * 8)
    vpinsrq1_si_x12(2 * 8)
    vpinsrq1_si_x11(6 * 8)
    vinserti128(imm(1), x11, y12, y12)
    load_msg_avx2_y13(1, 3, 5, 7)
    load_msg_avx2_y14(8, 10, 12, 14)
    load_msg_avx2_y15(9, 11, 13, 15)
}

export function load_msg_avx2_14_4_9_13_10_8_15_6_1_0_11_5_12_2_7_3() {
    load_msg_avx2_y12(14, 4, 9, 13)
    load_msg_avx2_y13(10, 8, 15, 6)
    vmovq_si_x11(11 * 8)
    vpshufd(imm(0x4E), Mem { base: si }.offset(0 * 8), x14)
    vpinsrq1_si_x11(5 * 8)
    vinserti128(imm(1), x11, y14, y14)
    load_msg_avx2_y15(12, 2, 7, 3)
}

export function load_msg_avx2_11_12_5_15_8_0_2_13_10_3_7_9_14_6_1_4() {
    vmovq_si_x11(5 * 8)
    vmovdqu(Mem { base: si }.offset(11 * 8), x12)
    vpinsrq1_si_x11(15 * 8)
    vinserti128(imm(1), x11, y12, y12)
    vmovq_si_x13(8 * 8)
    vmovq_si_x11(2 * 8)
    vpinsrq1_si_x13_0()
    vpinsrq1_si_x11(13 * 8)
    vinserti128(imm(1), x11, y13, y13)
    load_msg_avx2_y14(10, 3, 7, 9)
    load_msg_avx2_y15(14, 6, 1, 4)
}

export function load_msg_avx2_7_3_13_11_9_1_12_14_2_5_4_15_6_10_0_8() {
    load_msg_avx2_y12(7, 3, 13, 11)
    load_msg_avx2_y13(9, 1, 12, 14)
    load_msg_avx2_y14(2, 5, 4, 15)
    vmovq_si_x15(6 * 8)
    vmovq_si_x11_0()
    vpinsrq1_si_x15(10 * 8)
    vpinsrq1_si_x11(8 * 8)
    vinserti128(imm(1), x11, y15, y15)
}

export function load_msg_avx2_9_5_2_10_0_7_4_15_14_11_6_3_1_12_8_13() {
    load_msg_avx2_y12(9, 5, 2, 10)
    vmovq_si_x13_0()
    vmovq_si_x11(4 * 8)
    vpinsrq1_si_x13(7 * 8)
    vpinsrq1_si_x11(15 * 8)
    vinserti128(imm(1), x11, y13, y13)
    load_msg_avx2_y14(14, 11, 6, 3)
    load_msg_avx2_y15(1, 12, 8, 13)
}

export function load_msg_avx2_2_6_0_8_12_10_11_3_4_7_15_1_13_5_14_9() {
    vmovq_si_x12(2 * 8)
    vmovq_si_x11_0()
    vpinsrq1_si_x12(6 * 8)
    vpinsrq1_si_x11(8 * 8)
    vinserti128(imm(1), x11, y12, y12)
    load_msg_avx2_y13(12, 10, 11, 3)
    load_msg_avx2_y14(4, 7, 15, 1)
    load_msg_avx2_y15(13, 5, 14, 9)
}

export function load_msg_avx2_12_1_14_4_5_15_13_10_0_6_9_8_7_3_2_11() {
    load_msg_avx2_y12(12, 1, 14, 4)
    load_msg_avx2_y13(5, 15, 13, 10)
    vmovq_si_x14_0()
    vpshufd(imm(0x4E), Mem { base: si }.offset(8 * 8), x11)
    vpinsrq1_si_x14(6 * 8)
    vinserti128(imm(1), x11, y14, y14)
    load_msg_avx2_y15(7, 3, 2, 11)
}

export function load_msg_avx2_13_7_12_3_11_14_1_9_5_15_8_2_0_4_6_10() {
    load_msg_avx2_y12(13, 7, 12, 3)
    load_msg_avx2_y13(11, 14, 1, 9)
    load_msg_avx2_y14(5, 15, 8, 2)
    vmovq_si_x15_0()
    vmovq_si_x11(6 * 8)
    vpinsrq1_si_x15(4 * 8)
    vpinsrq1_si_x11(10 * 8)
    vinserti128(imm(1), x11, y15, y15)
}

export function load_msg_avx2_6_14_11_0_15_9_3_8_12_13_1_10_2_7_4_5() {
    vmovq_si_x12(6 * 8)
    vmovq_si_x11(11 * 8)
    vpinsrq1_si_x12(14 * 8)
    vpinsrq1_si_x11_0()
    vinserti128(imm(1), x11, y12, y12)
    load_msg_avx2_y13(15, 9, 3, 8)
    vmovq_si_x11(1 * 8)
    vmovdqu(Mem { base: si }.offset(12 * 8), x14)
    vpinsrq1_si_x11(10 * 8)
    vinserti128(imm(1), x11, y14, y14)
    vmovq_si_x15(2 * 8)
    vmovdqu(Mem { base: si }.offset(4 * 8), x11)
    vpinsrq1_si_x15(7 * 8)
    vinserti128(imm(1), x11, y15, y15)
}

export function load_msg_avx2_10_8_7_1_2_4_6_5_15_9_3_13_11_14_12_0() {
    load_msg_avx2_y12(10, 8, 7, 1)
    vmovq_si_x13(2 * 8)
    vpshufd(imm(0x4E), Mem { base: si }.offset(5 * 8), x11)
    vpinsrq1_si_x13(4 * 8)
    vinserti128(imm(1), x11, y13, y13)
    load_msg_avx2_y14(15, 9, 3, 13)
    vmovq_si_x15(11 * 8)
    vmovq_si_x11(12 * 8)
    vpinsrq1_si_x15(14 * 8)
    vpinsrq1_si_x11_0()
    vinserti128(imm(1), x11, y15, y15)
}

function hash_blocks_avx2() {
    implement("hashBlocksAVX2")
    attributes(4)
    alloc_local(320)
    load(param("h"), rax)
    load(param("c"), rbx)
    load(param("flag"), rcx)
    load(param("blocks").base(), rsi)
    load(param("blocks").len(), rdi)
    movq(rsp, rdx)
    addq(i32(31), rdx)
    andq(i32(~31), rdx)
    movq(rcx, Mem { base: dx }.offset(16))
    xorq(rcx, rcx)
    movq(rcx, Mem { base: dx }.offset(24))
    let avx2_c40 = avx2_c40_data()
    let avx2_c48 = avx2_c48_data()
    vmovdqu(avx2_c40, y4)
    vmovdqu(avx2_c48, y5)
    vmovdqu(Mem { base: ax }.offset(0), y8)
    vmovdqu(Mem { base: ax }.offset(32), y9)
    let avx2_iv0 = avx2_iv0_data()
    let avx2_iv1 = avx2_iv1_data()
    vmovdqu(avx2_iv0, y6)
    vmovdqu(avx2_iv1, y7)
    movq(Mem { base: bx }.offset(0), r8)
    movq(Mem { base: bx }.offset(8), r9)
    movq(r9, Mem { base: dx }.offset(8))
    loop_avx2()
    noinc_avx2()
}

function loop_avx2() {
    label_("loop")
    addq(imm(128), r8)
    movq(r8, Mem { base: dx }.offset(0))
    cmpq(r8, imm(128))
    jge(label_ref("noinc"))
    incq(r9)
    movq(r9, Mem { base: dx }.offset(8))
}

// line 312
function noinc_avx2() {
    label_("noinc")
    vmovdqa(y8, y0)
    vmovdqa(y9, y1)
    vmovdqa(y6, y2)
    vpxor(Mem { base: dx }.offset(0), y7, y3)
    load_msg_avx2_0_2_4_6_1_3_5_7_8_10_12_14_9_11_13_15()
    vmovdqa(y12, Mem { base: dx }.offset(32))
    vmovdqa(y13, Mem { base: dx }.offset(64))
    vmovdqa(y14, Mem { base: dx }.offset(96))
    vmovdqa(y15, Mem { base: dx }.offset(128))
    round_avx2(y12, y13, y14, y15, y10, y4, y5)
    load_msg_avx2_14_4_9_13_10_8_15_6_1_0_11_5_12_2_7_3()
    vmovdqa(y12, Mem { base: dx }.offset(160))
    vmovdqa(y13, Mem { base: dx }.offset(192))
    vmovdqa(y14, Mem { base: dx }.offset(224))
    vmovdqa(y15, Mem { base: dx }.offset(256))
    round_avx2(y12, y13, y14, y15, y10, y4, y5)
    load_msg_avx2_11_12_5_15_8_0_2_13_10_3_7_9_14_6_1_4()
    round_avx2(y12, y13, y14, y15, y10, y4, y5)
    load_msg_avx2_7_3_13_11_9_1_12_14_2_5_4_15_6_10_0_8()
    round_avx2(y12, y13, y14, y15, y10, y4, y5)
    load_msg_avx2_9_5_2_10_0_7_4_15_14_11_6_3_1_12_8_13()
    round_avx2(y12, y13, y14, y15, y10, y4, y5)
    load_msg_avx2_2_6_0_8_12_10_11_3_4_7_15_1_13_5_14_9()
    round_avx2(y12, y13, y14, y15, y10, y4, y5)
    load_msg_avx2_12_1_14_4_5_15_13_10_0_6_9_8_7_3_2_11()
    round_avx2(y12, y13, y14, y15, y10, y4, y5)
    load_msg_avx2_13_7_12_3_11_14_1_9_5_15_8_2_0_4_6_10()
    round_avx2(y12, y13, y14, y15, y10, y4, y5)
    load_msg_avx2_6_14_11_0_15_9_3_8_12_13_1_10_2_7_4_5()
    round_avx2(y12, y13, y14, y15, y10, y4, y5)
    load_msg_avx2_10_8_7_1_2_4_6_5_15_9_3_13_11_14_12_0()
    round_avx2(y12, y13, y14, y15, y10, y4, y5)
    round_avx2(Mem { base: dx }.offset(32), Mem { base: dx }.offset(64), Mem { base: dx }.offset(96), Mem { base: dx }.offset(128), y10, y4, y5)
    round_avx2(Mem { base: dx }.offset(160), Mem { base: dx }.offset(192), Mem { base: dx }.offset(224), Mem { base: dx }.offset(256), y10, y4, y5)
    vpxor(y0, y8, y8)
    vpxor(y1, y9, y9)
    vpxor(y2, y8, y8)
    vpxor(y3, y9, y9)
    leaq(Mem { base: si }.offset(128), rsi)
    subq(imm(128), rdi)
    jne(label_ref("loop"))
    movq(r8, Mem { base: bx }.offset(0))
    movq(r9, Mem { base: bx }.offset(8))
    vmovdqu(y8, Mem { base: ax }.offset(0))
    vmovdqu(y9, Mem { base: ax }.offset(32))
    vzeroupper()
    ret()
}

export function vpunpcklqdq_x2_x2_x15() {
    byte_val(u8(0xC5))
    byte_val(u8(0x69))
    byte_val(u8(0x6C))
    byte_val(u8(0xFA))
}

export function vpunpcklqdq_x3_x3_x15() {
    byte_val(u8(0xC5))
    byte_val(u8(0x61))
    byte_val(u8(0x6C))
    byte_val(u8(0xFB))
}

export function vpunpcklqdq_x7_x7_x15() {
    byte_val(u8(0xC5))
    byte_val(u8(0x41))
    byte_val(u8(0x6C))
    byte_val(u8(0xFF))
}

export function vpunpcklqdq_x13_x13_x15() {
    byte_val(u8(0xC4))
    byte_val(u8(0x41))
    byte_val(u8(0x11))
    byte_val(u8(0x6C))
    byte_val(u8(0xFD))
}

export function vpunpcklqdq_x14_x14_x15() {
    byte_val(u8(0xC4))
    byte_val(u8(0x41))
    byte_val(u8(0x09))
    byte_val(u8(0x6C))
    byte_val(u8(0xFE))
}

export function vpunpckhqdq_x15_x2_x2() {
    byte_val(u8(0xC4))
    byte_val(u8(0xC1))
    byte_val(u8(0x69))
    byte_val(u8(0x6D))
    byte_val(u8(0xD7))
}

export function vpunpckhqdq_x15_x3_x3() {
    byte_val(u8(0xC4))
    byte_val(u8(0xC1))
    byte_val(u8(0x61))
    byte_val(u8(0x6D))
    byte_val(u8(0xDF))
}

export function vpunpckhqdq_x15_x6_x6() {
    byte_val(u8(0xC4))
    byte_val(u8(0xC1))
    byte_val(u8(0x49))
    byte_val(u8(0x6D))
    byte_val(u8(0xF7))
}

export function vpunpckhqdq_x15_x7_x7() {
    byte_val(u8(0xC4))
    byte_val(u8(0xC1))
    byte_val(u8(0x41))
    byte_val(u8(0x6D))
    byte_val(u8(0xFF))
}

export function vpunpckhqdq_x15_x3_x2() {
    byte_val(u8(0xC4))
    byte_val(u8(0xC1))
    byte_val(u8(0x61))
    byte_val(u8(0x6D))
    byte_val(u8(0xD7))
}

export function vpunpckhqdq_x15_x7_x6() {
    byte_val(u8(0xC4))
    byte_val(u8(0xC1))
    byte_val(u8(0x41))
    byte_val(u8(0x6D))
    byte_val(u8(0xF7))
}

export function vpunpckhqdq_x15_x13_x3() {
    byte_val(u8(0xC4))
    byte_val(u8(0xC1))
    byte_val(u8(0x11))
    byte_val(u8(0x6D))
    byte_val(u8(0xDF))
}

export function vpunpckhqdq_x15_x13_x7() {
    byte_val(u8(0xC4))
    byte_val(u8(0xC1))
    byte_val(u8(0x11))
    byte_val(u8(0x6D))
    byte_val(u8(0xFF))
}

export function shuffle_avx() {
    vmovdqa(x6, x13)
    vmovdqa(x2, x14)
    vmovdqa(x4, x6)
    vpunpcklqdq_x13_x13_x15()
    vmovdqa(x5, x4)
    vmovdqa(x6, x5)
    vpunpckhqdq_x15_x7_x6()
    vpunpcklqdq_x7_x7_x15()
    vpunpckhqdq_x15_x13_x7()
    vpunpcklqdq_x3_x3_x15()
    vpunpckhqdq_x15_x2_x2()
    vpunpcklqdq_x14_x14_x15()
    vpunpckhqdq_x15_x3_x3()
}

export function shuffle_avx_inv() {
    vmovdqa(x2, x13)
    vmovdqa(x4, x14)
    vpunpcklqdq_x2_x2_x15()
    vmovdqa(x5, x4)
    vpunpckhqdq_x15_x3_x2()
    vmovdqa(x14, x5)
    vpunpcklqdq_x3_x3_x15()
    vmovdqa(x6, x14)
    vpunpckhqdq_x15_x13_x3()
    vpunpcklqdq_x7_x7_x15()
    vpunpckhqdq_x15_x6_x6()
    vpunpcklqdq_x14_x14_x15()
    vpunpckhqdq_x15_x7_x7()
}

export function half_round_avx(v0: VecPhysical, v1: VecPhysical, v2: VecPhysical, v3: VecPhysical, v4: VecPhysical, v5: VecPhysical, v6: VecPhysical, v7: VecPhysical, m0: Op, m1: Op, m2: Op, m3: Op, t0: VecPhysical, c40: VecPhysical, c48: VecPhysical) {
    vpaddq(m0, v0, v0)
    vpaddq(v2, v0, v0)
    vpaddq(m1, v1, v1)
    vpaddq(v3, v1, v1)
    vpxor(v0, v6, v6)
    vpxor(v1, v7, v7)
    vpshufd(i8(-79), v6, v6)
    vpshufd(i8(-79), v7, v7)
    vpaddq(v6, v4, v4)
    vpaddq(v7, v5, v5)
    vpxor(v4, v2, v2)
    vpxor(v5, v3, v3)
    vpshufb(c40, v2, v2)
    vpshufb(c40, v3, v3)
    vpaddq(m2, v0, v0)
    vpaddq(v2, v0, v0)
    vpaddq(m3, v1, v1)
    vpaddq(v3, v1, v1)
    vpxor(v0, v6, v6)
    vpxor(v1, v7, v7)
    vpshufb(c48, v6, v6)
    vpshufb(c48, v7, v7)
    vpaddq(v6, v4, v4)
    vpaddq(v7, v5, v5)
    vpxor(v4, v2, v2)
    vpxor(v5, v3, v3)
    vpaddq(v2, v2, t0)
    vpsrlq(imm(63), v2, v2)
    vpxor(t0, v2, v2)
    vpaddq(v3, v3, t0)
    vpsrlq(imm(63), v3, v3)
    vpxor(t0, v3, v3)
}

// load msg:
//
//	X12 = (i0, i1), X13 = (i2, i3), X14 = (i4, i5), X15 = (i6, i7)
//
// i0, i1, i2, i3, i4, i5, i6, i7 must not be 0
export function load_msg_avx(i0: uint8, i1: uint8, i2: uint8, i3: uint8, i4: uint8, i5: uint8, i6: uint8, i7: uint8) {
    vmovq_si_x12(i0 * 8)
    vmovq_si_x13(i2 * 8)
    vmovq_si_x14(i4 * 8)
    vmovq_si_x15(i6 * 8)
    vpinsrq1_si_x12(i1 * 8)
    vpinsrq1_si_x13(i3 * 8)
    vpinsrq1_si_x14(i5 * 8)
    vpinsrq1_si_x15(i7 * 8)
}

// load msg:
//
//	X12 = (0, 2), X13 = (4, 6), X14 = (1, 3), X15 = (5, 7)
export function load_msg_avx0_2_4_6_1_3_5_7() {
    vmovq_si_x12_0()
    vmovq_si_x13(4 * 8)
    vmovq_si_x14(1 * 8)
    vmovq_si_x15(5 * 8)
    vpinsrq1_si_x12(2 * 8)
    vpinsrq1_si_x13(6 * 8)
    vpinsrq1_si_x14(3 * 8)
    vpinsrq1_si_x15(7 * 8)
}

// load msg:
//
//	X12 = (1, 0), X13 = (11, 5), X14 = (12, 2), X15 = (7, 3)
export function load_msg_avx1_0_11_5_12_2_7_3() {
    vpshufd(imm(0x4E), Mem { base: si }.offset(0 * 8), x12)
    vmovq_si_x13(11 * 8)
    vmovq_si_x14(12 * 8)
    vmovq_si_x15(7 * 8)
    vpinsrq1_si_x13(5 * 8)
    vpinsrq1_si_x14(2 * 8)
    vpinsrq1_si_x15(3 * 8)
}

// load msg:
//
//	X12 = (11, 12), X13 = (5, 15), X14 = (8, 0), X15 = (2, 13)
export function load_msg_avx11_12_5_15_8_0_2_13() {
    vmovdqu(Mem { base: si }.offset(11 * 8), x12)
    vmovq_si_x13(5 * 8)
    vmovq_si_x14(8 * 8)
    vmovq_si_x15(2 * 8)
    vpinsrq1_si_x13(15 * 8)
    vpinsrq1_si_x14_0()
    vpinsrq1_si_x15(13 * 8)
}

// load msg:
//
//	X12 = (2, 5), X13 = (4, 15), X14 = (6, 10), X15 = (0, 8)
export function load_msg_avx2_5_4_15_6_10_0_8() {
    vmovq_si_x12(2 * 8)
    vmovq_si_x13(4 * 8)
    vmovq_si_x14(6 * 8)
    vmovq_si_x15_0()
    vpinsrq1_si_x12(5 * 8)
    vpinsrq1_si_x13(15 * 8)
    vpinsrq1_si_x14(10 * 8)
    vpinsrq1_si_x15(8 * 8)
}

// load msg:
//
//	X12 = (9, 5), X13 = (2, 10), X14 = (0, 7), X15 = (4, 15)
export function load_msg_avx9_5_2_10_0_7_4_15() {
    vmovq_si_x12(9 * 8)
    vmovq_si_x13(2 * 8)
    vmovq_si_x14_0()
    vmovq_si_x15(4 * 8)
    vpinsrq1_si_x12(5 * 8)
    vpinsrq1_si_x13(10 * 8)
    vpinsrq1_si_x14(7 * 8)
    vpinsrq1_si_x15(15 * 8)
}

// load msg:
//
//	X12 = (2, 6), X13 = (0, 8), X14 = (12, 10), X15 = (11, 3)
export function load_msg_avx2_6_0_8_12_10_11_3() {
    vmovq_si_x12(2 * 8)
    vmovq_si_x13_0()
    vmovq_si_x14(12 * 8)
    vmovq_si_x15(11 * 8)
    vpinsrq1_si_x12(6 * 8)
    vpinsrq1_si_x13(8 * 8)
    vpinsrq1_si_x14(10 * 8)
    vpinsrq1_si_x15(3 * 8)
}

// load msg:
//
//	X12 = (0, 6), X13 = (9, 8), X14 = (7, 3), X15 = (2, 11)
export function load_msg_avx0_6_9_8_7_3_2_11() {
    movq(Mem { base: si }.offset(0 * 8), x12)
    vpshufd(imm(0x4E), Mem { base: si }.offset(8 * 8), x13)
    movq(Mem { base: si }.offset(7 * 8), x14)
    movq(Mem { base: si }.offset(2 * 8), x15)
    vpinsrq1_si_x12(6 * 8)
    vpinsrq1_si_x14(3 * 8)
    vpinsrq1_si_x15(11 * 8)
}

// load msg:
//
//	X12 = (6, 14), X13 = (11, 0), X14 = (15, 9), X15 = (3, 8)
export function load_msg_avx6_14_11_0_15_9_3_8() {
    movq(Mem { base: si }.offset(6 * 8), x12)
    movq(Mem { base: si }.offset(11 * 8), x13)
    movq(Mem { base: si }.offset(15 * 8), x14)
    movq(Mem { base: si }.offset(3 * 8), x15)
    vpinsrq1_si_x12(14 * 8)
    vpinsrq1_si_x13_0()
    vpinsrq1_si_x14(9 * 8)
    vpinsrq1_si_x15(8 * 8)
}

// load msg:
//
//	X12 = (5, 15), X13 = (8, 2), X14 = (0, 4), X15 = (6, 10)
export function load_msg_avx5_15_8_2_0_4_6_10() {
    movq(Mem { base: si }.offset(5 * 8), x12)
    movq(Mem { base: si }.offset(8 * 8), x13)
    movq(Mem { base: si }.offset(0 * 8), x14)
    movq(Mem { base: si }.offset(6 * 8), x15)
    vpinsrq1_si_x12(15 * 8)
    vpinsrq1_si_x13(2 * 8)
    vpinsrq1_si_x14(4 * 8)
    vpinsrq1_si_x15(10 * 8)
}

// load msg:
//
//	X12 = (12, 13), X13 = (1, 10), X14 = (2, 7), X15 = (4, 5)
export function load_msg_avx12_13_1_10_2_7_4_5() {
    vmovdqu(Mem { base: si }.offset(12 * 8), x12)
    movq(Mem { base: si }.offset(1 * 8), x13)
    movq(Mem { base: si }.offset(2 * 8), x14)
    vpinsrq1_si_x13(10 * 8)
    vpinsrq1_si_x14(7 * 8)
    vmovdqu(Mem { base: si }.offset(4 * 8), x15)
}

// load msg:
//
//	X12 = (15, 9), X13 = (3, 13), X14 = (11, 14), X15 = (12, 0)
export function load_msg_avx15_9_3_13_11_14_12_0() {
    movq(Mem { base: si }.offset(15 * 8), x12)
    movq(Mem { base: si }.offset(3 * 8), x13)
    movq(Mem { base: si }.offset(11 * 8), x14)
    movq(Mem { base: si }.offset(12 * 8), x15)
    vpinsrq1_si_x12(9 * 8)
    vpinsrq1_si_x13(13 * 8)
    vpinsrq1_si_x14(14 * 8)
    vpinsrq1_si_x15_0()
}

function hash_blocks_avx() {
    implement("hashBlocksAVX")
    attributes(4)
    alloc_local(288)
    load(param("h"), rax)
    load(param("c"), rbx)
    load(param("flag"), rcx)
    load(param("blocks").base(), rsi)
    load(param("blocks").len(), rdi)
    movq(rsp, r10)
    addq(imm(15), r10)
    andq(i32(~15), r10)
    let avx_c40 = avx_c40_data()
    let avx_c48 = avx_c48_data()
    vmovdqu(avx_c40, x0)
    vmovdqu(avx_c48, x1)
    vmovdqa(x0, x8)
    vmovdqa(x1, x9)
    let avx_iv3 = avx_iv3_data()
    vmovdqu(avx_iv3, x0)
    vmovdqa(x0, Mem { base: r10 }.offset(0))
    xorq(rcx, Mem { base: r10 }.offset(0))
    vmovdqu(Mem { base: ax }.offset(0), x10)
    vmovdqu(Mem { base: ax }.offset(16), x11)
    vmovdqu(Mem { base: ax }.offset(32), x2)
    vmovdqu(Mem { base: ax }.offset(48), x3)
    movq(Mem { base: bx }.offset(0), r8)
    movq(Mem { base: bx }.offset(8), r9)
    loop_avx()
    noinc_avx()
}

function loop_avx() {
    label_("loop")
    addq(imm(128), r8)
    cmpq(r8, imm(128))
    jge(label_ref("noinc"))
    incq(r9)
}

function noinc_avx() {
    label_("noinc")
    vmovq_r8_x15()
    vpinsrq1_r9_x15()
    let avx_iv0 = avx_iv0_data()
    let avx_iv1 = avx_iv1_data()
    let avx_iv2 = avx_iv2_data()
    vmovdqa(x10, x0)
    vmovdqa(x11, x1)
    vmovdqu(avx_iv0, x4)
    vmovdqu(avx_iv1, x5)
    vmovdqu(avx_iv2, x6)
    vpxor(x15, x6, x6)
    vmovdqa(Mem { base: r10 }.offset(0), x7)
    load_msg_avx0_2_4_6_1_3_5_7()
    vmovdqa(x12, Mem { base: r10 }.offset(16))
    vmovdqa(x13, Mem { base: r10 }.offset(32))
    vmovdqa(x14, Mem { base: r10 }.offset(48))
    vmovdqa(x15, Mem { base: r10 }.offset(64))
    half_round_avx(x0, x1, x2, x3, x4, x5, x6, x7, x12, x13, x14, x15, x15, x8, x9)
    shuffle_avx()
    load_msg_avx(8, 10, 12, 14, 9, 11, 13, 15)
    vmovdqa(x12, Mem { base: r10 }.offset(80))
    vmovdqa(x13, Mem { base: r10 }.offset(96))
    vmovdqa(x14, Mem { base: r10 }.offset(112))
    vmovdqa(x15, Mem { base: r10 }.offset(128))
    half_round_avx(x0, x1, x2, x3, x4, x5, x6, x7, x12, x13, x14, x15, x15, x8, x9)
    shuffle_avx_inv()
    load_msg_avx(14, 4, 9, 13, 10, 8, 15, 6)
    vmovdqa(x12, Mem { base: r10 }.offset(144))
    vmovdqa(x13, Mem { base: r10 }.offset(160))
    vmovdqa(x14, Mem { base: r10 }.offset(176))
    vmovdqa(x15, Mem { base: r10 }.offset(192))
    half_round_avx(x0, x1, x2, x3, x4, x5, x6, x7, x12, x13, x14, x15, x15, x8, x9)
    shuffle_avx()
    load_msg_avx1_0_11_5_12_2_7_3()
    vmovdqa(x12, Mem { base: r10 }.offset(208))
    vmovdqa(x13, Mem { base: r10 }.offset(224))
    vmovdqa(x14, Mem { base: r10 }.offset(240))
    vmovdqa(x15, Mem { base: r10 }.offset(256))
    half_round_avx(x0, x1, x2, x3, x4, x5, x6, x7, x12, x13, x14, x15, x15, x8, x9)
    shuffle_avx_inv()
    load_msg_avx11_12_5_15_8_0_2_13()
    half_round_avx(x0, x1, x2, x3, x4, x5, x6, x7, x12, x13, x14, x15, x15, x8, x9)
    shuffle_avx()
    load_msg_avx(10, 3, 7, 9, 14, 6, 1, 4)
    half_round_avx(x0, x1, x2, x3, x4, x5, x6, x7, x12, x13, x14, x15, x15, x8, x9)
    shuffle_avx_inv()
    load_msg_avx(7, 3, 13, 11, 9, 1, 12, 14)
    half_round_avx(x0, x1, x2, x3, x4, x5, x6, x7, x12, x13, x14, x15, x15, x8, x9)
    shuffle_avx()
    load_msg_avx2_5_4_15_6_10_0_8()
    half_round_avx(x0, x1, x2, x3, x4, x5, x6, x7, x12, x13, x14, x15, x15, x8, x9)
    shuffle_avx_inv()
    load_msg_avx9_5_2_10_0_7_4_15()
    half_round_avx(x0, x1, x2, x3, x4, x5, x6, x7, x12, x13, x14, x15, x15, x8, x9)
    shuffle_avx()
    load_msg_avx(14, 11, 6, 3, 1, 12, 8, 13)
    half_round_avx(x0, x1, x2, x3, x4, x5, x6, x7, x12, x13, x14, x15, x15, x8, x9)
    shuffle_avx_inv()
    load_msg_avx2_6_0_8_12_10_11_3()
    half_round_avx(x0, x1, x2, x3, x4, x5, x6, x7, x12, x13, x14, x15, x15, x8, x9)
    shuffle_avx()
    load_msg_avx(4, 7, 15, 1, 13, 5, 14, 9)
    half_round_avx(x0, x1, x2, x3, x4, x5, x6, x7, x12, x13, x14, x15, x15, x8, x9)
    shuffle_avx_inv()
    load_msg_avx(12, 1, 14, 4, 5, 15, 13, 10)
    half_round_avx(x0, x1, x2, x3, x4, x5, x6, x7, x12, x13, x14, x15, x15, x8, x9)
    shuffle_avx()
    load_msg_avx0_6_9_8_7_3_2_11()
    half_round_avx(x0, x1, x2, x3, x4, x5, x6, x7, x12, x13, x14, x15, x15, x8, x9)
    shuffle_avx_inv()
    load_msg_avx(13, 7, 12, 3, 11, 14, 1, 9)
    half_round_avx(x0, x1, x2, x3, x4, x5, x6, x7, x12, x13, x14, x15, x15, x8, x9)
    shuffle_avx()
    load_msg_avx5_15_8_2_0_4_6_10()
    half_round_avx(x0, x1, x2, x3, x4, x5, x6, x7, x12, x13, x14, x15, x15, x8, x9)
    shuffle_avx_inv()
    load_msg_avx6_14_11_0_15_9_3_8()
    half_round_avx(x0, x1, x2, x3, x4, x5, x6, x7, x12, x13, x14, x15, x15, x8, x9)
    shuffle_avx()
    load_msg_avx12_13_1_10_2_7_4_5()
    half_round_avx(x0, x1, x2, x3, x4, x5, x6, x7, x12, x13, x14, x15, x15, x8, x9)
    shuffle_avx_inv()
    load_msg_avx(10, 8, 7, 1, 2, 4, 6, 5)
    half_round_avx(x0, x1, x2, x3, x4, x5, x6, x7, x12, x13, x14, x15, x15, x8, x9)
    shuffle_avx()
    load_msg_avx15_9_3_13_11_14_12_0()
    half_round_avx(x0, x1, x2, x3, x4, x5, x6, x7, x12, x13, x14, x15, x15, x8, x9)
    shuffle_avx_inv()
    half_round_avx(x0, x1, x2, x3, x4, x5, x6, x7, Mem { base: r10 }.offset(16), Mem { base: r10 }.offset(32), Mem { base: r10 }.offset(48), Mem { base: r10 }.offset(64), x15, x8, x9)
    shuffle_avx()
    half_round_avx(x0, x1, x2, x3, x4, x5, x6, x7, Mem { base: r10 }.offset(80), Mem { base: r10 }.offset(96), Mem { base: r10 }.offset(112), Mem { base: r10 }.offset(128), x15, x8, x9)
    shuffle_avx_inv()
    half_round_avx(x0, x1, x2, x3, x4, x5, x6, x7, Mem { base: r10 }.offset(144), Mem { base: r10 }.offset(160), Mem { base: r10 }.offset(176), Mem { base: r10 }.offset(192), x15, x8, x9)
    shuffle_avx()
    half_round_avx(x0, x1, x2, x3, x4, x5, x6, x7, Mem { base: r10 }.offset(208), Mem { base: r10 }.offset(224), Mem { base: r10 }.offset(240), Mem { base: r10 }.offset(256), x15, x8, x9)
    shuffle_avx_inv()
    vmovdqu(Mem { base: ax }.offset(32), x14)
    vmovdqu(Mem { base: ax }.offset(48), x15)
    vpxor(x0, x10, x10)
    vpxor(x1, x11, x11)
    vpxor(x2, x14, x14)
    vpxor(x3, x15, x15)
    vpxor(x4, x10, x10)
    vpxor(x5, x11, x11)
    vpxor(x6, x14, x2)
    vpxor(x7, x15, x3)
    vmovdqu(x2, Mem { base: ax }.offset(32))
    vmovdqu(x3, Mem { base: ax }.offset(48))
    leaq(Mem { base: si }.offset(128), rsi)
    subq(imm(128), rdi)
    jne(label_ref("loop"))
    vmovdqu(x10, Mem { base: ax }.offset(0))
    vmovdqu(x11, Mem { base: ax }.offset(16))
    movq(r8, Mem { base: bx }.offset(0))
    movq(r9, Mem { base: bx }.offset(8))
    vzeroupper()
    ret()
}

export let mutable avx2_iv0_ptr: &Mem
export let mutable avx2_iv1_ptr: &Mem
export let mutable avx2_c40_ptr: &Mem
export let mutable avx2_c48_ptr: &Mem
export let mutable avx_iv0_ptr: &Mem
export let mutable avx_iv1_ptr: &Mem
export let mutable avx_iv2_ptr: &Mem
export let mutable avx_iv3_ptr: &Mem
export let mutable avx_c40_ptr: &Mem
export let mutable avx_c48_ptr: &Mem

export function avx2_iv0_data() -> Mem {
    if avx2_iv0_ptr != nil {
        return *avx2_iv0_ptr
    }
    let avx2_iv0 = globl(THAT_PESKY_UNICODE_DOT + "AVX2_iv0", noptr | rodata)
    data(0x00, u64(0x6a09e667f3bcc908))
    data(0x08, u64(0xbb67ae8584caa73b))
    data(0x10, u64(0x3c6ef372fe94f82b))
    data(0x18, u64(0xa54ff53a5f1d36f1))
    return avx2_iv0
}

export function avx2_iv1_data() -> Mem {
    if avx2_iv1_ptr != nil {
        return *avx2_iv1_ptr
    }
    let avx2_iv1 = globl(THAT_PESKY_UNICODE_DOT + "AVX2_iv1", noptr | rodata)
    data(0x00, u64(0x510e527fade682d1))
    data(0x08, u64(0x9b05688c2b3e6c1f))
    data(0x10, u64(0x1f83d9abfb41bd6b))
    data(0x18, u64(0x5be0cd19137e2179))
    return avx2_iv1
}

export function avx2_c40_data() -> Mem {
    if avx2_c40_ptr != nil {
        return *avx2_c40_ptr
    }
    let avx2_c40 = globl(THAT_PESKY_UNICODE_DOT + "AVX2_c40", noptr | rodata)
    data(0x00, u64(0x0201000706050403))
    data(0x08, u64(0x0a09080f0e0d0c0b))
    data(0x10, u64(0x0201000706050403))
    data(0x18, u64(0x0a09080f0e0d0c0b))
    return avx2_c40
}

export function avx2_c48_data() -> Mem {
    if avx2_c48_ptr != nil {
        return *avx2_c48_ptr
    }
    let avx2_c48 = globl(THAT_PESKY_UNICODE_DOT + "AVX2_c48", noptr | rodata)
    data(0x00, u64(0x0100070605040302))
    data(0x08, u64(0x09080f0e0d0c0b0a))
    data(0x10, u64(0x0100070605040302))
    data(0x18, u64(0x09080f0e0d0c0b0a))
    return avx2_c48
}

export function avx_iv0_data() -> Mem {
    if avx_iv0_ptr != nil {
        return *avx_iv0_ptr
    }
    let avx_iv0 = globl(THAT_PESKY_UNICODE_DOT + "AVX_iv0", noptr | rodata)
    data(0x00, u64(0x6a09e667f3bcc908))
    data(0x08, u64(0xbb67ae8584caa73b))
    return avx_iv0
}

export function avx_iv1_data() -> Mem {
    if avx_iv1_ptr != nil {
        return *avx_iv1_ptr
    }
    let avx_iv1 = globl(THAT_PESKY_UNICODE_DOT + "AVX_iv1", noptr | rodata)
    data(0x00, u64(0x3c6ef372fe94f82b))
    data(0x08, u64(0xa54ff53a5f1d36f1))
    return avx_iv1
}

export function avx_iv2_data() -> Mem {
    if avx_iv2_ptr != nil {
        return *avx_iv2_ptr
    }
    let avx_iv2 = globl(THAT_PESKY_UNICODE_DOT + "AVX_iv2", noptr | rodata)
    data(0x00, u64(0x510e527fade682d1))
    data(0x08, u64(0x9b05688c2b3e6c1f))
    return avx_iv2
}

export function avx_iv3_data() -> Mem {
    if avx_iv3_ptr != nil {
        return *avx_iv3_ptr
    }
    let avx_iv3 = globl(THAT_PESKY_UNICODE_DOT + "AVX_iv3", noptr | rodata)
    data(0x00, u64(0x1f83d9abfb41bd6b))
    data(0x08, u64(0x5be0cd19137e2179))
    return avx_iv3
}

export function avx_c40_data() -> Mem {
    if avx_c40_ptr != nil {
        return *avx_c40_ptr
    }
    let avx_c40 = globl(THAT_PESKY_UNICODE_DOT + "AVX_c40", noptr | rodata)
    data(0x00, u64(0x0201000706050403))
    data(0x08, u64(0x0a09080f0e0d0c0b))
    return avx_c40
}

export function avx_c48_data() -> Mem {
    if avx_c48_ptr != nil {
        return *avx_c48_ptr
    }
    let avx_c48 = globl(THAT_PESKY_UNICODE_DOT + "AVX_c48", noptr | rodata)
    data(0x00, u64(0x0100070605040302))
    data(0x08, u64(0x09080f0e0d0c0b0a))
    return avx_c48
}
