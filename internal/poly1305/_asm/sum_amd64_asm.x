// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module main

import "github.com/mmcloughlin/avo/build" as .
import "github.com/mmcloughlin/avo/operand" as .
import "github.com/mmcloughlin/avo/reg" as .
import "golang.org/x/crypto/sha3" as _

function main() {
    package("golang.org/x/crypto/internal/poly1305")
    constraint_expr("gc,!purego")
    update()
    generate()
}

function update() {
    implement("update")
    load(param("state"), rdi)
    movq(new_param_addr("msg_base", 8), rsi)
    movq(new_param_addr("msg_len", 16), r15)
    movq(Mem { base: di }.offset(0), r8)
    movq(Mem { base: di }.offset(8), r9)
    movq(Mem { base: di }.offset(16), r10)
    movq(Mem { base: di }.offset(24), r11)
    movq(Mem { base: di }.offset(32), r12)
    cmpq(r15, imm(16))
    jb(label_ref("bytes_between_0_and_15"))
    label_("loop")
    poly1305_add(rsi, r8, r9, r10)
    label_("multiply")
    poly1305_mul(r8, r9, r10, r11, r12, rbx, rcx, r13, r14)
    subq(imm(16), r15)
    cmpq(r15, imm(16))
    jae(label_ref("loop"))
    label_("bytes_between_0_and_15")
    testq(r15, r15)
    jz(label_ref("done"))
    movq(u32(1), rbx)
    xorq(rcx, rcx)
    xorq(r13, r13)
    addq(r15, rsi)
    label_("flush_buffer")
    shlq(imm(8), rbx, rcx)
    shlq(imm(8), rbx)
    movb(Mem { base: si }.offset(-1), r13_b)
    xorq(r13, rbx)
    decq(rsi)
    decq(r15)
    jnz(label_ref("flush_buffer"))
    addq(rbx, r8)
    adcq(rcx, r9)
    adcq(imm(0), r10)
    movq(u32(16), r15)
    jmp(label_ref("multiply"))
    label_("done")
    movq(r8, Mem { base: di }.offset(0))
    movq(r9, Mem { base: di }.offset(8))
    movq(r10, Mem { base: di }.offset(16))
    ret()
}

export function poly1305_add(msg: GPPhysical, h0: GPPhysical, h1: GPPhysical, h2: GPPhysical) {
    addq(Mem { base: msg }.offset(0), h0)
    adcq(Mem { base: msg }.offset(8), h1)
    adcq(imm(1), h2)
    leaq(Mem { base: msg }.offset(16), msg)
}

export function poly1305_mul(h0: GPPhysical, h1: GPPhysical, h2: GPPhysical, r0: GPPhysical, r1: GPPhysical, t0: GPPhysical, t1: GPPhysical, t2: GPPhysical, t3: GPPhysical) {
    movq(r0, rax)
    mulq(h0)
    movq(rax, t0)
    movq(rdx, t1)
    movq(r0, rax)
    mulq(h1)
    addq(rax, t1)
    adcq(imm(0), rdx)
    movq(r0, t2)
    imulq(h2, t2)
    addq(rdx, t2)
    movq(r1, rax)
    mulq(h0)
    addq(rax, t1)
    adcq(imm(0), rdx)
    movq(rdx, h0)
    movq(r1, t3)
    imulq(h2, t3)
    movq(r1, rax)
    mulq(h1)
    addq(rax, t2)
    adcq(rdx, t3)
    addq(h0, t2)
    adcq(imm(0), t3)
    movq(t0, h0)
    movq(t1, h1)
    movq(t2, h2)
    andq(imm(3), h2)
    movq(t2, t0)
    andq(i32(-4), t0)
    addq(t0, h0)
    adcq(t3, h1)
    adcq(imm(0), h2)
    shrq(imm(2), t3, t2)
    shrq(imm(2), t3)
    addq(t2, h0)
    adcq(t3, h1)
    adcq(imm(0), h2)
}
