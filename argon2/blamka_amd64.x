// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build amd64 && gc && !purego

module argon2

import "golang.org/x/sys/cpu"

function init() {
    use_sse4 = cpu::x86.has_sse41
}

//x:noescape
extern function mix_blocks_sse2(out: &Block, a: &Block, b: &Block, c: &Block)

//x:noescape
extern function xor_blocks_sse2(out: &Block, a: &Block, b: &Block, c: &Block)

//x:noescape
extern function blamka_sse4(b: &Block)

function process_block_sse(out: &Block, in1: &Block, in2: &Block, xor: boolean) {
    let t: Block = ([uint64; BLOCK_LENGTH])::zero()
    mix_blocks_sse2(&t, in1, in2, &t)
    if use_sse4 {
        blamka_sse4(&t)
    } else {
        {
            let mutable i = 0
            while i < BLOCK_LENGTH {
                blamka_generic(&t[i + 0], &t[i + 1], &t[i + 2], &t[i + 3], &t[i + 4], &t[i + 5], &t[i + 6], &t[i + 7], &t[i + 8], &t[i + 9], &t[i + 10], &t[i + 11], &t[i + 12], &t[i + 13], &t[i + 14], &t[i + 15])
                i += 16
            }
        }
        {
            let mutable i_1 = 0
            while i_1 < (BLOCK_LENGTH / 8) {
                blamka_generic(&t[i_1], &t[i_1 + 1], &t[16 + i_1], &t[16 + i_1 + 1], &t[32 + i_1], &t[32 + i_1 + 1], &t[48 + i_1], &t[48 + i_1 + 1], &t[64 + i_1], &t[64 + i_1 + 1], &t[80 + i_1], &t[80 + i_1 + 1], &t[96 + i_1], &t[96 + i_1 + 1], &t[112 + i_1], &t[112 + i_1 + 1])
                i_1 += 2
            }
        }
    }
    if xor {
        xor_blocks_sse2(out, in1, in2, &t)
    } else {
        mix_blocks_sse2(out, in1, in2, &t)
    }
}

function process_block(out: &Block, in1: &Block, in2: &Block) {
    process_block_sse(out, in1, in2, false)
}

function process_block_xor(out: &Block, in1: &Block, in2: &Block) {
    process_block_sse(out, in1, in2, true)
}
