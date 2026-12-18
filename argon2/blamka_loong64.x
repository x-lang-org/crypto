// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build loong64 && gc && !purego

module argon2

import "golang.org/x/sys/cpu"

function init() {
    use_lsx = cpu::loong64.has_lsx
}

//x:noescape
extern function blamka_loong64(b: &Block)

//x:noescape
extern function mix_blocks_vx(out: &Block, a: &Block, b: &Block, c: &Block)

//x:noescape
extern function xor_blocks_vx(out: &Block, a: &Block, b: &Block, c: &Block)

function process_block(out: &Block, in1: &Block, in2: &Block) {
    process_block_vx(out, in1, in2, false)
}

function process_block_xor(out: &Block, in1: &Block, in2: &Block) {
    process_block_vx(out, in1, in2, true)
}

function process_block_vx(out: &Block, in1: &Block, in2: &Block, xor: boolean) {
    if not use_lsx {
        process_block_generic(out, in1, in2, xor)
        return
    }
    let t: Block = ([uint64; BLOCK_LENGTH])::zero()
    mix_blocks_vx(&t, in1, in2, &t)
    blamka_loong64(&t)
    if xor {
        xor_blocks_vx(out, in1, in2, &t)
    } else {
        mix_blocks_vx(out, in1, in2, &t)
    }
}
