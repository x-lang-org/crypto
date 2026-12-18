// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build (!amd64 && !loong64) || purego || !gc

module argon2

function process_block(out: &Block, in1: &Block, in2: &Block) {
    process_block_generic(out, in1, in2, false)
}

function process_block_xor(out: &Block, in1: &Block, in2: &Block) {
    process_block_generic(out, in1, in2, true)
}
