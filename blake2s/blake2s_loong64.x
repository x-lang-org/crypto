// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build loong64 && gc && !purego

module blake2s

import "golang.org/x/sys/cpu"

//x:noescape
extern function hash_blocks_vx(h: &[uint32; 8], c: &[uint32; 2], flag: uint32, blocks: [byte])

function hash_blocks(h: &[uint32; 8], c: &[uint32; 2], flag: uint32, blocks: [byte]) {
    if cpu::loong64.has_lsx {
        hash_blocks_vx(h, c, flag, blocks)
    } else {
        hash_blocks_generic(h, c, flag, blocks)
    }
}
