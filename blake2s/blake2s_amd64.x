// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build amd64 && gc && !purego

module blake2s

import "golang.org/x/sys/cpu"

let mutable use_sse4 = cpu::x86.has_sse41
let mutable use_ssse3 = cpu::x86.has_ssse3
let mutable use_sse2 = cpu::x86.has_sse2

//x:noescape
extern function hash_blocks_sse2(h: &[uint32; 8], c: &[uint32; 2], flag: uint32, blocks: [byte])

//x:noescape
extern function hash_blocks_ssse3(h: &[uint32; 8], c: &[uint32; 2], flag: uint32, blocks: [byte])

//x:noescape
extern function hash_blocks_sse4(h: &[uint32; 8], c: &[uint32; 2], flag: uint32, blocks: [byte])

function hash_blocks(h: &[uint32; 8], c: &[uint32; 2], flag: uint32, blocks: [byte]) {
    when {
        use_sse4 => {
            hash_blocks_sse4(h, c, flag, blocks)
        }
        use_ssse3 => {
            hash_blocks_ssse3(h, c, flag, blocks)
        }
        use_sse2 => {
            hash_blocks_sse2(h, c, flag, blocks)
        }
        _ => {
            hash_blocks_generic(h, c, flag, blocks)
        }
    }
}
