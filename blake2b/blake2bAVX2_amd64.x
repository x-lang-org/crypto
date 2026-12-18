// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build amd64 && gc && !purego

module blake2b

import "golang.org/x/sys/cpu"

function init() {
    use_avx2 = cpu::x86.has_avx2
    use_avx = cpu::x86.has_avx
    use_sse4 = cpu::x86.has_sse41
}

//x:noescape
extern function hash_blocks_avx2(h: &[uint64; 8], c: &[uint64; 2], flag: uint64, blocks: [byte])

//x:noescape
extern function hash_blocks_avx(h: &[uint64; 8], c: &[uint64; 2], flag: uint64, blocks: [byte])

//x:noescape
extern function hash_blocks_sse4(h: &[uint64; 8], c: &[uint64; 2], flag: uint64, blocks: [byte])

function hash_blocks(h: &[uint64; 8], c: &[uint64; 2], flag: uint64, blocks: [byte]) {
    when {
        use_avx2 => {
            hash_blocks_avx2(h, c, flag, blocks)
        }
        use_avx => {
            hash_blocks_avx(h, c, flag, blocks)
        }
        use_sse4 => {
            hash_blocks_sse4(h, c, flag, blocks)
        }
        _ => {
            hash_blocks_generic(h, c, flag, blocks)
        }
    }
}
