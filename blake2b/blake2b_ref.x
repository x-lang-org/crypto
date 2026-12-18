// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build (!amd64 && !loong64) || purego || !gc

module blake2b

function hash_blocks(h: &[uint64; 8], c: &[uint64; 2], flag: uint64, blocks: [byte]) {
    hash_blocks_generic(h, c, flag, blocks)
}
