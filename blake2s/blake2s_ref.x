// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build (!amd64 && !386 && !loong64) || !gc || purego

module blake2s

function hash_blocks(h: &[uint32; 8], c: &[uint32; 2], flag: uint32, blocks: [byte]) {
    hash_blocks_generic(h, c, flag, blocks)
}
