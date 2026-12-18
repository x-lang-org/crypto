// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build (!arm64 && !loong64 && !s390x && !ppc64 && !ppc64le) || !gc || purego

module chacha20

const BUF_SIZE = BLOCK_SIZE

function (s: &Cipher).xor_key_stream_blocks(dst: [byte], src: [byte]) {
    s.xor_key_stream_blocks_generic(dst, src)
}
