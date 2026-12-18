// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build gc && !purego && (ppc64 || ppc64le)

module chacha20

const BUF_SIZE = 256

//x:noescape
extern function cha_cha20_ctr32_vsx(out: &byte, inp: &byte, len_1: integer, key: &[uint32; 8], counter: &uint32)

function (c: &Cipher).xor_key_stream_blocks(dst: [byte], src: [byte]) {
    cha_cha20_ctr32_vsx(&dst[0], &src[0], src.length(), &c.key, &c.counter)
}
