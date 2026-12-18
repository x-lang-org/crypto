// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build gc && !purego

module chacha20

import "golang.org/x/sys/cpu"

const BUF_SIZE = 256

//x:noescape
extern function xor_key_stream_vx(dst: [byte], src: [byte], key: &[uint32; 8], nonce: &[uint32; 3], counter: &uint32)

function (c: &Cipher).xor_key_stream_blocks(dst: [byte], src: [byte]) {
    if cpu::loong64.has_lsx {
        xor_key_stream_vx(dst, src, &c.key, &c.nonce, &c.counter)
    } else {
        c.xor_key_stream_blocks_generic(dst, src)
    }
}
