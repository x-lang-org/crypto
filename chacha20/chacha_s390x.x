// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build gc && !purego

module chacha20

import "golang.org/x/sys/cpu"

let have_asm = cpu::s390_x.has_vx

const BUF_SIZE = 256

// xorKeyStreamVX is an assembly implementation of XORKeyStream. It must only
// be called when the vector facility is available. Implementation in asm_s390x.s.
//
//x:noescape
extern function xor_key_stream_vx(dst: [byte], src: [byte], key: &[uint32; 8], nonce: &[uint32; 3], counter: &uint32)

function (c: &Cipher).xor_key_stream_blocks(dst: [byte], src: [byte]) {
    if cpu::s390_x.has_vx {
        xor_key_stream_vx(dst, src, &c.key, &c.nonce, &c.counter)
    } else {
        c.xor_key_stream_blocks_generic(dst, src)
    }
}
