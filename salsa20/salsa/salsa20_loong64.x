// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build loong64 && !purego && gc

module salsa

import "golang.org/x/sys/cpu"

// xorKeyStreamVX is implemented in salsa20_loong64.s.
//
//x:noescape
extern function xor_key_stream_vx(out: &byte, in: &byte, n: uint64, nonce: &byte, key: &byte)

// XORKeyStream crypts bytes from in to out using the given key and counters.
// In and out must overlap entirely or not at all. Counter
// contains the raw salsa20 counter bytes (both nonce and block counter).
export function xor_key_stream(out: [byte], in: [byte], counter: &[byte; 16], key: &[byte; 32]) {
    if in.length() == 0 {
        return
    }
    _ = out[in.length() - 1]
    if cpu::loong64.has_lsx {
        xor_key_stream_vx(&out[0], &in[0], (in.length() as uint64), &counter[0], &key[0])
    } else {
        generic_xor_key_stream(out, in, counter, key)
    }
}
