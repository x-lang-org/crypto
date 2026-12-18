// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build gc && !purego

module chacha20poly1305

import encoding.binary
import "golang.org/x/crypto/internal/alias" as alias_val
import "golang.org/x/sys/cpu"

//x:noescape
extern function chacha20_poly1305_open(dst: [byte], key: [uint32], src: [byte], ad: [byte]) -> boolean

//x:noescape
extern function chacha20_poly1305_seal(dst: [byte], key: [uint32], src: [byte], ad: [byte])

let use_avx2 = cpu::x86.has_ssse3 and cpu::x86.has_avx2 and cpu::x86.has_bmi2

// setupState writes a ChaCha20 input matrix to state. See
// https://tools.ietf.org/html/rfc7539#section-2.3.
function setup_state(mutable state: &[uint32; 16], key: &[byte; 32], nonce: [byte]) {
    state[0] = 0x61707865
    state[1] = 0x3320646e
    state[2] = 0x79622d32
    state[3] = 0x6b206574
    state[4] = binary::little_endian.uint32(key[0..<4])
    state[5] = binary::little_endian.uint32(key[4..<8])
    state[6] = binary::little_endian.uint32(key[8..<12])
    state[7] = binary::little_endian.uint32(key[12..<16])
    state[8] = binary::little_endian.uint32(key[16..<20])
    state[9] = binary::little_endian.uint32(key[20..<24])
    state[10] = binary::little_endian.uint32(key[24..<28])
    state[11] = binary::little_endian.uint32(key[28..<32])
    state[12] = 0
    state[13] = binary::little_endian.uint32(nonce[0..<4])
    state[14] = binary::little_endian.uint32(nonce[4..<8])
    state[15] = binary::little_endian.uint32(nonce[8..<12])
}

function (c: &Chacha20poly1305).seal_1(dst: [byte], nonce: [byte], plaintext: [byte], additional_data: [byte]) -> [byte] {
    if not use_avx2 {
        return c.seal_generic(dst, nonce, plaintext, additional_data)
    }
    let state: [uint32; 16] = ([uint32; 16])::zero()
    setup_state(&state, &c.key, nonce)
    let (ret, out) = slice_for_append(dst, plaintext.length() + 16)
    if alias_val::inexact_overlap(out, plaintext) {
        panic("chacha20poly1305: invalid buffer overlap of output and input")
    }
    if alias_val::any_overlap(out, additional_data) {
        panic("chacha20poly1305: invalid buffer overlap of output and additional data")
    }
    chacha20_poly1305_seal(out[..], state[..], plaintext, additional_data)
    return ret
}

function (c: &Chacha20poly1305).open_1(dst: [byte], nonce: [byte], mutable ciphertext: [byte], additional_data: [byte]) -> ([byte], Error) {
    if not use_avx2 {
        return c.open_generic(dst, nonce, ciphertext, additional_data)
    }
    let state: [uint32; 16] = ([uint32; 16])::zero()
    setup_state(&state, &c.key, nonce)
    ciphertext = ciphertext[..<ciphertext.length() - 16]
    let (ret, mutable out) = slice_for_append(dst, ciphertext.length())
    if alias_val::inexact_overlap(out, ciphertext) {
        panic("chacha20poly1305: invalid buffer overlap of output and input")
    }
    if alias_val::any_overlap(out, additional_data) {
        panic("chacha20poly1305: invalid buffer overlap of output and additional data")
    }
    if not chacha20_poly1305_open(out, state[..], ciphertext, additional_data) {
        for i in 0..<out.length() {
            out[i] = 0
        }
        return (nil, err_open)
    }
    return (ret, nil)
}
