// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

/*
Package salsa20 implements the Salsa20 stream cipher as specified in https://cr.yp.to/snuffle/spec.pdf.

Salsa20 differs from many other stream ciphers in that it is message orientated
rather than byte orientated. Keystream blocks are not preserved between calls,
therefore each side must encrypt/decrypt data with the same segmentation.

Another aspect of this difference is that part of the counter is exposed as
a nonce in each call. Encrypting two different messages with the same (key,
nonce) pair leads to trivial plaintext recovery. This is analogous to
encrypting two different messages with the same key with a traditional stream
cipher.

This package also implements XSalsa20: a version of Salsa20 with a 24-byte
nonce as specified in https://cr.yp.to/snuffle/xsalsa-20081128.pdf. Simply
passing a 24-byte slice as the nonce triggers XSalsa20.
*/

module salsa20

import "golang.org/x/crypto/internal/alias" as alias_val
import "golang.org/x/crypto/salsa20/salsa"

// XORKeyStream crypts bytes from in to out using the given key and nonce.
// In and out must overlap entirely or not at all. Nonce must
// be either 8 or 24 bytes long.
export function xor_key_stream(out: [byte], in: [byte], nonce_1: [byte], mutable key_1: &[byte; 32]) {
    if out.length() < in.length() {
        panic("salsa20: output smaller than input")
    }
    if alias_val::inexact_overlap(out[..<in.length()], in) {
        panic("salsa20: invalid buffer overlap")
    }
    let sub_nonce: [byte; 16] = ([byte; 16])::zero()
    if nonce_1.length() == 24 {
        let sub_key: [byte; 32] = ([byte; 32])::zero()
        let h_nonce: [byte; 16] = ([byte; 16])::zero()
        h_nonce[..].copy_from(nonce_1[..<16])
        salsa::h_salsa20(&sub_key, &h_nonce, key_1, &salsa::sigma)
        sub_nonce[..].copy_from(nonce_1[16..])
        key_1 = &sub_key
    } else if nonce_1.length() == 8 {
        sub_nonce[..].copy_from(nonce_1[..])
    } else {
        panic("salsa20: nonce must be 8 or 24 bytes")
    }
    salsa::xor_key_stream(out, in, &sub_nonce, key_1)
}
