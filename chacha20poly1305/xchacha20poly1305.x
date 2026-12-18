// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module chacha20poly1305

import crypto.cipher
import errors
import "golang.org/x/crypto/chacha20"

struct Xchacha20poly1305 {
    key: [byte; KEY_SIZE],
}

// NewX returns a XChaCha20-Poly1305 AEAD that uses the given 256-bit key.
//
// XChaCha20-Poly1305 is a ChaCha20-Poly1305 variant that takes a longer nonce,
// suitable to be generated randomly without risk of collisions. It should be
// preferred when nonce uniqueness cannot be trivially ensured, or whenever
// nonces are randomly generated.
export function new_x(key: [byte]) -> (cipher::AEAD, Error) {
    if fips140_enforced() {
        return (nil, errors::new("chacha20poly1305: use of ChaCha20Poly1305 is not allowed in FIPS 140-only mode"))
    }
    if key.length() != KEY_SIZE {
        return (nil, errors::new("chacha20poly1305: bad key length"))
    }
    let ret = &Xchacha20poly1305 {}
    ret.key[..].copy_from(key)
    return (ret, nil)
}

export function (self_recv: &Xchacha20poly1305).nonce_size() -> integer {
    return NONCE_SIZE_X
}

export function (self_recv: &Xchacha20poly1305).overhead() -> integer {
    return OVERHEAD
}

export function (x: &Xchacha20poly1305).seal(dst: [byte], nonce: [byte], plaintext: [byte], additional_data: [byte]) -> [byte] {
    if nonce.length() != NONCE_SIZE_X {
        panic("chacha20poly1305: bad nonce length passed to Seal")
    }
    if (plaintext.length() as uint64) > ((1 << 38) - 64) {
        panic("chacha20poly1305: plaintext too large")
    }
    let c = &Chacha20poly1305 {}
    let (h_key, _) = chacha20::h_cha_cha20(x.key[..], nonce[0..<16])
    c.key[..].copy_from(h_key)
    let c_nonce = ([byte])::with_length(NONCE_SIZE)
    c_nonce[4..<12].copy_from(nonce[16..<24])
    return c.seal_1(dst, c_nonce[..], plaintext, additional_data)
}

export function (x: &Xchacha20poly1305).open(dst: [byte], nonce: [byte], ciphertext: [byte], additional_data: [byte]) -> ([byte], Error) {
    if nonce.length() != NONCE_SIZE_X {
        panic("chacha20poly1305: bad nonce length passed to Open")
    }
    if ciphertext.length() < 16 {
        return (nil, err_open)
    }
    if (ciphertext.length() as uint64) > ((1 << 38) - 48) {
        panic("chacha20poly1305: ciphertext too large")
    }
    let c = &Chacha20poly1305 {}
    let (h_key, _) = chacha20::h_cha_cha20(x.key[..], nonce[0..<16])
    c.key[..].copy_from(h_key)
    let c_nonce = ([byte])::with_length(NONCE_SIZE)
    c_nonce[4..<12].copy_from(nonce[16..<24])
    return c.open_1(dst, c_nonce[..], ciphertext, additional_data)
}
