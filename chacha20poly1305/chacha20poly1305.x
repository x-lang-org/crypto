// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package chacha20poly1305 implements the ChaCha20-Poly1305 AEAD and its
// extended nonce variant XChaCha20-Poly1305, as specified in RFC 8439 and
// draft-irtf-cfrg-xchacha-01.

module chacha20poly1305

import crypto.cipher
import errors

// KeySize is the size of the key used by this AEAD, in bytes.
export const KEY_SIZE = 32
// NonceSize is the size of the nonce used with the standard variant of this
// AEAD, in bytes.
//
// Note that this is too short to be safely generated at random if the same
// key is reused more than 2³² times.
export const NONCE_SIZE = 12
// NonceSizeX is the size of the nonce used with the XChaCha20-Poly1305
// variant of this AEAD, in bytes.
export const NONCE_SIZE_X = 24
// Overhead is the size of the Poly1305 authentication tag, and the
// difference between a ciphertext length and its plaintext.
export const OVERHEAD = 16

struct Chacha20poly1305 {
    key: [byte; KEY_SIZE],
}

// New returns a ChaCha20-Poly1305 AEAD that uses the given 256-bit key.
export function new(key: [byte]) -> (cipher::AEAD, Error) {
    if fips140_enforced() {
        return (nil, errors::new("chacha20poly1305: use of ChaCha20Poly1305 is not allowed in FIPS 140-only mode"))
    }
    if key.length() != KEY_SIZE {
        return (nil, errors::new("chacha20poly1305: bad key length"))
    }
    let ret = &Chacha20poly1305 {}
    ret.key[..].copy_from(key)
    return (ret, nil)
}

export function (c: &Chacha20poly1305).nonce_size() -> integer {
    return NONCE_SIZE
}

export function (c: &Chacha20poly1305).overhead() -> integer {
    return OVERHEAD
}

export function (c: &Chacha20poly1305).seal(dst: [byte], nonce: [byte], plaintext: [byte], additional_data: [byte]) -> [byte] {
    if nonce.length() != NONCE_SIZE {
        panic("chacha20poly1305: bad nonce length passed to Seal")
    }
    if (plaintext.length() as uint64) > ((1 << 38) - 64) {
        panic("chacha20poly1305: plaintext too large")
    }
    return c.seal_1(dst, nonce, plaintext, additional_data)
}

let err_open = errors::new("chacha20poly1305: message authentication failed")

export function (c: &Chacha20poly1305).open(dst: [byte], nonce: [byte], ciphertext: [byte], additional_data: [byte]) -> ([byte], Error) {
    if nonce.length() != NONCE_SIZE {
        panic("chacha20poly1305: bad nonce length passed to Open")
    }
    if ciphertext.length() < 16 {
        return (nil, err_open)
    }
    if (ciphertext.length() as uint64) > ((1 << 38) - 48) {
        panic("chacha20poly1305: ciphertext too large")
    }
    return c.open_1(dst, nonce, ciphertext, additional_data)
}

// sliceForAppend takes a slice and a requested number of bytes. It returns a
// slice with the contents of the given slice followed by that many bytes and a
// second slice that aliases into it and contains only the extra bytes. If the
// original slice has sufficient capacity then no allocation is performed.
function slice_for_append(in: [byte], n: integer) -> ([byte], [byte]) {
    let mutable head: [byte] = nil
    _ = head
    let mutable tail: [byte] = nil
    _ = tail
    {
        let total = in.length() + n
        if in.capacity() >= total {
            head = in[..<total]
        } else {
            head = ([byte])::with_length(total)
            head.copy_from(in)
        }
    }
    tail = head[in.length()..]
    return (head, tail)
}
