// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package tea implements the TEA algorithm, as defined in Needham and
// Wheeler's 1994 technical report, “TEA, a Tiny Encryption Algorithm”. See
// http://www.cix.co.uk/~klockstone/tea.pdf for details.
//
// TEA is a legacy cipher and its short block size makes it vulnerable to
// birthday bound attacks (see https://sweet32.info). It should only be used
// where compatibility with legacy systems, not security, is the goal.
//
// Deprecated: any new system should use AES (from crypto/aes, if necessary in
// an AEAD mode like crypto/cipher.NewGCM) or XChaCha20-Poly1305 (from
// golang.org/x/crypto/chacha20poly1305).

module tea

import crypto.cipher
import encoding.binary
import errors

// BlockSize is the size of a TEA block, in bytes.
export const BLOCK_SIZE = 8
// KeySize is the size of a TEA key, in bytes.
export const KEY_SIZE = 16
// delta is the TEA key schedule constant.
const DELTA = 0x9e3779b9
// numRounds is the standard number of rounds in TEA.
const NUM_ROUNDS = 64

// tea is an instance of the TEA cipher with a particular key.
struct Tea {
    key: [byte; 16],
    rounds: integer,
}

// NewCipher returns an instance of the TEA cipher with the standard number of
// rounds. The key argument must be 16 bytes long.
export function new_cipher(key: [byte]) -> (cipher::Block, Error) {
    return new_cipher_with_rounds(key, NUM_ROUNDS)
}

// NewCipherWithRounds returns an instance of the TEA cipher with a given
// number of rounds, which must be even. The key argument must be 16 bytes
// long.
export function new_cipher_with_rounds(key: [byte], rounds: integer) -> (cipher::Block, Error) {
    if key.length() != 16 {
        return (nil, errors::new("tea: incorrect key size"))
    }
    if (rounds & 1) != 0 {
        return (nil, errors::new("tea: odd number of rounds specified"))
    }
    let c = &Tea { rounds: rounds }
    c.key[..].copy_from(key)
    return (c, nil)
}

// BlockSize returns the TEA block size, which is eight bytes. It is necessary
// to satisfy the Block interface in the package "crypto/cipher".
export function (self_recv: &Tea).block_size() -> integer {
    return BLOCK_SIZE
}

// Encrypt encrypts the 8 byte buffer src using the key in t and stores the
// result in dst. Note that for amounts of data larger than a block, it is not
// safe to just call Encrypt on successive blocks; instead, use an encryption
// mode like CBC (see crypto/cipher/cbc.go).
export function (t: &Tea).encrypt(dst: [byte], src: [byte]) {
    let e = binary::big_endian
    let (mutable v0, mutable v1) = (e.uint32(src), e.uint32(src[4..]))
    let (k0, k1, k2, k3) = (e.uint32(t.key[0..]), e.uint32(t.key[4..]), e.uint32(t.key[8..]), e.uint32(t.key[12..]))
    let mutable sum = (0 as uint32)
    let delta = (DELTA as uint32)
    {
        let mutable i = 0
        while i < (t.rounds / 2) {
            sum += delta
            v0 += ((v1 << 4) + k0) ^ (v1 + sum) ^ ((v1 >> 5) + k1)
            v1 += ((v0 << 4) + k2) ^ (v0 + sum) ^ ((v0 >> 5) + k3)
            i += 1
        }
    }
    e.put_uint32(dst, v0)
    e.put_uint32(dst[4..], v1)
}

// Decrypt decrypts the 8 byte buffer src using the key in t and stores the
// result in dst.
export function (t: &Tea).decrypt(dst: [byte], src: [byte]) {
    let e = binary::big_endian
    let (mutable v0, mutable v1) = (e.uint32(src), e.uint32(src[4..]))
    let (k0, k1, k2, k3) = (e.uint32(t.key[0..]), e.uint32(t.key[4..]), e.uint32(t.key[8..]), e.uint32(t.key[12..]))
    let delta = (DELTA as uint32)
    let mutable sum = delta * ((t.rounds / 2) as uint32)
    {
        let mutable i = 0
        while i < (t.rounds / 2) {
            v1 -= ((v0 << 4) + k2) ^ (v0 + sum) ^ ((v0 >> 5) + k3)
            v0 -= ((v1 << 4) + k0) ^ (v1 + sum) ^ ((v1 >> 5) + k1)
            sum -= delta
            i += 1
        }
    }
    e.put_uint32(dst, v0)
    e.put_uint32(dst[4..], v1)
}
