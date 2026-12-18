// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package xts implements the XTS cipher mode as specified in IEEE P1619/D16.
//
// XTS mode is typically used for disk encryption, which presents a number of
// novel problems that make more common modes inapplicable. The disk is
// conceptually an array of sectors and we must be able to encrypt and decrypt
// a sector in isolation. However, an attacker must not be able to transpose
// two sectors of plaintext by transposing their ciphertext.
//
// XTS wraps a block cipher with Rogaway's XEX mode in order to build a
// tweakable block cipher. This allows each sector to have a unique tweak and
// effectively create a unique key for each sector.
//
// XTS does not provide any authentication. An attacker can manipulate the
// ciphertext and randomise a block (16 bytes) of the plaintext. This package
// does not implement ciphertext-stealing so sectors must be a multiple of 16
// bytes.
//
// Note that XTS is usually not appropriate for any use besides disk encryption.
// Most users should use an AEAD mode like GCM (from crypto/cipher.NewGCM) instead.
//
// The xts package is [frozen] and is not accepting new features.
//
// [frozen]: https://go.dev/wiki/Frozen

module xts

import crypto.cipher
import encoding.binary
import errors
import sync
import "golang.org/x/crypto/internal/alias" as alias_val

// Cipher contains an expanded key structure. It is safe for concurrent use if
// the underlying block cipher is safe for concurrent use.
export struct Cipher {
    k1: cipher::Block,
    k2: cipher::Block,
}

// blockSize is the block size that the underlying cipher must have. XTS is
// only defined for 16-byte ciphers.
const BLOCK_SIZE = 16

let tweak_pool = sync::Pool { new: function() -> any {
    return new(([byte; BLOCK_SIZE])::zero())
} }

// NewCipher creates a Cipher given a function for creating the underlying
// block cipher (which must have a block size of 16 bytes). The key must be
// twice the length of the underlying cipher's key.
export function new_cipher(cipher_func: ([byte]) -> (cipher::Block, Error), key: [byte]) -> (&Cipher, Error) {
    let mutable c: &Cipher = nil
    _ = c
    let mutable err: Error = nil
    _ = err
    c = &Cipher {}
    {
        (c.k1, err) = cipher_func(key[..<key.length() / 2])
        if err != nil {
            return (c, err)
        }
    }
    (c.k2, err) = cipher_func(key[key.length() / 2..])
    if c.k1.block_size() != BLOCK_SIZE {
        err = errors::new("xts: cipher does not have a block size of 16")
    }
    return (c, err)
}

// Encrypt encrypts a sector of plaintext and puts the result into ciphertext.
// Plaintext and ciphertext must overlap entirely or not at all.
// Sectors must be a multiple of 16 bytes and less than 2²⁴ bytes.
export function (c: &Cipher).encrypt(mutable ciphertext: [byte], mutable plaintext: [byte], sector_num: uint64) {
    if ciphertext.length() < plaintext.length() {
        panic("xts: ciphertext is smaller than plaintext")
    }
    if (plaintext.length() % BLOCK_SIZE) != 0 {
        panic("xts: plaintext is not a multiple of the block size")
    }
    if alias_val::inexact_overlap(ciphertext[..<plaintext.length()], plaintext) {
        panic("xts: invalid buffer overlap")
    }
    let mutable tweak = assert_as<&[byte; BLOCK_SIZE]>(tweak_pool.get())
    for i in 0..<tweak.length() {
        tweak[i] = 0
    }
    binary::little_endian.put_uint64(tweak[..<8], sector_num)
    c.k2.encrypt(tweak[..], tweak[..])
    while plaintext.length() > 0 {
        for j in 0..<tweak.length() {
            ciphertext[j] = plaintext[j] ^ tweak[j]
        }
        c.k1.encrypt(ciphertext, ciphertext)
        for j_1 in 0..<tweak.length() {
            ciphertext[j_1] ^= tweak[j_1]
        }
        plaintext = plaintext[BLOCK_SIZE..]
        ciphertext = ciphertext[BLOCK_SIZE..]
        mul2(tweak)
    }
    tweak_pool.put(tweak)
}

// Decrypt decrypts a sector of ciphertext and puts the result into plaintext.
// Plaintext and ciphertext must overlap entirely or not at all.
// Sectors must be a multiple of 16 bytes and less than 2²⁴ bytes.
export function (c: &Cipher).decrypt(mutable plaintext: [byte], mutable ciphertext: [byte], sector_num: uint64) {
    if plaintext.length() < ciphertext.length() {
        panic("xts: plaintext is smaller than ciphertext")
    }
    if (ciphertext.length() % BLOCK_SIZE) != 0 {
        panic("xts: ciphertext is not a multiple of the block size")
    }
    if alias_val::inexact_overlap(plaintext[..<ciphertext.length()], ciphertext) {
        panic("xts: invalid buffer overlap")
    }
    let mutable tweak = assert_as<&[byte; BLOCK_SIZE]>(tweak_pool.get())
    for i in 0..<tweak.length() {
        tweak[i] = 0
    }
    binary::little_endian.put_uint64(tweak[..<8], sector_num)
    c.k2.encrypt(tweak[..], tweak[..])
    while ciphertext.length() > 0 {
        for j in 0..<tweak.length() {
            plaintext[j] = ciphertext[j] ^ tweak[j]
        }
        c.k1.decrypt(plaintext, plaintext)
        for j_1 in 0..<tweak.length() {
            plaintext[j_1] ^= tweak[j_1]
        }
        plaintext = plaintext[BLOCK_SIZE..]
        ciphertext = ciphertext[BLOCK_SIZE..]
        mul2(tweak)
    }
    tweak_pool.put(tweak)
}

// mul2 multiplies tweak by 2 in GF(2¹²⁸) with an irreducible polynomial of
// x¹²⁸ + x⁷ + x² + x + 1.
function mul2(mutable tweak: &[byte; BLOCK_SIZE]) {
    let mutable carry_in: byte = 0
    for j in 0..<tweak.length() {
        let carry_out = tweak[j] >> 7
        tweak[j] = (tweak[j] << 1) + carry_in
        carry_in = carry_out
    }
    if carry_in != 0 {
        tweak[0] ^= (1 << 7) | (1 << 2) | (1 << 1) | 1
    }
}
