// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package xtea implements XTEA encryption, as defined in Needham and Wheeler's
// 1997 technical report, "Tea extensions."
//
// XTEA is a legacy cipher and its short block size makes it vulnerable to
// birthday bound attacks (see https://sweet32.info). It should only be used
// where compatibility with legacy systems, not security, is the goal.
//
// Deprecated: any new system should use AES (from crypto/aes, if necessary in
// an AEAD mode like crypto/cipher.NewGCM) or XChaCha20-Poly1305 (from
// golang.org/x/crypto/chacha20poly1305).

module xtea

import strconv

// The XTEA block size in bytes.
export const BLOCK_SIZE = 8

// A Cipher is an instance of an XTEA cipher using a particular key.
export struct Cipher {
    table: [uint32; 64],
}

export type KeySizeError = integer

export function (k: KeySizeError).error() -> string {
    return "crypto/xtea: invalid key size " + strconv::itoa((k as integer))
}

// NewCipher creates and returns a new Cipher.
// The key argument should be the XTEA key.
// XTEA only supports 128 bit (16 byte) keys.
export function new_cipher(key: [byte]) -> (&Cipher, Error) {
    let k = key.length()
    when k is {
        _ => {
            return (nil, (k as KeySizeError))
        }
        16 => {
            break
        }
    }
    let c = &Cipher {}
    init_cipher(c, key)
    return (c, nil)
}

// BlockSize returns the XTEA block size, 8 bytes.
// It is necessary to satisfy the Block interface in the
// package "crypto/cipher".
export function (c: &Cipher).block_size() -> integer {
    return BLOCK_SIZE
}

// Encrypt encrypts the 8 byte buffer src using the key and stores the result in dst.
// Note that for amounts of data larger than a block,
// it is not safe to just call Encrypt on successive blocks;
// instead, use an encryption mode like CBC (see crypto/cipher/cbc.go).
export function (c: &Cipher).encrypt(dst: [byte], src: [byte]) {
    encrypt_block(c, dst, src)
}

// Decrypt decrypts the 8 byte buffer src using the key and stores the result in dst.
export function (c: &Cipher).decrypt(dst: [byte], src: [byte]) {
    decrypt_block(c, dst, src)
}

// initCipher initializes the cipher context by creating a look up table
// of precalculated values that are based on the key.
function init_cipher(mutable c: &Cipher, key: [byte]) {
    let mutable k: [uint32; 4] = ([uint32; 4])::zero()
    {
        let mutable i = 0
        while i < k.length() {
            let j = i << 2
            k[i] = ((key[j + 0] as uint32) << 24) | ((key[j + 1] as uint32) << 16) | ((key[j + 2] as uint32) << 8) | (key[j + 3] as uint32)
            i += 1
        }
    }
    const DELTA = 0x9E3779B9
    let mutable sum: uint32 = 0
    {
        let mutable i_1 = 0
        while i_1 < NUM_ROUNDS {
            c.table[i_1] = sum + k[sum & 3]
            i_1 += 1
            sum += DELTA
            c.table[i_1] = sum + k[(sum >> 11) & 3]
            i_1 += 1
        }
    }
}
