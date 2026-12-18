// Copyright 2010 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package blowfish implements Bruce Schneier's Blowfish encryption algorithm.
//
// Blowfish is a legacy cipher and its short block size makes it vulnerable to
// birthday bound attacks (see https://sweet32.info). It should only be used
// where compatibility with legacy systems, not security, is the goal.
//
// Deprecated: any new system should use AES (from crypto/aes, if necessary in
// an AEAD mode like crypto/cipher.NewGCM) or XChaCha20-Poly1305 (from
// golang.org/x/crypto/chacha20poly1305).

module blowfish

import strconv

// The Blowfish block size in bytes.
export const BLOCK_SIZE = 8

// A Cipher is an instance of Blowfish encryption using a particular key.
export struct Cipher {
    p: [uint32; 18],
    s0: [uint32; 256],
    s1: [uint32; 256],
    s2: [uint32; 256],
    s3: [uint32; 256],
}

export type KeySizeError = integer

export function (k: KeySizeError).error() -> string {
    return "crypto/blowfish: invalid key size " + strconv::itoa((k as integer))
}

// NewCipher creates and returns a Cipher.
// The key argument should be the Blowfish key, from 1 to 56 bytes.
export function new_cipher(key: [byte]) -> (&Cipher, Error) {
    let result: Cipher = Cipher {}
    {
        let k = key.length()
        if (k < 1) or (k > 56) {
            return (nil, (k as KeySizeError))
        }
    }
    init_cipher(&result)
    expand_key(key, &result)
    return (&result, nil)
}

// NewSaltedCipher creates a returns a Cipher that folds a salt into its key
// schedule. For most purposes, NewCipher, instead of NewSaltedCipher, is
// sufficient and desirable. For bcrypt compatibility, the key can be over 56
// bytes.
export function new_salted_cipher(key: [byte], salt: [byte]) -> (&Cipher, Error) {
    if salt.length() == 0 {
        return new_cipher(key)
    }
    let result: Cipher = Cipher {}
    {
        let k = key.length()
        if k < 1 {
            return (nil, (k as KeySizeError))
        }
    }
    init_cipher(&result)
    expand_key_with_salt(key, salt, &result)
    return (&result, nil)
}

// BlockSize returns the Blowfish block size, 8 bytes.
// It is necessary to satisfy the Block interface in the
// package "crypto/cipher".
export function (c: &Cipher).block_size() -> integer {
    return BLOCK_SIZE
}

// Encrypt encrypts the 8-byte buffer src using the key k
// and stores the result in dst.
// Note that for amounts of data larger than a block,
// it is not safe to just call Encrypt on successive blocks;
// instead, use an encryption mode like CBC (see crypto/cipher/cbc.go).
export function (c: &Cipher).encrypt(mutable dst: [byte], src: [byte]) {
    let mutable l = ((src[0] as uint32) << 24) | ((src[1] as uint32) << 16) | ((src[2] as uint32) << 8) | (src[3] as uint32)
    let mutable r = ((src[4] as uint32) << 24) | ((src[5] as uint32) << 16) | ((src[6] as uint32) << 8) | (src[7] as uint32)
    (l, r) = encrypt_block(l, r, c)
    (dst[0], dst[1], dst[2], dst[3]) = (((l >> 24) as byte), ((l >> 16) as byte), ((l >> 8) as byte), (l as byte))
    (dst[4], dst[5], dst[6], dst[7]) = (((r >> 24) as byte), ((r >> 16) as byte), ((r >> 8) as byte), (r as byte))
}

// Decrypt decrypts the 8-byte buffer src using the key k
// and stores the result in dst.
export function (c: &Cipher).decrypt(mutable dst: [byte], src: [byte]) {
    let mutable l = ((src[0] as uint32) << 24) | ((src[1] as uint32) << 16) | ((src[2] as uint32) << 8) | (src[3] as uint32)
    let mutable r = ((src[4] as uint32) << 24) | ((src[5] as uint32) << 16) | ((src[6] as uint32) << 8) | (src[7] as uint32)
    (l, r) = decrypt_block(l, r, c)
    (dst[0], dst[1], dst[2], dst[3]) = (((l >> 24) as byte), ((l >> 16) as byte), ((l >> 8) as byte), (l as byte))
    (dst[4], dst[5], dst[6], dst[7]) = (((r >> 24) as byte), ((r >> 16) as byte), ((r >> 8) as byte), (r as byte))
}

function init_cipher(c: &Cipher) {
    c.p[0..].copy_from(p[0..])
    c.s0[0..].copy_from(s0[0..])
    c.s1[0..].copy_from(s1[0..])
    c.s2[0..].copy_from(s2[0..])
    c.s3[0..].copy_from(s3[0..])
}
