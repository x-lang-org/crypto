// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package blake2s implements the BLAKE2s hash algorithm defined by RFC 7693
// and the extendable output function (XOF) BLAKE2Xs.
//
// BLAKE2s is optimized for 8- to 32-bit platforms and produces digests of any
// size between 1 and 32 bytes.
// For a detailed specification of BLAKE2s see https://blake2.net/blake2.pdf
// and for BLAKE2Xs see https://blake2.net/blake2x.pdf
//
// If you aren't sure which function you need, use BLAKE2s (Sum256 or New256).
// If you need a secret-key MAC (message authentication code), use the New256
// function with a non-nil key.
//
// BLAKE2X is a construction to compute hash values larger than 32 bytes. It
// can produce hash values between 0 and 65535 bytes.

module blake2s

import crypto
import encoding.binary
import errors
import hash

// The blocksize of BLAKE2s in bytes.
export const BLOCK_SIZE = 64
// The hash size of BLAKE2s-256 in bytes.
export const SIZE = 32
// The hash size of BLAKE2s-128 in bytes.
export const SIZE128 = 16

let err_key_size = errors::new("blake2s: invalid key size")

let iv = ([uint32; 8]) { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 }

// Sum256 returns the BLAKE2s-256 checksum of the data.
export function sum256(data: [byte]) -> [byte; SIZE] {
    let sum: [byte; SIZE] = ([byte; SIZE])::zero()
    check_sum(&sum, SIZE, data)
    return sum
}

// New256 returns a new hash.Hash computing the BLAKE2s-256 checksum. A non-nil
// key turns the hash into a MAC. The key must between zero and 32 bytes long.
// When the key is nil, the returned hash.Hash implements BinaryMarshaler
// and BinaryUnmarshaler for state (de)serialization as documented by hash.Hash.
export function new256(key: [byte]) -> (hash::Hash, Error) {
    return new_digest(SIZE, key)
}

function init() {
    crypto::register_hash(crypto::BLAKE2S_256, function() -> hash::Hash {
        let (h, _) = new256(nil)
        return h
    })
}

// New128 returns a new hash.Hash computing the BLAKE2s-128 checksum given a
// non-empty key. Note that a 128-bit digest is too small to be secure as a
// cryptographic hash and should only be used as a MAC, thus the key argument
// is not optional.
export function new128(key: [byte]) -> (hash::Hash, Error) {
    if key.length() == 0 {
        return (nil, errors::new("blake2s: a key is required for a 128-bit hash"))
    }
    return new_digest(SIZE128, key)
}

function new_digest(hash_size: integer, key: [byte]) -> (&Digest, Error) {
    if key.length() > SIZE {
        return (nil, err_key_size)
    }
    let d = &Digest { size_field: hash_size, key_len: key.length() }
    d.key[..].copy_from(key)
    d.reset()
    return (d, nil)
}

function check_sum(sum: &[byte; SIZE], hash_size: integer, mutable data: [byte]) {
    let mutable h: [uint32; 8] = ([uint32; 8])::zero()
    let mutable c: [uint32; 2] = ([uint32; 2])::zero()
    h = iv
    h[0] ^= (hash_size as uint32) | (1 << 16) | (1 << 24)
    {
        let length = data.length()
        if length > BLOCK_SIZE {
            let mutable n = length & ~((BLOCK_SIZE - 1) as integer)
            if length == n {
                n -= BLOCK_SIZE
            }
            hash_blocks(&h, &c, 0, data[..<n])
            data = data[n..]
        }
    }
    let block: [byte; BLOCK_SIZE] = ([byte; BLOCK_SIZE])::zero()
    let offset = block[..].copy_from(data)
    let remaining = ((BLOCK_SIZE - offset) as uint32)
    if c[0] < remaining {
        c[1] -= 1
    }
    c[0] -= remaining
    hash_blocks(&h, &c, 0xFFFFFFFF, block[..])
    for (i, v) in h {
        binary::little_endian.put_uint32(sum[4 * i..], v)
    }
}

struct Digest {
    h: [uint32; 8],
    c: [uint32; 2],
    size_field: integer,
    block: [byte; BLOCK_SIZE],
    offset: integer,
    key: [byte; BLOCK_SIZE],
    key_len: integer,
}

const MAGIC = "b2s"
const MARSHALED_SIZE = MAGIC.length() + (8 * 4) + (2 * 4) + 1 + BLOCK_SIZE + 1

export function (d: &Digest).marshal_binary() -> ([byte], Error) {
    if d.key_len != 0 {
        return (nil, errors::new("crypto/blake2s: cannot marshal MACs"))
    }
    let mutable b = ([byte])::with_capacity(MARSHALED_SIZE)
    b = b.extend(MAGIC)
    {
        let mutable i = 0
        while i < 8 {
            b = append_uint32(b, d.h[i])
            i += 1
        }
    }
    b = append_uint32(b, d.c[0])
    b = append_uint32(b, d.c[1])
    b = b.appending((d.size_field as byte))
    b = b.extend(d.block[..])
    b = b.appending((d.offset as byte))
    return (b, nil)
}

export function (mutable d: &Digest).unmarshal_binary(mutable b: [byte]) -> Error {
    if (b.length() < MAGIC.length()) or ((b[..<MAGIC.length()] as string) != MAGIC) {
        return errors::new("crypto/blake2s: invalid hash state identifier")
    }
    if b.length() != MARSHALED_SIZE {
        return errors::new("crypto/blake2s: invalid hash state size")
    }
    b = b[MAGIC.length()..]
    {
        let mutable i = 0
        while i < 8 {
            (b, d.h[i]) = consume_uint32(b)
            i += 1
        }
    }
    (b, d.c[0]) = consume_uint32(b)
    (b, d.c[1]) = consume_uint32(b)
    d.size_field = (b[0] as integer)
    b = b[1..]
    d.block[..].copy_from(b[..<BLOCK_SIZE])
    b = b[BLOCK_SIZE..]
    d.offset = (b[0] as integer)
    return nil
}

export function (d: &Digest).block_size() -> integer {
    return BLOCK_SIZE
}

export function (d: &Digest).size() -> integer {
    return d.size_field
}

export function (mutable d: &Digest).reset() {
    d.h = iv
    d.h[0] ^= (d.size_field as uint32) | ((d.key_len as uint32) << 8) | (1 << 16) | (1 << 24)
    (d.offset, d.c[0], d.c[1]) = (0, 0, 0)
    if d.key_len > 0 {
        d.block = d.key
        d.offset = BLOCK_SIZE
    }
}

export function (mutable d: &Digest).write(mutable p: [byte]) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    n = p.length()
    if d.offset > 0 {
        let remaining = BLOCK_SIZE - d.offset
        if n <= remaining {
            d.offset += d.block[d.offset..].copy_from(p)
            return (n, nil)
        }
        d.block[d.offset..].copy_from(p[..<remaining])
        hash_blocks(&d.h, &d.c, 0, d.block[..])
        d.offset = 0
        p = p[remaining..]
    }
    {
        let length = p.length()
        if length > BLOCK_SIZE {
            let mutable nn = length & ~((BLOCK_SIZE - 1) as integer)
            if length == nn {
                nn -= BLOCK_SIZE
            }
            hash_blocks(&d.h, &d.c, 0, p[..<nn])
            p = p[nn..]
        }
    }
    d.offset += d.block[..].copy_from(p)
    return (n, nil)
}

export function (d: &Digest).sum(sum: [byte]) -> [byte] {
    let hash_1: [byte; SIZE] = ([byte; SIZE])::zero()
    d.finalize(&hash_1)
    return sum.extend(hash_1[..<d.size_field])
}

function (d: &Digest).finalize(hash_1: &[byte; SIZE]) {
    let block: [byte; BLOCK_SIZE] = ([byte; BLOCK_SIZE])::zero()
    let h = d.h
    let mutable c = d.c
    block[..].copy_from(d.block[..<d.offset])
    let remaining = ((BLOCK_SIZE - d.offset) as uint32)
    if c[0] < remaining {
        c[1] -= 1
    }
    c[0] -= remaining
    hash_blocks(&h, &c, 0xFFFFFFFF, block[..])
    for (i, v) in h {
        binary::little_endian.put_uint32(hash_1[4 * i..], v)
    }
}

function append_uint32(b: [byte], x: uint32) -> [byte] {
    let a: [byte; 4] = ([byte; 4])::zero()
    binary::big_endian.put_uint32(a[..], x)
    return b.extend(a[..])
}

function consume_uint32(b: [byte]) -> ([byte], uint32) {
    let x = binary::big_endian.uint32(b)
    return (b[4..], x)
}
