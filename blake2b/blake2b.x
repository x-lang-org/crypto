// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package blake2b implements the BLAKE2b hash algorithm defined by RFC 7693
// and the extendable output function (XOF) BLAKE2Xb.
//
// BLAKE2b is optimized for 64-bit platforms—including NEON-enabled ARMs—and
// produces digests of any size between 1 and 64 bytes.
// For a detailed specification of BLAKE2b see https://blake2.net/blake2.pdf
// and for BLAKE2Xb see https://blake2.net/blake2x.pdf
//
// If you aren't sure which function you need, use BLAKE2b (Sum512 or New512).
// If you need a secret-key MAC (message authentication code), use the New512
// function with a non-nil key.
//
// BLAKE2X is a construction to compute hash values larger than 64 bytes. It
// can produce hash values between 0 and 4 GiB.

module blake2b

import encoding.binary
import errors
import hash

// The blocksize of BLAKE2b in bytes.
export const BLOCK_SIZE = 128
// The hash size of BLAKE2b-512 in bytes.
export const SIZE = 64
// The hash size of BLAKE2b-384 in bytes.
export const SIZE384 = 48
// The hash size of BLAKE2b-256 in bytes.
export const SIZE256 = 32

let mutable use_avx2: boolean
let mutable use_avx: boolean
let mutable use_sse4: boolean

let err_key_size = errors::new("blake2b: invalid key size")
let err_hash_size = errors::new("blake2b: invalid hash size")

let iv = ([uint64; 8]) { 0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179 }

// Sum512 returns the BLAKE2b-512 checksum of the data.
export function sum512(data: [byte]) -> [byte; SIZE] {
    let sum: [byte; SIZE] = ([byte; SIZE])::zero()
    check_sum(&sum, SIZE, data)
    return sum
}

// Sum384 returns the BLAKE2b-384 checksum of the data.
export function sum384(data: [byte]) -> [byte; SIZE384] {
    let sum: [byte; SIZE] = ([byte; SIZE])::zero()
    let sum384_1: [byte; SIZE384] = ([byte; SIZE384])::zero()
    check_sum(&sum, SIZE384, data)
    sum384_1[..].copy_from(sum[..<SIZE384])
    return sum384_1
}

// Sum256 returns the BLAKE2b-256 checksum of the data.
export function sum256(data: [byte]) -> [byte; SIZE256] {
    let sum: [byte; SIZE] = ([byte; SIZE])::zero()
    let sum256_1: [byte; SIZE256] = ([byte; SIZE256])::zero()
    check_sum(&sum, SIZE256, data)
    sum256_1[..].copy_from(sum[..<SIZE256])
    return sum256_1
}

// New512 returns a new hash.Hash computing the BLAKE2b-512 checksum. A non-nil
// key turns the hash into a MAC. The key must be between zero and 64 bytes long.
export function new512(key: [byte]) -> (hash::Hash, Error) {
    return new_digest(SIZE, key)
}

// New384 returns a new hash.Hash computing the BLAKE2b-384 checksum. A non-nil
// key turns the hash into a MAC. The key must be between zero and 64 bytes long.
export function new384(key: [byte]) -> (hash::Hash, Error) {
    return new_digest(SIZE384, key)
}

// New256 returns a new hash.Hash computing the BLAKE2b-256 checksum. A non-nil
// key turns the hash into a MAC. The key must be between zero and 64 bytes long.
export function new256(key: [byte]) -> (hash::Hash, Error) {
    return new_digest(SIZE256, key)
}

// New returns a new hash.Hash computing the BLAKE2b checksum with a custom length.
// A non-nil key turns the hash into a MAC. The key must be between zero and 64 bytes long.
// The hash size can be a value between 1 and 64 but it is highly recommended to use
// values equal or greater than:
// - 32 if BLAKE2b is used as a hash function (The key is zero bytes long).
// - 16 if BLAKE2b is used as a MAC function (The key is at least 16 bytes long).
// When the key is nil, the returned hash.Hash implements BinaryMarshaler
// and BinaryUnmarshaler for state (de)serialization as documented by hash.Hash.
export function new(size: integer, key: [byte]) -> (hash::Hash, Error) {
    return new_digest(size, key)
}

function new_digest(hash_size: integer, key: [byte]) -> (&Digest, Error) {
    if (hash_size < 1) or (hash_size > SIZE) {
        return (nil, err_hash_size)
    }
    if key.length() > SIZE {
        return (nil, err_key_size)
    }
    let d = &Digest { size_field: hash_size, key_len: key.length() }
    d.key[..].copy_from(key)
    d.reset()
    return (d, nil)
}

function check_sum(sum: &[byte; SIZE], hash_size: integer, mutable data: [byte]) {
    let mutable h = iv
    h[0] ^= (hash_size as uint64) | (1 << 16) | (1 << 24)
    let mutable c: [uint64; 2] = ([uint64; 2])::zero()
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
    let remaining = ((BLOCK_SIZE - offset) as uint64)
    if c[0] < remaining {
        c[1] -= 1
    }
    c[0] -= remaining
    hash_blocks(&h, &c, 0xFFFFFFFFFFFFFFFF, block[..])
    for (i, v) in h[..<(hash_size + 7) / 8] {
        binary::little_endian.put_uint64(sum[8 * i..], v)
    }
}

struct Digest {
    h: [uint64; 8],
    c: [uint64; 2],
    size_field: integer,
    block: [byte; BLOCK_SIZE],
    offset: integer,
    key: [byte; BLOCK_SIZE],
    key_len: integer,
}

const MAGIC = "b2b"
const MARSHALED_SIZE = MAGIC.length() + (8 * 8) + (2 * 8) + 1 + BLOCK_SIZE + 1

export function (d: &Digest).marshal_binary() -> ([byte], Error) {
    if d.key_len != 0 {
        return (nil, errors::new("crypto/blake2b: cannot marshal MACs"))
    }
    let mutable b = ([byte])::with_capacity(MARSHALED_SIZE)
    b = b.extend(MAGIC)
    {
        let mutable i = 0
        while i < 8 {
            b = append_uint64(b, d.h[i])
            i += 1
        }
    }
    b = append_uint64(b, d.c[0])
    b = append_uint64(b, d.c[1])
    b = b.appending((d.size_field as byte))
    b = b.extend(d.block[..])
    b = b.appending((d.offset as byte))
    return (b, nil)
}

export function (mutable d: &Digest).unmarshal_binary(mutable b: [byte]) -> Error {
    if (b.length() < MAGIC.length()) or ((b[..<MAGIC.length()] as string) != MAGIC) {
        return errors::new("crypto/blake2b: invalid hash state identifier")
    }
    if b.length() != MARSHALED_SIZE {
        return errors::new("crypto/blake2b: invalid hash state size")
    }
    b = b[MAGIC.length()..]
    {
        let mutable i = 0
        while i < 8 {
            (b, d.h[i]) = consume_uint64(b)
            i += 1
        }
    }
    (b, d.c[0]) = consume_uint64(b)
    (b, d.c[1]) = consume_uint64(b)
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
    d.h[0] ^= (d.size_field as uint64) | ((d.key_len as uint64) << 8) | (1 << 16) | (1 << 24)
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
    if p.length() > 0 {
        d.offset += d.block[..].copy_from(p)
    }
    return (n, nil)
}

export function (d: &Digest).sum(sum: [byte]) -> [byte] {
    let hash_1: [byte; SIZE] = ([byte; SIZE])::zero()
    d.finalize(&hash_1)
    return sum.extend(hash_1[..<d.size_field])
}

function (d: &Digest).finalize(hash_1: &[byte; SIZE]) {
    let block: [byte; BLOCK_SIZE] = ([byte; BLOCK_SIZE])::zero()
    block[..].copy_from(d.block[..<d.offset])
    let remaining = ((BLOCK_SIZE - d.offset) as uint64)
    let mutable c = d.c
    if c[0] < remaining {
        c[1] -= 1
    }
    c[0] -= remaining
    let h = d.h
    hash_blocks(&h, &c, 0xFFFFFFFFFFFFFFFF, block[..])
    for (i, v) in h {
        binary::little_endian.put_uint64(hash_1[8 * i..], v)
    }
}

function append_uint64(b: [byte], x: uint64) -> [byte] {
    let a: [byte; 8] = ([byte; 8])::zero()
    binary::big_endian.put_uint64(a[..], x)
    return b.extend(a[..])
}

function append_uint32(b: [byte], x: uint32) -> [byte] {
    let a: [byte; 4] = ([byte; 4])::zero()
    binary::big_endian.put_uint32(a[..], x)
    return b.extend(a[..])
}

function consume_uint64(b: [byte]) -> ([byte], uint64) {
    let x = binary::big_endian.uint64(b)
    return (b[8..], x)
}

function consume_uint32(b: [byte]) -> ([byte], uint32) {
    let x = binary::big_endian.uint32(b)
    return (b[4..], x)
}
