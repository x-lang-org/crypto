// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package scrypt implements the scrypt key derivation function as defined in
// Colin Percival's paper "Stronger Key Derivation via Sequential Memory-Hard
// Functions" (https://www.tarsnap.com/scrypt/scrypt.pdf).

module scrypt

import crypto.sha256
import encoding.binary
import errors
import math.bits
import "golang.org/x/crypto/pbkdf2"

const MAX_INT = ((~(0 as uint) >> 1) as integer)

// blockCopy copies n numbers from src into dst.
function block_copy(dst: [uint32], src: [uint32], n: integer) {
    dst.copy_from(src[..<n])
}

// blockXOR XORs numbers from dst with n numbers from src.
function block_xor(mutable dst: [uint32], src: [uint32], n: integer) {
    for (i, v) in src[..<n] {
        dst[i] ^= v
    }
}

// salsaXOR applies Salsa20/8 to the XOR of 16 numbers from tmp and in,
// and puts the result into both tmp and out.
function salsa_xor(mutable tmp: &[uint32; 16], in: [uint32], mutable out: [uint32]) {
    let w0 = tmp[0] ^ in[0]
    let w1 = tmp[1] ^ in[1]
    let w2 = tmp[2] ^ in[2]
    let w3 = tmp[3] ^ in[3]
    let w4 = tmp[4] ^ in[4]
    let w5 = tmp[5] ^ in[5]
    let w6 = tmp[6] ^ in[6]
    let w7 = tmp[7] ^ in[7]
    let w8 = tmp[8] ^ in[8]
    let w9 = tmp[9] ^ in[9]
    let w10 = tmp[10] ^ in[10]
    let w11 = tmp[11] ^ in[11]
    let w12 = tmp[12] ^ in[12]
    let w13 = tmp[13] ^ in[13]
    let w14 = tmp[14] ^ in[14]
    let w15 = tmp[15] ^ in[15]
    let (mutable x0, mutable x1, mutable x2, mutable x3, mutable x4, mutable x5, mutable x6, mutable x7, mutable x8) = (w0, w1, w2, w3, w4, w5, w6, w7, w8)
    let (mutable x9, mutable x10, mutable x11, mutable x12, mutable x13, mutable x14, mutable x15) = (w9, w10, w11, w12, w13, w14, w15)
    {
        let mutable i = 0
        while i < 8 {
            x4 ^= bits::rotate_left32(x0 + x12, 7)
            x8 ^= bits::rotate_left32(x4 + x0, 9)
            x12 ^= bits::rotate_left32(x8 + x4, 13)
            x0 ^= bits::rotate_left32(x12 + x8, 18)
            x9 ^= bits::rotate_left32(x5 + x1, 7)
            x13 ^= bits::rotate_left32(x9 + x5, 9)
            x1 ^= bits::rotate_left32(x13 + x9, 13)
            x5 ^= bits::rotate_left32(x1 + x13, 18)
            x14 ^= bits::rotate_left32(x10 + x6, 7)
            x2 ^= bits::rotate_left32(x14 + x10, 9)
            x6 ^= bits::rotate_left32(x2 + x14, 13)
            x10 ^= bits::rotate_left32(x6 + x2, 18)
            x3 ^= bits::rotate_left32(x15 + x11, 7)
            x7 ^= bits::rotate_left32(x3 + x15, 9)
            x11 ^= bits::rotate_left32(x7 + x3, 13)
            x15 ^= bits::rotate_left32(x11 + x7, 18)
            x1 ^= bits::rotate_left32(x0 + x3, 7)
            x2 ^= bits::rotate_left32(x1 + x0, 9)
            x3 ^= bits::rotate_left32(x2 + x1, 13)
            x0 ^= bits::rotate_left32(x3 + x2, 18)
            x6 ^= bits::rotate_left32(x5 + x4, 7)
            x7 ^= bits::rotate_left32(x6 + x5, 9)
            x4 ^= bits::rotate_left32(x7 + x6, 13)
            x5 ^= bits::rotate_left32(x4 + x7, 18)
            x11 ^= bits::rotate_left32(x10 + x9, 7)
            x8 ^= bits::rotate_left32(x11 + x10, 9)
            x9 ^= bits::rotate_left32(x8 + x11, 13)
            x10 ^= bits::rotate_left32(x9 + x8, 18)
            x12 ^= bits::rotate_left32(x15 + x14, 7)
            x13 ^= bits::rotate_left32(x12 + x15, 9)
            x14 ^= bits::rotate_left32(x13 + x12, 13)
            x15 ^= bits::rotate_left32(x14 + x13, 18)
            i += 2
        }
    }
    x0 += w0
    x1 += w1
    x2 += w2
    x3 += w3
    x4 += w4
    x5 += w5
    x6 += w6
    x7 += w7
    x8 += w8
    x9 += w9
    x10 += w10
    x11 += w11
    x12 += w12
    x13 += w13
    x14 += w14
    x15 += w15
    (out[0], tmp[0]) = (x0, x0)
    (out[1], tmp[1]) = (x1, x1)
    (out[2], tmp[2]) = (x2, x2)
    (out[3], tmp[3]) = (x3, x3)
    (out[4], tmp[4]) = (x4, x4)
    (out[5], tmp[5]) = (x5, x5)
    (out[6], tmp[6]) = (x6, x6)
    (out[7], tmp[7]) = (x7, x7)
    (out[8], tmp[8]) = (x8, x8)
    (out[9], tmp[9]) = (x9, x9)
    (out[10], tmp[10]) = (x10, x10)
    (out[11], tmp[11]) = (x11, x11)
    (out[12], tmp[12]) = (x12, x12)
    (out[13], tmp[13]) = (x13, x13)
    (out[14], tmp[14]) = (x14, x14)
    (out[15], tmp[15]) = (x15, x15)
}

function block_mix(tmp: &[uint32; 16], in: [uint32], out: [uint32], r: integer) {
    block_copy(tmp[..], in[((2 * r) - 1) * 16..], 16)
    {
        let mutable i = 0
        while i < (2 * r) {
            salsa_xor(tmp, in[i * 16..], out[i * 8..])
            salsa_xor(tmp, in[(i * 16) + 16..], out[(i * 8) + (r * 16)..])
            i += 2
        }
    }
}

function integer_val(b: [uint32], r: integer) -> uint64 {
    let j = ((2 * r) - 1) * 16
    return (b[j] as uint64) | ((b[j + 1] as uint64) << 32)
}

function smix(b: [byte], r: integer, n: integer, v: [uint32], xy: [uint32]) {
    let tmp: [uint32; 16] = ([uint32; 16])::zero()
    let r_1 = 32 * r
    let mutable x = xy
    let y = xy[r_1..]
    let mutable j = 0
    {
        let mutable i = 0
        while i < r_1 {
            x[i] = binary::little_endian.uint32(b[j..])
            j += 4
            i += 1
        }
    }
    {
        let mutable i_1 = 0
        while i_1 < n {
            block_copy(v[i_1 * r_1..], x, r_1)
            block_mix(&tmp, x, y, r)
            block_copy(v[(i_1 + 1) * r_1..], y, r_1)
            block_mix(&tmp, y, x, r)
            i_1 += 2
        }
    }
    {
        let mutable i_2 = 0
        while i_2 < n {
            let mutable j_1 = ((integer_val(x, r) & ((n - 1) as uint64)) as integer)
            block_xor(x, v[j_1 * r_1..], r_1)
            block_mix(&tmp, x, y, r)
            j_1 = ((integer_val(y, r) & ((n - 1) as uint64)) as integer)
            block_xor(y, v[j_1 * r_1..], r_1)
            block_mix(&tmp, y, x, r)
            i_2 += 2
        }
    }
    j = 0
    for v_1 in x[..<r_1] {
        binary::little_endian.put_uint32(b[j..], v_1)
        j += 4
    }
}

// Key derives a key from the password, salt, and cost parameters, returning
// a byte slice of length keyLen that can be used as cryptographic key.
//
// N is a CPU/memory cost parameter, which must be a power of two greater than 1.
// r and p must satisfy r * p < 2³⁰. If the parameters do not satisfy the
// limits, the function returns a nil byte slice and an error.
//
// For example, you can get a derived key for e.g. AES-256 (which needs a
// 32-byte key) by doing:
//
//	dk, err := scrypt.Key([]byte("some password"), salt, 32768, 8, 1, 32)
//
// The recommended parameters for interactive logins as of 2017 are N=32768, r=8
// and p=1. The parameters N, r, and p should be increased as memory latency and
// CPU parallelism increases; consider setting N to the highest power of 2 you
// can derive within 100 milliseconds. Remember to get a good random salt.
export function key(password: [byte], salt: [byte], n: integer, r: integer, p: integer, key_len: integer) -> ([byte], Error) {
    if (n <= 1) or ((n & (n - 1)) != 0) {
        return (nil, errors::new("scrypt: N must be > 1 and a power of 2"))
    }
    if (r <= 0) or (p <= 0) {
        return (nil, errors::new("scrypt: parameters must be > 0"))
    }
    if (((r as uint64) * (p as uint64)) >= (1 << 30)) or (r > (MAX_INT / 128 / p)) or (r > (MAX_INT / 256)) or (n > (MAX_INT / 128 / r)) {
        return (nil, errors::new("scrypt: parameters are too large"))
    }
    let xy = ([uint32])::with_length(64 * r)
    let v = ([uint32])::with_length(32 * n * r)
    let b = pbkdf2::key(password, salt, 1, p * 128 * r, sha256::new)
    {
        let mutable i = 0
        while i < p {
            smix(b[i * 128 * r..], r, n, v, xy)
            i += 1
        }
    }
    return (pbkdf2::key(password, b, 1, key_len, sha256::new), nil)
}
