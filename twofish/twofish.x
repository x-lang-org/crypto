// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package twofish implements Bruce Schneier's Twofish encryption algorithm.
//
// Deprecated: Twofish is a legacy cipher and should not be used for new
// applications. Also, this package does not and will not provide an optimized
// implementation. Instead, use AES (from crypto/aes, if necessary in an AEAD
// mode like crypto/cipher.NewGCM) or XChaCha20-Poly1305 (from
// golang.org/x/crypto/chacha20poly1305).

module twofish

import math.bits
import strconv

// BlockSize is the constant block size of Twofish.
export const BLOCK_SIZE = 16

const MDS_POLYNOMIAL = 0x169

const RS_POLYNOMIAL = 0x14d

// A Cipher is an instance of Twofish encryption using a particular key.
export struct Cipher {
    s: [[uint32; 256]; 4],
    k: [uint32; 40],
}

export type KeySizeError = integer

export function (k: KeySizeError).error() -> string {
    return "crypto/twofish: invalid key size " + strconv::itoa((k as integer))
}

// NewCipher creates and returns a Cipher.
// The key argument should be the Twofish key, 16, 24 or 32 bytes.
export function new_cipher(key: [byte]) -> (&Cipher, Error) {
    let keylen = key.length()
    if (keylen != 16) and (keylen != 24) and (keylen != 32) {
        return (nil, (keylen as KeySizeError))
    }
    let k = keylen / 8
    let mutable s: [byte; 4 * 4] = ([byte; 4 * 4])::zero()
    {
        let mutable i = 0
        while i < k {
            for (j, rs_row) in rs {
                for (k_1, rs_val) in rs_row {
                    s[(4 * i) + j] ^= gf_mult(key[(8 * i) + k_1], rs_val, RS_POLYNOMIAL)
                }
            }
            i += 1
        }
    }
    let mutable c = &Cipher {}
    let mutable tmp: [byte; 4] = ([byte; 4])::zero()
    {
        let mutable i_1 = (0 as byte)
        while i_1 < 20 {
            for j_1 in 0..<tmp.length() {
                tmp[j_1] = 2 * i_1
            }
            let a = h(tmp[..], key, 0)
            for j_2 in 0..<tmp.length() {
                tmp[j_2] = (2 * i_1) + 1
            }
            let mutable b = h(tmp[..], key, 1)
            b = bits::rotate_left32(b, 8)
            c.k[2 * i_1] = a + b
            c.k[(2 * i_1) + 1] = bits::rotate_left32((2 * b) + a, 9)
            i_1 += 1
        }
    }
    when k is {
        2 => {
            for i_2 in 0..<c.s[0].length() {
                c.s[0][i_2] = mds_column_mult(sbox[1][sbox[0][sbox[0][(i_2 as byte)] ^ s[0]] ^ s[4]], 0)
                c.s[1][i_2] = mds_column_mult(sbox[0][sbox[0][sbox[1][(i_2 as byte)] ^ s[1]] ^ s[5]], 1)
                c.s[2][i_2] = mds_column_mult(sbox[1][sbox[1][sbox[0][(i_2 as byte)] ^ s[2]] ^ s[6]], 2)
                c.s[3][i_2] = mds_column_mult(sbox[0][sbox[1][sbox[1][(i_2 as byte)] ^ s[3]] ^ s[7]], 3)
            }
        }
        3 => {
            for i_3 in 0..<c.s[0].length() {
                c.s[0][i_3] = mds_column_mult(sbox[1][sbox[0][sbox[0][sbox[1][(i_3 as byte)] ^ s[0]] ^ s[4]] ^ s[8]], 0)
                c.s[1][i_3] = mds_column_mult(sbox[0][sbox[0][sbox[1][sbox[1][(i_3 as byte)] ^ s[1]] ^ s[5]] ^ s[9]], 1)
                c.s[2][i_3] = mds_column_mult(sbox[1][sbox[1][sbox[0][sbox[0][(i_3 as byte)] ^ s[2]] ^ s[6]] ^ s[10]], 2)
                c.s[3][i_3] = mds_column_mult(sbox[0][sbox[1][sbox[1][sbox[0][(i_3 as byte)] ^ s[3]] ^ s[7]] ^ s[11]], 3)
            }
        }
        _ => {
            for i_4 in 0..<c.s[0].length() {
                c.s[0][i_4] = mds_column_mult(sbox[1][sbox[0][sbox[0][sbox[1][sbox[1][(i_4 as byte)] ^ s[0]] ^ s[4]] ^ s[8]] ^ s[12]], 0)
                c.s[1][i_4] = mds_column_mult(sbox[0][sbox[0][sbox[1][sbox[1][sbox[0][(i_4 as byte)] ^ s[1]] ^ s[5]] ^ s[9]] ^ s[13]], 1)
                c.s[2][i_4] = mds_column_mult(sbox[1][sbox[1][sbox[0][sbox[0][sbox[0][(i_4 as byte)] ^ s[2]] ^ s[6]] ^ s[10]] ^ s[14]], 2)
                c.s[3][i_4] = mds_column_mult(sbox[0][sbox[1][sbox[1][sbox[0][sbox[1][(i_4 as byte)] ^ s[3]] ^ s[7]] ^ s[11]] ^ s[15]], 3)
            }
        }
    }
    return (c, nil)
}

// BlockSize returns the Twofish block size, 16 bytes.
export function (c: &Cipher).block_size() -> integer {
    return BLOCK_SIZE
}

// store32l stores src in dst in little-endian form.
function store32l(mutable dst: [byte], src: uint32) {
    dst[0] = (src as byte)
    dst[1] = ((src >> 8) as byte)
    dst[2] = ((src >> 16) as byte)
    dst[3] = ((src >> 24) as byte)
    return
}

// load32l reads a little-endian uint32 from src.
function load32l(src: [byte]) -> uint32 {
    return (src[0] as uint32) | ((src[1] as uint32) << 8) | ((src[2] as uint32) << 16) | ((src[3] as uint32) << 24)
}

// The RS matrix. See [TWOFISH] 4.3
let rs = ([[byte; 8]; 4]) { ([byte; 8]) { 0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E }, ([byte; 8]) { 0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5 }, ([byte; 8]) { 0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19 }, ([byte; 8]) { 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03 } }

// sbox tables
let sbox = ([[byte; 256]; 2]) { ([byte; 256]) { 0xa9, 0x67, 0xb3, 0xe8, 0x04, 0xfd, 0xa3, 0x76, 0x9a, 0x92, 0x80, 0x78, 0xe4, 0xdd, 0xd1, 0x38, 0x0d, 0xc6, 0x35, 0x98, 0x18, 0xf7, 0xec, 0x6c, 0x43, 0x75, 0x37, 0x26, 0xfa, 0x13, 0x94, 0x48, 0xf2, 0xd0, 0x8b, 0x30, 0x84, 0x54, 0xdf, 0x23, 0x19, 0x5b, 0x3d, 0x59, 0xf3, 0xae, 0xa2, 0x82, 0x63, 0x01, 0x83, 0x2e, 0xd9, 0x51, 0x9b, 0x7c, 0xa6, 0xeb, 0xa5, 0xbe, 0x16, 0x0c, 0xe3, 0x61, 0xc0, 0x8c, 0x3a, 0xf5, 0x73, 0x2c, 0x25, 0x0b, 0xbb, 0x4e, 0x89, 0x6b, 0x53, 0x6a, 0xb4, 0xf1, 0xe1, 0xe6, 0xbd, 0x45, 0xe2, 0xf4, 0xb6, 0x66, 0xcc, 0x95, 0x03, 0x56, 0xd4, 0x1c, 0x1e, 0xd7, 0xfb, 0xc3, 0x8e, 0xb5, 0xe9, 0xcf, 0xbf, 0xba, 0xea, 0x77, 0x39, 0xaf, 0x33, 0xc9, 0x62, 0x71, 0x81, 0x79, 0x09, 0xad, 0x24, 0xcd, 0xf9, 0xd8, 0xe5, 0xc5, 0xb9, 0x4d, 0x44, 0x08, 0x86, 0xe7, 0xa1, 0x1d, 0xaa, 0xed, 0x06, 0x70, 0xb2, 0xd2, 0x41, 0x7b, 0xa0, 0x11, 0x31, 0xc2, 0x27, 0x90, 0x20, 0xf6, 0x60, 0xff, 0x96, 0x5c, 0xb1, 0xab, 0x9e, 0x9c, 0x52, 0x1b, 0x5f, 0x93, 0x0a, 0xef, 0x91, 0x85, 0x49, 0xee, 0x2d, 0x4f, 0x8f, 0x3b, 0x47, 0x87, 0x6d, 0x46, 0xd6, 0x3e, 0x69, 0x64, 0x2a, 0xce, 0xcb, 0x2f, 0xfc, 0x97, 0x05, 0x7a, 0xac, 0x7f, 0xd5, 0x1a, 0x4b, 0x0e, 0xa7, 0x5a, 0x28, 0x14, 0x3f, 0x29, 0x88, 0x3c, 0x4c, 0x02, 0xb8, 0xda, 0xb0, 0x17, 0x55, 0x1f, 0x8a, 0x7d, 0x57, 0xc7, 0x8d, 0x74, 0xb7, 0xc4, 0x9f, 0x72, 0x7e, 0x15, 0x22, 0x12, 0x58, 0x07, 0x99, 0x34, 0x6e, 0x50, 0xde, 0x68, 0x65, 0xbc, 0xdb, 0xf8, 0xc8, 0xa8, 0x2b, 0x40, 0xdc, 0xfe, 0x32, 0xa4, 0xca, 0x10, 0x21, 0xf0, 0xd3, 0x5d, 0x0f, 0x00, 0x6f, 0x9d, 0x36, 0x42, 0x4a, 0x5e, 0xc1, 0xe0 }, ([byte; 256]) { 0x75, 0xf3, 0xc6, 0xf4, 0xdb, 0x7b, 0xfb, 0xc8, 0x4a, 0xd3, 0xe6, 0x6b, 0x45, 0x7d, 0xe8, 0x4b, 0xd6, 0x32, 0xd8, 0xfd, 0x37, 0x71, 0xf1, 0xe1, 0x30, 0x0f, 0xf8, 0x1b, 0x87, 0xfa, 0x06, 0x3f, 0x5e, 0xba, 0xae, 0x5b, 0x8a, 0x00, 0xbc, 0x9d, 0x6d, 0xc1, 0xb1, 0x0e, 0x80, 0x5d, 0xd2, 0xd5, 0xa0, 0x84, 0x07, 0x14, 0xb5, 0x90, 0x2c, 0xa3, 0xb2, 0x73, 0x4c, 0x54, 0x92, 0x74, 0x36, 0x51, 0x38, 0xb0, 0xbd, 0x5a, 0xfc, 0x60, 0x62, 0x96, 0x6c, 0x42, 0xf7, 0x10, 0x7c, 0x28, 0x27, 0x8c, 0x13, 0x95, 0x9c, 0xc7, 0x24, 0x46, 0x3b, 0x70, 0xca, 0xe3, 0x85, 0xcb, 0x11, 0xd0, 0x93, 0xb8, 0xa6, 0x83, 0x20, 0xff, 0x9f, 0x77, 0xc3, 0xcc, 0x03, 0x6f, 0x08, 0xbf, 0x40, 0xe7, 0x2b, 0xe2, 0x79, 0x0c, 0xaa, 0x82, 0x41, 0x3a, 0xea, 0xb9, 0xe4, 0x9a, 0xa4, 0x97, 0x7e, 0xda, 0x7a, 0x17, 0x66, 0x94, 0xa1, 0x1d, 0x3d, 0xf0, 0xde, 0xb3, 0x0b, 0x72, 0xa7, 0x1c, 0xef, 0xd1, 0x53, 0x3e, 0x8f, 0x33, 0x26, 0x5f, 0xec, 0x76, 0x2a, 0x49, 0x81, 0x88, 0xee, 0x21, 0xc4, 0x1a, 0xeb, 0xd9, 0xc5, 0x39, 0x99, 0xcd, 0xad, 0x31, 0x8b, 0x01, 0x18, 0x23, 0xdd, 0x1f, 0x4e, 0x2d, 0xf9, 0x48, 0x4f, 0xf2, 0x65, 0x8e, 0x78, 0x5c, 0x58, 0x19, 0x8d, 0xe5, 0x98, 0x57, 0x67, 0x7f, 0x05, 0x64, 0xaf, 0x63, 0xb6, 0xfe, 0xf5, 0xb7, 0x3c, 0xa5, 0xce, 0xe9, 0x68, 0x44, 0xe0, 0x4d, 0x43, 0x69, 0x29, 0x2e, 0xac, 0x15, 0x59, 0xa8, 0x0a, 0x9e, 0x6e, 0x47, 0xdf, 0x34, 0x35, 0x6a, 0xcf, 0xdc, 0x22, 0xc9, 0xc0, 0x9b, 0x89, 0xd4, 0xed, 0xab, 0x12, 0xa2, 0x0d, 0x52, 0xbb, 0x02, 0x2f, 0xa9, 0xd7, 0x61, 0x1e, 0xb4, 0x50, 0x04, 0xf6, 0xc2, 0x16, 0x25, 0x86, 0x56, 0x55, 0x09, 0xbe, 0x91 } }

// gfMult returns a·b in GF(2^8)/p
function gf_mult(mutable a: byte, b: byte, p: uint32) -> byte {
    let mutable b_1 = ([uint32; 2]) { 0, (b as uint32) }
    let p_1 = ([uint32; 2]) { 0, p }
    let mutable result: uint32 = 0
    {
        let mutable i = 0
        while i < 7 {
            result ^= b_1[a & 1]
            a >>= 1
            b_1[1] = p_1[b_1[1] >> 7] ^ (b_1[1] << 1)
            i += 1
        }
    }
    result ^= b_1[a & 1]
    return (result as byte)
}

// mdsColumnMult calculates y{col} where [y0 y1 y2 y3] = MDS · [x0]
function mds_column_mult(in: byte, col: integer) -> uint32 {
    let mul01 = in
    let mul5_b = gf_mult(in, 0x5B, MDS_POLYNOMIAL)
    let mul_ef = gf_mult(in, 0xEF, MDS_POLYNOMIAL)
    when col is {
        0 => {
            return (mul01 as uint32) | ((mul5_b as uint32) << 8) | ((mul_ef as uint32) << 16) | ((mul_ef as uint32) << 24)
        }
        1 => {
            return (mul_ef as uint32) | ((mul_ef as uint32) << 8) | ((mul5_b as uint32) << 16) | ((mul01 as uint32) << 24)
        }
        2 => {
            return (mul5_b as uint32) | ((mul_ef as uint32) << 8) | ((mul01 as uint32) << 16) | ((mul_ef as uint32) << 24)
        }
        3 => {
            return (mul5_b as uint32) | ((mul01 as uint32) << 8) | ((mul_ef as uint32) << 16) | ((mul5_b as uint32) << 24)
        }
    }
    panic("unreachable")
}

// h implements the S-box generation function. See [TWOFISH] 4.3.5
function h(in: [byte], key: [byte], offset: integer) -> uint32 {
    let mutable y: [byte; 4] = ([byte; 4])::zero()
    for x in 0..<y.length() {
        y[x] = in[x]
    }
    when key.length() / 8 is {
        4 => {
            y[0] = sbox[1][y[0]] ^ key[(4 * (6 + offset)) + 0]
            y[1] = sbox[0][y[1]] ^ key[(4 * (6 + offset)) + 1]
            y[2] = sbox[0][y[2]] ^ key[(4 * (6 + offset)) + 2]
            y[3] = sbox[1][y[3]] ^ key[(4 * (6 + offset)) + 3]
            {
                y[0] = sbox[1][y[0]] ^ key[(4 * (4 + offset)) + 0]
                y[1] = sbox[1][y[1]] ^ key[(4 * (4 + offset)) + 1]
                y[2] = sbox[0][y[2]] ^ key[(4 * (4 + offset)) + 2]
                y[3] = sbox[0][y[3]] ^ key[(4 * (4 + offset)) + 3]
                {
                    y[0] = sbox[1][sbox[0][sbox[0][y[0]] ^ key[(4 * (2 + offset)) + 0]] ^ key[(4 * (0 + offset)) + 0]]
                    y[1] = sbox[0][sbox[0][sbox[1][y[1]] ^ key[(4 * (2 + offset)) + 1]] ^ key[(4 * (0 + offset)) + 1]]
                    y[2] = sbox[1][sbox[1][sbox[0][y[2]] ^ key[(4 * (2 + offset)) + 2]] ^ key[(4 * (0 + offset)) + 2]]
                    y[3] = sbox[0][sbox[1][sbox[1][y[3]] ^ key[(4 * (2 + offset)) + 3]] ^ key[(4 * (0 + offset)) + 3]]
                }
            }
        }
        3 => {
            y[0] = sbox[1][y[0]] ^ key[(4 * (4 + offset)) + 0]
            y[1] = sbox[1][y[1]] ^ key[(4 * (4 + offset)) + 1]
            y[2] = sbox[0][y[2]] ^ key[(4 * (4 + offset)) + 2]
            y[3] = sbox[0][y[3]] ^ key[(4 * (4 + offset)) + 3]
            {
                y[0] = sbox[1][sbox[0][sbox[0][y[0]] ^ key[(4 * (2 + offset)) + 0]] ^ key[(4 * (0 + offset)) + 0]]
                y[1] = sbox[0][sbox[0][sbox[1][y[1]] ^ key[(4 * (2 + offset)) + 1]] ^ key[(4 * (0 + offset)) + 1]]
                y[2] = sbox[1][sbox[1][sbox[0][y[2]] ^ key[(4 * (2 + offset)) + 2]] ^ key[(4 * (0 + offset)) + 2]]
                y[3] = sbox[0][sbox[1][sbox[1][y[3]] ^ key[(4 * (2 + offset)) + 3]] ^ key[(4 * (0 + offset)) + 3]]
            }
        }
        2 => {
            y[0] = sbox[1][sbox[0][sbox[0][y[0]] ^ key[(4 * (2 + offset)) + 0]] ^ key[(4 * (0 + offset)) + 0]]
            y[1] = sbox[0][sbox[0][sbox[1][y[1]] ^ key[(4 * (2 + offset)) + 1]] ^ key[(4 * (0 + offset)) + 1]]
            y[2] = sbox[1][sbox[1][sbox[0][y[2]] ^ key[(4 * (2 + offset)) + 2]] ^ key[(4 * (0 + offset)) + 2]]
            y[3] = sbox[0][sbox[1][sbox[1][y[3]] ^ key[(4 * (2 + offset)) + 3]] ^ key[(4 * (0 + offset)) + 3]]
        }
    }
    let mutable mds_mult: uint32 = 0
    for i in 0..<y.length() {
        mds_mult ^= mds_column_mult(y[i], i)
    }
    return mds_mult
}

// Encrypt encrypts a 16-byte block from src to dst, which may overlap.
// Note that for amounts of data larger than a block,
// it is not safe to just call Encrypt on successive blocks;
// instead, use an encryption mode like CBC (see crypto/cipher/cbc.go).
export function (c: &Cipher).encrypt(dst: [byte], src: [byte]) {
    let s1 = c.s[0]
    let s2 = c.s[1]
    let s3 = c.s[2]
    let s4 = c.s[3]
    let mutable ia = load32l(src[0..<4])
    let mutable ib = load32l(src[4..<8])
    let mutable ic = load32l(src[8..<12])
    let mutable id = load32l(src[12..<16])
    ia ^= c.k[0]
    ib ^= c.k[1]
    ic ^= c.k[2]
    id ^= c.k[3]
    {
        let mutable i = 0
        while i < 8 {
            let k = c.k[8 + (i * 4)..<12 + (i * 4)]
            let mutable t2 = s2[(ib as byte)] ^ s3[((ib >> 8) as byte)] ^ s4[((ib >> 16) as byte)] ^ s1[((ib >> 24) as byte)]
            let mutable t1 = (s1[(ia as byte)] ^ s2[((ia >> 8) as byte)] ^ s3[((ia >> 16) as byte)] ^ s4[((ia >> 24) as byte)]) + t2
            ic = bits::rotate_left32(ic ^ (t1 + k[0]), -1)
            id = bits::rotate_left32(id, 1) ^ (t2 + t1 + k[1])
            t2 = s2[(id as byte)] ^ s3[((id >> 8) as byte)] ^ s4[((id >> 16) as byte)] ^ s1[((id >> 24) as byte)]
            t1 = (s1[(ic as byte)] ^ s2[((ic >> 8) as byte)] ^ s3[((ic >> 16) as byte)] ^ s4[((ic >> 24) as byte)]) + t2
            ia = bits::rotate_left32(ia ^ (t1 + k[2]), -1)
            ib = bits::rotate_left32(ib, 1) ^ (t2 + t1 + k[3])
            i += 1
        }
    }
    let ta = ic ^ c.k[4]
    let tb = id ^ c.k[5]
    let tc = ia ^ c.k[6]
    let td = ib ^ c.k[7]
    store32l(dst[0..<4], ta)
    store32l(dst[4..<8], tb)
    store32l(dst[8..<12], tc)
    store32l(dst[12..<16], td)
}

// Decrypt decrypts a 16-byte block from src to dst, which may overlap.
export function (c: &Cipher).decrypt(dst: [byte], src: [byte]) {
    let s1 = c.s[0]
    let s2 = c.s[1]
    let s3 = c.s[2]
    let s4 = c.s[3]
    let ta = load32l(src[0..<4])
    let tb = load32l(src[4..<8])
    let tc = load32l(src[8..<12])
    let td = load32l(src[12..<16])
    let mutable ia = tc ^ c.k[6]
    let mutable ib = td ^ c.k[7]
    let mutable ic = ta ^ c.k[4]
    let mutable id = tb ^ c.k[5]
    {
        let mutable i = 8
        while i > 0 {
            let k = c.k[4 + (i * 4)..<8 + (i * 4)]
            let mutable t2 = s2[(id as byte)] ^ s3[((id >> 8) as byte)] ^ s4[((id >> 16) as byte)] ^ s1[((id >> 24) as byte)]
            let mutable t1 = (s1[(ic as byte)] ^ s2[((ic >> 8) as byte)] ^ s3[((ic >> 16) as byte)] ^ s4[((ic >> 24) as byte)]) + t2
            ia = bits::rotate_left32(ia, 1) ^ (t1 + k[2])
            ib = bits::rotate_left32(ib ^ (t2 + t1 + k[3]), -1)
            t2 = s2[(ib as byte)] ^ s3[((ib >> 8) as byte)] ^ s4[((ib >> 16) as byte)] ^ s1[((ib >> 24) as byte)]
            t1 = (s1[(ia as byte)] ^ s2[((ia >> 8) as byte)] ^ s3[((ia >> 16) as byte)] ^ s4[((ia >> 24) as byte)]) + t2
            ic = bits::rotate_left32(ic, 1) ^ (t1 + k[0])
            id = bits::rotate_left32(id ^ (t2 + t1 + k[1]), -1)
            i -= 1
        }
    }
    ia ^= c.k[0]
    ib ^= c.k[1]
    ic ^= c.k[2]
    id ^= c.k[3]
    store32l(dst[0..<4], ia)
    store32l(dst[4..<8], ib)
    store32l(dst[8..<12], ic)
    store32l(dst[12..<16], id)
}
