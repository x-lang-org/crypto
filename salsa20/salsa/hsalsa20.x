// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package salsa provides low-level access to functions in the Salsa family.
//
// Deprecated: this package exposes unsafe low-level operations. New applications
// should consider using the AEAD construction in golang.org/x/crypto/chacha20poly1305
// instead. Existing users should migrate to golang.org/x/crypto/salsa20.

module salsa

import math.bits

// Sigma is the Salsa20 constant for 256-bit keys.
export let mutable sigma = ([byte; 16]) { 'e', 'x', 'p', 'a', 'n', 'd', ' ', '3', '2', '-', 'b', 'y', 't', 'e', ' ', 'k' }

// HSalsa20 applies the HSalsa20 core function to a 16-byte input in, 32-byte
// key k, and 16-byte constant c, and puts the result into the 32-byte array
// out.
export function h_salsa20(mutable out: &[byte; 32], in: &[byte; 16], k: &[byte; 32], c: &[byte; 16]) {
    let mutable x0 = (c[0] as uint32) | ((c[1] as uint32) << 8) | ((c[2] as uint32) << 16) | ((c[3] as uint32) << 24)
    let mutable x1 = (k[0] as uint32) | ((k[1] as uint32) << 8) | ((k[2] as uint32) << 16) | ((k[3] as uint32) << 24)
    let mutable x2 = (k[4] as uint32) | ((k[5] as uint32) << 8) | ((k[6] as uint32) << 16) | ((k[7] as uint32) << 24)
    let mutable x3 = (k[8] as uint32) | ((k[9] as uint32) << 8) | ((k[10] as uint32) << 16) | ((k[11] as uint32) << 24)
    let mutable x4 = (k[12] as uint32) | ((k[13] as uint32) << 8) | ((k[14] as uint32) << 16) | ((k[15] as uint32) << 24)
    let mutable x5 = (c[4] as uint32) | ((c[5] as uint32) << 8) | ((c[6] as uint32) << 16) | ((c[7] as uint32) << 24)
    let mutable x6 = (in[0] as uint32) | ((in[1] as uint32) << 8) | ((in[2] as uint32) << 16) | ((in[3] as uint32) << 24)
    let mutable x7 = (in[4] as uint32) | ((in[5] as uint32) << 8) | ((in[6] as uint32) << 16) | ((in[7] as uint32) << 24)
    let mutable x8 = (in[8] as uint32) | ((in[9] as uint32) << 8) | ((in[10] as uint32) << 16) | ((in[11] as uint32) << 24)
    let mutable x9 = (in[12] as uint32) | ((in[13] as uint32) << 8) | ((in[14] as uint32) << 16) | ((in[15] as uint32) << 24)
    let mutable x10 = (c[8] as uint32) | ((c[9] as uint32) << 8) | ((c[10] as uint32) << 16) | ((c[11] as uint32) << 24)
    let mutable x11 = (k[16] as uint32) | ((k[17] as uint32) << 8) | ((k[18] as uint32) << 16) | ((k[19] as uint32) << 24)
    let mutable x12 = (k[20] as uint32) | ((k[21] as uint32) << 8) | ((k[22] as uint32) << 16) | ((k[23] as uint32) << 24)
    let mutable x13 = (k[24] as uint32) | ((k[25] as uint32) << 8) | ((k[26] as uint32) << 16) | ((k[27] as uint32) << 24)
    let mutable x14 = (k[28] as uint32) | ((k[29] as uint32) << 8) | ((k[30] as uint32) << 16) | ((k[31] as uint32) << 24)
    let mutable x15 = (c[12] as uint32) | ((c[13] as uint32) << 8) | ((c[14] as uint32) << 16) | ((c[15] as uint32) << 24)
    {
        let mutable i = 0
        while i < 20 {
            let mutable u = x0 + x12
            x4 ^= bits::rotate_left32(u, 7)
            u = x4 + x0
            x8 ^= bits::rotate_left32(u, 9)
            u = x8 + x4
            x12 ^= bits::rotate_left32(u, 13)
            u = x12 + x8
            x0 ^= bits::rotate_left32(u, 18)
            u = x5 + x1
            x9 ^= bits::rotate_left32(u, 7)
            u = x9 + x5
            x13 ^= bits::rotate_left32(u, 9)
            u = x13 + x9
            x1 ^= bits::rotate_left32(u, 13)
            u = x1 + x13
            x5 ^= bits::rotate_left32(u, 18)
            u = x10 + x6
            x14 ^= bits::rotate_left32(u, 7)
            u = x14 + x10
            x2 ^= bits::rotate_left32(u, 9)
            u = x2 + x14
            x6 ^= bits::rotate_left32(u, 13)
            u = x6 + x2
            x10 ^= bits::rotate_left32(u, 18)
            u = x15 + x11
            x3 ^= bits::rotate_left32(u, 7)
            u = x3 + x15
            x7 ^= bits::rotate_left32(u, 9)
            u = x7 + x3
            x11 ^= bits::rotate_left32(u, 13)
            u = x11 + x7
            x15 ^= bits::rotate_left32(u, 18)
            u = x0 + x3
            x1 ^= bits::rotate_left32(u, 7)
            u = x1 + x0
            x2 ^= bits::rotate_left32(u, 9)
            u = x2 + x1
            x3 ^= bits::rotate_left32(u, 13)
            u = x3 + x2
            x0 ^= bits::rotate_left32(u, 18)
            u = x5 + x4
            x6 ^= bits::rotate_left32(u, 7)
            u = x6 + x5
            x7 ^= bits::rotate_left32(u, 9)
            u = x7 + x6
            x4 ^= bits::rotate_left32(u, 13)
            u = x4 + x7
            x5 ^= bits::rotate_left32(u, 18)
            u = x10 + x9
            x11 ^= bits::rotate_left32(u, 7)
            u = x11 + x10
            x8 ^= bits::rotate_left32(u, 9)
            u = x8 + x11
            x9 ^= bits::rotate_left32(u, 13)
            u = x9 + x8
            x10 ^= bits::rotate_left32(u, 18)
            u = x15 + x14
            x12 ^= bits::rotate_left32(u, 7)
            u = x12 + x15
            x13 ^= bits::rotate_left32(u, 9)
            u = x13 + x12
            x14 ^= bits::rotate_left32(u, 13)
            u = x14 + x13
            x15 ^= bits::rotate_left32(u, 18)
            i += 2
        }
    }
    out[0] = (x0 as byte)
    out[1] = ((x0 >> 8) as byte)
    out[2] = ((x0 >> 16) as byte)
    out[3] = ((x0 >> 24) as byte)
    out[4] = (x5 as byte)
    out[5] = ((x5 >> 8) as byte)
    out[6] = ((x5 >> 16) as byte)
    out[7] = ((x5 >> 24) as byte)
    out[8] = (x10 as byte)
    out[9] = ((x10 >> 8) as byte)
    out[10] = ((x10 >> 16) as byte)
    out[11] = ((x10 >> 24) as byte)
    out[12] = (x15 as byte)
    out[13] = ((x15 >> 8) as byte)
    out[14] = ((x15 >> 16) as byte)
    out[15] = ((x15 >> 24) as byte)
    out[16] = (x6 as byte)
    out[17] = ((x6 >> 8) as byte)
    out[18] = ((x6 >> 16) as byte)
    out[19] = ((x6 >> 24) as byte)
    out[20] = (x7 as byte)
    out[21] = ((x7 >> 8) as byte)
    out[22] = ((x7 >> 16) as byte)
    out[23] = ((x7 >> 24) as byte)
    out[24] = (x8 as byte)
    out[25] = ((x8 >> 8) as byte)
    out[26] = ((x8 >> 16) as byte)
    out[27] = ((x8 >> 24) as byte)
    out[28] = (x9 as byte)
    out[29] = ((x9 >> 8) as byte)
    out[30] = ((x9 >> 16) as byte)
    out[31] = ((x9 >> 24) as byte)
}
