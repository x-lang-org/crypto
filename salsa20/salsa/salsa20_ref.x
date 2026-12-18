// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module salsa

import math.bits

const ROUNDS = 20

// core applies the Salsa20 core function to 16-byte input in, 32-byte key k,
// and 16-byte constant c, and puts the result into 64-byte array out.
function core(mutable out: &[byte; 64], in: &[byte; 16], k: &[byte; 32], c: &[byte; 16]) {
    let j0 = (c[0] as uint32) | ((c[1] as uint32) << 8) | ((c[2] as uint32) << 16) | ((c[3] as uint32) << 24)
    let j1 = (k[0] as uint32) | ((k[1] as uint32) << 8) | ((k[2] as uint32) << 16) | ((k[3] as uint32) << 24)
    let j2 = (k[4] as uint32) | ((k[5] as uint32) << 8) | ((k[6] as uint32) << 16) | ((k[7] as uint32) << 24)
    let j3 = (k[8] as uint32) | ((k[9] as uint32) << 8) | ((k[10] as uint32) << 16) | ((k[11] as uint32) << 24)
    let j4 = (k[12] as uint32) | ((k[13] as uint32) << 8) | ((k[14] as uint32) << 16) | ((k[15] as uint32) << 24)
    let j5 = (c[4] as uint32) | ((c[5] as uint32) << 8) | ((c[6] as uint32) << 16) | ((c[7] as uint32) << 24)
    let j6 = (in[0] as uint32) | ((in[1] as uint32) << 8) | ((in[2] as uint32) << 16) | ((in[3] as uint32) << 24)
    let j7 = (in[4] as uint32) | ((in[5] as uint32) << 8) | ((in[6] as uint32) << 16) | ((in[7] as uint32) << 24)
    let j8 = (in[8] as uint32) | ((in[9] as uint32) << 8) | ((in[10] as uint32) << 16) | ((in[11] as uint32) << 24)
    let j9 = (in[12] as uint32) | ((in[13] as uint32) << 8) | ((in[14] as uint32) << 16) | ((in[15] as uint32) << 24)
    let j10 = (c[8] as uint32) | ((c[9] as uint32) << 8) | ((c[10] as uint32) << 16) | ((c[11] as uint32) << 24)
    let j11 = (k[16] as uint32) | ((k[17] as uint32) << 8) | ((k[18] as uint32) << 16) | ((k[19] as uint32) << 24)
    let j12 = (k[20] as uint32) | ((k[21] as uint32) << 8) | ((k[22] as uint32) << 16) | ((k[23] as uint32) << 24)
    let j13 = (k[24] as uint32) | ((k[25] as uint32) << 8) | ((k[26] as uint32) << 16) | ((k[27] as uint32) << 24)
    let j14 = (k[28] as uint32) | ((k[29] as uint32) << 8) | ((k[30] as uint32) << 16) | ((k[31] as uint32) << 24)
    let j15 = (c[12] as uint32) | ((c[13] as uint32) << 8) | ((c[14] as uint32) << 16) | ((c[15] as uint32) << 24)
    let (mutable x0, mutable x1, mutable x2, mutable x3, mutable x4, mutable x5, mutable x6, mutable x7, mutable x8) = (j0, j1, j2, j3, j4, j5, j6, j7, j8)
    let (mutable x9, mutable x10, mutable x11, mutable x12, mutable x13, mutable x14, mutable x15) = (j9, j10, j11, j12, j13, j14, j15)
    {
        let mutable i = 0
        while i < ROUNDS {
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
    x0 += j0
    x1 += j1
    x2 += j2
    x3 += j3
    x4 += j4
    x5 += j5
    x6 += j6
    x7 += j7
    x8 += j8
    x9 += j9
    x10 += j10
    x11 += j11
    x12 += j12
    x13 += j13
    x14 += j14
    x15 += j15
    out[0] = (x0 as byte)
    out[1] = ((x0 >> 8) as byte)
    out[2] = ((x0 >> 16) as byte)
    out[3] = ((x0 >> 24) as byte)
    out[4] = (x1 as byte)
    out[5] = ((x1 >> 8) as byte)
    out[6] = ((x1 >> 16) as byte)
    out[7] = ((x1 >> 24) as byte)
    out[8] = (x2 as byte)
    out[9] = ((x2 >> 8) as byte)
    out[10] = ((x2 >> 16) as byte)
    out[11] = ((x2 >> 24) as byte)
    out[12] = (x3 as byte)
    out[13] = ((x3 >> 8) as byte)
    out[14] = ((x3 >> 16) as byte)
    out[15] = ((x3 >> 24) as byte)
    out[16] = (x4 as byte)
    out[17] = ((x4 >> 8) as byte)
    out[18] = ((x4 >> 16) as byte)
    out[19] = ((x4 >> 24) as byte)
    out[20] = (x5 as byte)
    out[21] = ((x5 >> 8) as byte)
    out[22] = ((x5 >> 16) as byte)
    out[23] = ((x5 >> 24) as byte)
    out[24] = (x6 as byte)
    out[25] = ((x6 >> 8) as byte)
    out[26] = ((x6 >> 16) as byte)
    out[27] = ((x6 >> 24) as byte)
    out[28] = (x7 as byte)
    out[29] = ((x7 >> 8) as byte)
    out[30] = ((x7 >> 16) as byte)
    out[31] = ((x7 >> 24) as byte)
    out[32] = (x8 as byte)
    out[33] = ((x8 >> 8) as byte)
    out[34] = ((x8 >> 16) as byte)
    out[35] = ((x8 >> 24) as byte)
    out[36] = (x9 as byte)
    out[37] = ((x9 >> 8) as byte)
    out[38] = ((x9 >> 16) as byte)
    out[39] = ((x9 >> 24) as byte)
    out[40] = (x10 as byte)
    out[41] = ((x10 >> 8) as byte)
    out[42] = ((x10 >> 16) as byte)
    out[43] = ((x10 >> 24) as byte)
    out[44] = (x11 as byte)
    out[45] = ((x11 >> 8) as byte)
    out[46] = ((x11 >> 16) as byte)
    out[47] = ((x11 >> 24) as byte)
    out[48] = (x12 as byte)
    out[49] = ((x12 >> 8) as byte)
    out[50] = ((x12 >> 16) as byte)
    out[51] = ((x12 >> 24) as byte)
    out[52] = (x13 as byte)
    out[53] = ((x13 >> 8) as byte)
    out[54] = ((x13 >> 16) as byte)
    out[55] = ((x13 >> 24) as byte)
    out[56] = (x14 as byte)
    out[57] = ((x14 >> 8) as byte)
    out[58] = ((x14 >> 16) as byte)
    out[59] = ((x14 >> 24) as byte)
    out[60] = (x15 as byte)
    out[61] = ((x15 >> 8) as byte)
    out[62] = ((x15 >> 16) as byte)
    out[63] = ((x15 >> 24) as byte)
}

// genericXORKeyStream is the generic implementation of XORKeyStream to be used
// when no assembly implementation is available.
function generic_xor_key_stream(mutable out: [byte], mutable in: [byte], counter: &[byte; 16], key: &[byte; 32]) {
    let block: [byte; 64] = ([byte; 64])::zero()
    let mutable counter_copy: [byte; 16] = ([byte; 16])::zero()
    counter_copy[..].copy_from(counter[..])
    while in.length() >= 64 {
        core(&block, &counter_copy, key, &sigma)
        for (i, x) in block {
            out[i] = in[i] ^ x
        }
        let mutable u = (1 as uint32)
        {
            let mutable i_1 = 8
            while i_1 < 16 {
                u += (counter_copy[i_1] as uint32)
                counter_copy[i_1] = (u as byte)
                u >>= 8
                i_1 += 1
            }
        }
        in = in[64..]
        out = out[64..]
    }
    if in.length() > 0 {
        core(&block, &counter_copy, key, &sigma)
        for (i_2, v) in in {
            out[i_2] = v ^ block[i_2]
        }
    }
}
