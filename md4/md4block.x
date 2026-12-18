// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// MD4 block step.
// In its own file so that a faster assembly or C version
// can be substituted easily.

module md4

import math.bits

let shift1 = ([integer]) { 3, 7, 11, 19 }

let shift2 = ([integer]) { 3, 5, 9, 13 }

let shift3 = ([integer]) { 3, 9, 11, 15 }

let x_index2 = ([uint]) { 0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15 }

let x_index3 = ([uint]) { 0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15 }

function block(mutable dig: &Digest, mutable p: [byte]) -> integer {
    let mutable a = dig.s[0]
    let mutable b = dig.s[1]
    let mutable c = dig.s[2]
    let mutable d = dig.s[3]
    let mutable n = 0
    let mutable x: [uint32; 16] = ([uint32; 16])::zero()
    while p.length() >= CHUNK {
        let (aa, bb, cc, dd) = (a, b, c, d)
        let mutable j = 0
        {
            let mutable i = 0
            while i < 16 {
                x[i] = (p[j] as uint32) | ((p[j + 1] as uint32) << 8) | ((p[j + 2] as uint32) << 16) | ((p[j + 3] as uint32) << 24)
                j += 4
                i += 1
            }
        }
        {
            let mutable i_1 = (0 as uint)
            while i_1 < 16 {
                let x_1 = i_1
                let s = shift1[i_1 % 4]
                let f = ((c ^ d) & b) ^ d
                a += f + x[x_1]
                a = bits::rotate_left32(a, s)
                (a, b, c, d) = (d, a, b, c)
                i_1 += 1
            }
        }
        {
            let mutable i_2 = (0 as uint)
            while i_2 < 16 {
                let x_2 = x_index2[i_2]
                let s_1 = shift2[i_2 % 4]
                let g = (b & c) | (b & d) | (c & d)
                a += g + x[x_2] + 0x5a827999
                a = bits::rotate_left32(a, s_1)
                (a, b, c, d) = (d, a, b, c)
                i_2 += 1
            }
        }
        {
            let mutable i_3 = (0 as uint)
            while i_3 < 16 {
                let x_3 = x_index3[i_3]
                let s_2 = shift3[i_3 % 4]
                let h = b ^ c ^ d
                a += h + x[x_3] + 0x6ed9eba1
                a = bits::rotate_left32(a, s_2)
                (a, b, c, d) = (d, a, b, c)
                i_3 += 1
            }
        }
        a += aa
        b += bb
        c += cc
        d += dd
        p = p[CHUNK..]
        n += CHUNK
    }
    dig.s[0] = a
    dig.s[1] = b
    dig.s[2] = c
    dig.s[3] = d
    return n
}
