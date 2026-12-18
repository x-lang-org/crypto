// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module argon2

let mutable use_sse4: boolean

// useLSX reports whether the loong64 LSX vector implementation should be
// used. It is set from cpu.Loong64.HasLSX in blamka_loong64.go's init().
let mutable use_lsx: boolean

function process_block_generic(mutable out: &Block, in1: &Block, in2: &Block, xor: boolean) {
    let mutable t: Block = ([uint64; BLOCK_LENGTH])::zero()
    for i in 0..<t.length() {
        t[i] = in1[i] ^ in2[i]
    }
    {
        let mutable i_1 = 0
        while i_1 < BLOCK_LENGTH {
            blamka_generic(&t[i_1 + 0], &t[i_1 + 1], &t[i_1 + 2], &t[i_1 + 3], &t[i_1 + 4], &t[i_1 + 5], &t[i_1 + 6], &t[i_1 + 7], &t[i_1 + 8], &t[i_1 + 9], &t[i_1 + 10], &t[i_1 + 11], &t[i_1 + 12], &t[i_1 + 13], &t[i_1 + 14], &t[i_1 + 15])
            i_1 += 16
        }
    }
    {
        let mutable i_2 = 0
        while i_2 < (BLOCK_LENGTH / 8) {
            blamka_generic(&t[i_2], &t[i_2 + 1], &t[16 + i_2], &t[16 + i_2 + 1], &t[32 + i_2], &t[32 + i_2 + 1], &t[48 + i_2], &t[48 + i_2 + 1], &t[64 + i_2], &t[64 + i_2 + 1], &t[80 + i_2], &t[80 + i_2 + 1], &t[96 + i_2], &t[96 + i_2 + 1], &t[112 + i_2], &t[112 + i_2 + 1])
            i_2 += 2
        }
    }
    if xor {
        for i_3 in 0..<t.length() {
            out[i_3] ^= in1[i_3] ^ in2[i_3] ^ t[i_3]
        }
    } else {
        for i_4 in 0..<t.length() {
            out[i_4] = in1[i_4] ^ in2[i_4] ^ t[i_4]
        }
    }
}

function blamka_generic(t00: &uint64, t01: &uint64, t02: &uint64, t03: &uint64, t04: &uint64, t05: &uint64, t06: &uint64, t07: &uint64, t08: &uint64, t09: &uint64, t10: &uint64, t11: &uint64, t12: &uint64, t13: &uint64, t14: &uint64, t15: &uint64) {
    let (mutable v00, mutable v01, mutable v02, mutable v03) = (*t00, *t01, *t02, *t03)
    let (mutable v04, mutable v05, mutable v06, mutable v07) = (*t04, *t05, *t06, *t07)
    let (mutable v08, mutable v09, mutable v10, mutable v11) = (*t08, *t09, *t10, *t11)
    let (mutable v12, mutable v13, mutable v14, mutable v15) = (*t12, *t13, *t14, *t15)
    v00 += v04 + (2 * ((v00 as uint32) as uint64) * ((v04 as uint32) as uint64))
    v12 ^= v00
    v12 = (v12 >> 32) | (v12 << 32)
    v08 += v12 + (2 * ((v08 as uint32) as uint64) * ((v12 as uint32) as uint64))
    v04 ^= v08
    v04 = (v04 >> 24) | (v04 << 40)
    v00 += v04 + (2 * ((v00 as uint32) as uint64) * ((v04 as uint32) as uint64))
    v12 ^= v00
    v12 = (v12 >> 16) | (v12 << 48)
    v08 += v12 + (2 * ((v08 as uint32) as uint64) * ((v12 as uint32) as uint64))
    v04 ^= v08
    v04 = (v04 >> 63) | (v04 << 1)
    v01 += v05 + (2 * ((v01 as uint32) as uint64) * ((v05 as uint32) as uint64))
    v13 ^= v01
    v13 = (v13 >> 32) | (v13 << 32)
    v09 += v13 + (2 * ((v09 as uint32) as uint64) * ((v13 as uint32) as uint64))
    v05 ^= v09
    v05 = (v05 >> 24) | (v05 << 40)
    v01 += v05 + (2 * ((v01 as uint32) as uint64) * ((v05 as uint32) as uint64))
    v13 ^= v01
    v13 = (v13 >> 16) | (v13 << 48)
    v09 += v13 + (2 * ((v09 as uint32) as uint64) * ((v13 as uint32) as uint64))
    v05 ^= v09
    v05 = (v05 >> 63) | (v05 << 1)
    v02 += v06 + (2 * ((v02 as uint32) as uint64) * ((v06 as uint32) as uint64))
    v14 ^= v02
    v14 = (v14 >> 32) | (v14 << 32)
    v10 += v14 + (2 * ((v10 as uint32) as uint64) * ((v14 as uint32) as uint64))
    v06 ^= v10
    v06 = (v06 >> 24) | (v06 << 40)
    v02 += v06 + (2 * ((v02 as uint32) as uint64) * ((v06 as uint32) as uint64))
    v14 ^= v02
    v14 = (v14 >> 16) | (v14 << 48)
    v10 += v14 + (2 * ((v10 as uint32) as uint64) * ((v14 as uint32) as uint64))
    v06 ^= v10
    v06 = (v06 >> 63) | (v06 << 1)
    v03 += v07 + (2 * ((v03 as uint32) as uint64) * ((v07 as uint32) as uint64))
    v15 ^= v03
    v15 = (v15 >> 32) | (v15 << 32)
    v11 += v15 + (2 * ((v11 as uint32) as uint64) * ((v15 as uint32) as uint64))
    v07 ^= v11
    v07 = (v07 >> 24) | (v07 << 40)
    v03 += v07 + (2 * ((v03 as uint32) as uint64) * ((v07 as uint32) as uint64))
    v15 ^= v03
    v15 = (v15 >> 16) | (v15 << 48)
    v11 += v15 + (2 * ((v11 as uint32) as uint64) * ((v15 as uint32) as uint64))
    v07 ^= v11
    v07 = (v07 >> 63) | (v07 << 1)
    v00 += v05 + (2 * ((v00 as uint32) as uint64) * ((v05 as uint32) as uint64))
    v15 ^= v00
    v15 = (v15 >> 32) | (v15 << 32)
    v10 += v15 + (2 * ((v10 as uint32) as uint64) * ((v15 as uint32) as uint64))
    v05 ^= v10
    v05 = (v05 >> 24) | (v05 << 40)
    v00 += v05 + (2 * ((v00 as uint32) as uint64) * ((v05 as uint32) as uint64))
    v15 ^= v00
    v15 = (v15 >> 16) | (v15 << 48)
    v10 += v15 + (2 * ((v10 as uint32) as uint64) * ((v15 as uint32) as uint64))
    v05 ^= v10
    v05 = (v05 >> 63) | (v05 << 1)
    v01 += v06 + (2 * ((v01 as uint32) as uint64) * ((v06 as uint32) as uint64))
    v12 ^= v01
    v12 = (v12 >> 32) | (v12 << 32)
    v11 += v12 + (2 * ((v11 as uint32) as uint64) * ((v12 as uint32) as uint64))
    v06 ^= v11
    v06 = (v06 >> 24) | (v06 << 40)
    v01 += v06 + (2 * ((v01 as uint32) as uint64) * ((v06 as uint32) as uint64))
    v12 ^= v01
    v12 = (v12 >> 16) | (v12 << 48)
    v11 += v12 + (2 * ((v11 as uint32) as uint64) * ((v12 as uint32) as uint64))
    v06 ^= v11
    v06 = (v06 >> 63) | (v06 << 1)
    v02 += v07 + (2 * ((v02 as uint32) as uint64) * ((v07 as uint32) as uint64))
    v13 ^= v02
    v13 = (v13 >> 32) | (v13 << 32)
    v08 += v13 + (2 * ((v08 as uint32) as uint64) * ((v13 as uint32) as uint64))
    v07 ^= v08
    v07 = (v07 >> 24) | (v07 << 40)
    v02 += v07 + (2 * ((v02 as uint32) as uint64) * ((v07 as uint32) as uint64))
    v13 ^= v02
    v13 = (v13 >> 16) | (v13 << 48)
    v08 += v13 + (2 * ((v08 as uint32) as uint64) * ((v13 as uint32) as uint64))
    v07 ^= v08
    v07 = (v07 >> 63) | (v07 << 1)
    v03 += v04 + (2 * ((v03 as uint32) as uint64) * ((v04 as uint32) as uint64))
    v14 ^= v03
    v14 = (v14 >> 32) | (v14 << 32)
    v09 += v14 + (2 * ((v09 as uint32) as uint64) * ((v14 as uint32) as uint64))
    v04 ^= v09
    v04 = (v04 >> 24) | (v04 << 40)
    v03 += v04 + (2 * ((v03 as uint32) as uint64) * ((v04 as uint32) as uint64))
    v14 ^= v03
    v14 = (v14 >> 16) | (v14 << 48)
    v09 += v14 + (2 * ((v09 as uint32) as uint64) * ((v14 as uint32) as uint64))
    v04 ^= v09
    v04 = (v04 >> 63) | (v04 << 1)
    (*t00, *t01, *t02, *t03) = (v00, v01, v02, v03)
    (*t04, *t05, *t06, *t07) = (v04, v05, v06, v07)
    (*t08, *t09, *t10, *t11) = (v08, v09, v10, v11)
    (*t12, *t13, *t14, *t15) = (v12, v13, v14, v15)
}
