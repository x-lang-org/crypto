// Copyright 2010 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module blowfish

// getNextWord returns the next big-endian uint32 value from the byte slice
// at the given position in a circular manner, updating the position.
function get_next_word(b: [byte], pos: &integer) -> uint32 {
    let mutable w: uint32 = 0
    let mutable j = *pos
    {
        let mutable i = 0
        while i < 4 {
            w = (w << 8) | (b[j] as uint32)
            j += 1
            if j >= b.length() {
                j = 0
            }
            i += 1
        }
    }
    *pos = j
    return w
}

// ExpandKey performs a key expansion on the given *Cipher. Specifically, it
// performs the Blowfish algorithm's key schedule which sets up the *Cipher's
// pi and substitution tables for calls to Encrypt. This is used, primarily,
// by the bcrypt package to reuse the Blowfish key schedule during its
// set up. It's unlikely that you need to use this directly.
export function expand_key(key: [byte], mutable c: &Cipher) {
    let mutable j = 0
    {
        let mutable i = 0
        while i < 18 {
            let mutable d: uint32 = 0
            {
                let mutable k = 0
                while k < 4 {
                    d = (d << 8) | (key[j] as uint32)
                    j += 1
                    if j >= key.length() {
                        j = 0
                    }
                    k += 1
                }
            }
            c.p[i] ^= d
            i += 1
        }
    }
    let mutable l: uint32 = 0
    let mutable r: uint32 = 0
    {
        let mutable i_1 = 0
        while i_1 < 18 {
            (l, r) = encrypt_block(l, r, c)
            (c.p[i_1], c.p[i_1 + 1]) = (l, r)
            i_1 += 2
        }
    }
    {
        let mutable i_2 = 0
        while i_2 < 256 {
            (l, r) = encrypt_block(l, r, c)
            (c.s0[i_2], c.s0[i_2 + 1]) = (l, r)
            i_2 += 2
        }
    }
    {
        let mutable i_3 = 0
        while i_3 < 256 {
            (l, r) = encrypt_block(l, r, c)
            (c.s1[i_3], c.s1[i_3 + 1]) = (l, r)
            i_3 += 2
        }
    }
    {
        let mutable i_4 = 0
        while i_4 < 256 {
            (l, r) = encrypt_block(l, r, c)
            (c.s2[i_4], c.s2[i_4 + 1]) = (l, r)
            i_4 += 2
        }
    }
    {
        let mutable i_5 = 0
        while i_5 < 256 {
            (l, r) = encrypt_block(l, r, c)
            (c.s3[i_5], c.s3[i_5 + 1]) = (l, r)
            i_5 += 2
        }
    }
}

// This is similar to ExpandKey, but folds the salt during the key
// schedule. While ExpandKey is essentially expandKeyWithSalt with an all-zero
// salt passed in, reusing ExpandKey turns out to be a place of inefficiency
// and specializing it here is useful.
function expand_key_with_salt(key: [byte], salt: [byte], mutable c: &Cipher) {
    let mutable j = 0
    {
        let mutable i = 0
        while i < 18 {
            c.p[i] ^= get_next_word(key, &j)
            i += 1
        }
    }
    j = 0
    let mutable l: uint32 = 0
    let mutable r: uint32 = 0
    {
        let mutable i_1 = 0
        while i_1 < 18 {
            l ^= get_next_word(salt, &j)
            r ^= get_next_word(salt, &j)
            (l, r) = encrypt_block(l, r, c)
            (c.p[i_1], c.p[i_1 + 1]) = (l, r)
            i_1 += 2
        }
    }
    {
        let mutable i_2 = 0
        while i_2 < 256 {
            l ^= get_next_word(salt, &j)
            r ^= get_next_word(salt, &j)
            (l, r) = encrypt_block(l, r, c)
            (c.s0[i_2], c.s0[i_2 + 1]) = (l, r)
            i_2 += 2
        }
    }
    {
        let mutable i_3 = 0
        while i_3 < 256 {
            l ^= get_next_word(salt, &j)
            r ^= get_next_word(salt, &j)
            (l, r) = encrypt_block(l, r, c)
            (c.s1[i_3], c.s1[i_3 + 1]) = (l, r)
            i_3 += 2
        }
    }
    {
        let mutable i_4 = 0
        while i_4 < 256 {
            l ^= get_next_word(salt, &j)
            r ^= get_next_word(salt, &j)
            (l, r) = encrypt_block(l, r, c)
            (c.s2[i_4], c.s2[i_4 + 1]) = (l, r)
            i_4 += 2
        }
    }
    {
        let mutable i_5 = 0
        while i_5 < 256 {
            l ^= get_next_word(salt, &j)
            r ^= get_next_word(salt, &j)
            (l, r) = encrypt_block(l, r, c)
            (c.s3[i_5], c.s3[i_5 + 1]) = (l, r)
            i_5 += 2
        }
    }
}

function encrypt_block(l: uint32, r: uint32, c: &Cipher) -> (uint32, uint32) {
    let (mutable xl, mutable xr) = (l, r)
    xl ^= c.p[0]
    xr ^= (((c.s0[((xl >> 24) as byte)] + c.s1[((xl >> 16) as byte)]) ^ c.s2[((xl >> 8) as byte)]) + c.s3[(xl as byte)]) ^ c.p[1]
    xl ^= (((c.s0[((xr >> 24) as byte)] + c.s1[((xr >> 16) as byte)]) ^ c.s2[((xr >> 8) as byte)]) + c.s3[(xr as byte)]) ^ c.p[2]
    xr ^= (((c.s0[((xl >> 24) as byte)] + c.s1[((xl >> 16) as byte)]) ^ c.s2[((xl >> 8) as byte)]) + c.s3[(xl as byte)]) ^ c.p[3]
    xl ^= (((c.s0[((xr >> 24) as byte)] + c.s1[((xr >> 16) as byte)]) ^ c.s2[((xr >> 8) as byte)]) + c.s3[(xr as byte)]) ^ c.p[4]
    xr ^= (((c.s0[((xl >> 24) as byte)] + c.s1[((xl >> 16) as byte)]) ^ c.s2[((xl >> 8) as byte)]) + c.s3[(xl as byte)]) ^ c.p[5]
    xl ^= (((c.s0[((xr >> 24) as byte)] + c.s1[((xr >> 16) as byte)]) ^ c.s2[((xr >> 8) as byte)]) + c.s3[(xr as byte)]) ^ c.p[6]
    xr ^= (((c.s0[((xl >> 24) as byte)] + c.s1[((xl >> 16) as byte)]) ^ c.s2[((xl >> 8) as byte)]) + c.s3[(xl as byte)]) ^ c.p[7]
    xl ^= (((c.s0[((xr >> 24) as byte)] + c.s1[((xr >> 16) as byte)]) ^ c.s2[((xr >> 8) as byte)]) + c.s3[(xr as byte)]) ^ c.p[8]
    xr ^= (((c.s0[((xl >> 24) as byte)] + c.s1[((xl >> 16) as byte)]) ^ c.s2[((xl >> 8) as byte)]) + c.s3[(xl as byte)]) ^ c.p[9]
    xl ^= (((c.s0[((xr >> 24) as byte)] + c.s1[((xr >> 16) as byte)]) ^ c.s2[((xr >> 8) as byte)]) + c.s3[(xr as byte)]) ^ c.p[10]
    xr ^= (((c.s0[((xl >> 24) as byte)] + c.s1[((xl >> 16) as byte)]) ^ c.s2[((xl >> 8) as byte)]) + c.s3[(xl as byte)]) ^ c.p[11]
    xl ^= (((c.s0[((xr >> 24) as byte)] + c.s1[((xr >> 16) as byte)]) ^ c.s2[((xr >> 8) as byte)]) + c.s3[(xr as byte)]) ^ c.p[12]
    xr ^= (((c.s0[((xl >> 24) as byte)] + c.s1[((xl >> 16) as byte)]) ^ c.s2[((xl >> 8) as byte)]) + c.s3[(xl as byte)]) ^ c.p[13]
    xl ^= (((c.s0[((xr >> 24) as byte)] + c.s1[((xr >> 16) as byte)]) ^ c.s2[((xr >> 8) as byte)]) + c.s3[(xr as byte)]) ^ c.p[14]
    xr ^= (((c.s0[((xl >> 24) as byte)] + c.s1[((xl >> 16) as byte)]) ^ c.s2[((xl >> 8) as byte)]) + c.s3[(xl as byte)]) ^ c.p[15]
    xl ^= (((c.s0[((xr >> 24) as byte)] + c.s1[((xr >> 16) as byte)]) ^ c.s2[((xr >> 8) as byte)]) + c.s3[(xr as byte)]) ^ c.p[16]
    xr ^= c.p[17]
    return (xr, xl)
}

function decrypt_block(l: uint32, r: uint32, c: &Cipher) -> (uint32, uint32) {
    let (mutable xl, mutable xr) = (l, r)
    xl ^= c.p[17]
    xr ^= (((c.s0[((xl >> 24) as byte)] + c.s1[((xl >> 16) as byte)]) ^ c.s2[((xl >> 8) as byte)]) + c.s3[(xl as byte)]) ^ c.p[16]
    xl ^= (((c.s0[((xr >> 24) as byte)] + c.s1[((xr >> 16) as byte)]) ^ c.s2[((xr >> 8) as byte)]) + c.s3[(xr as byte)]) ^ c.p[15]
    xr ^= (((c.s0[((xl >> 24) as byte)] + c.s1[((xl >> 16) as byte)]) ^ c.s2[((xl >> 8) as byte)]) + c.s3[(xl as byte)]) ^ c.p[14]
    xl ^= (((c.s0[((xr >> 24) as byte)] + c.s1[((xr >> 16) as byte)]) ^ c.s2[((xr >> 8) as byte)]) + c.s3[(xr as byte)]) ^ c.p[13]
    xr ^= (((c.s0[((xl >> 24) as byte)] + c.s1[((xl >> 16) as byte)]) ^ c.s2[((xl >> 8) as byte)]) + c.s3[(xl as byte)]) ^ c.p[12]
    xl ^= (((c.s0[((xr >> 24) as byte)] + c.s1[((xr >> 16) as byte)]) ^ c.s2[((xr >> 8) as byte)]) + c.s3[(xr as byte)]) ^ c.p[11]
    xr ^= (((c.s0[((xl >> 24) as byte)] + c.s1[((xl >> 16) as byte)]) ^ c.s2[((xl >> 8) as byte)]) + c.s3[(xl as byte)]) ^ c.p[10]
    xl ^= (((c.s0[((xr >> 24) as byte)] + c.s1[((xr >> 16) as byte)]) ^ c.s2[((xr >> 8) as byte)]) + c.s3[(xr as byte)]) ^ c.p[9]
    xr ^= (((c.s0[((xl >> 24) as byte)] + c.s1[((xl >> 16) as byte)]) ^ c.s2[((xl >> 8) as byte)]) + c.s3[(xl as byte)]) ^ c.p[8]
    xl ^= (((c.s0[((xr >> 24) as byte)] + c.s1[((xr >> 16) as byte)]) ^ c.s2[((xr >> 8) as byte)]) + c.s3[(xr as byte)]) ^ c.p[7]
    xr ^= (((c.s0[((xl >> 24) as byte)] + c.s1[((xl >> 16) as byte)]) ^ c.s2[((xl >> 8) as byte)]) + c.s3[(xl as byte)]) ^ c.p[6]
    xl ^= (((c.s0[((xr >> 24) as byte)] + c.s1[((xr >> 16) as byte)]) ^ c.s2[((xr >> 8) as byte)]) + c.s3[(xr as byte)]) ^ c.p[5]
    xr ^= (((c.s0[((xl >> 24) as byte)] + c.s1[((xl >> 16) as byte)]) ^ c.s2[((xl >> 8) as byte)]) + c.s3[(xl as byte)]) ^ c.p[4]
    xl ^= (((c.s0[((xr >> 24) as byte)] + c.s1[((xr >> 16) as byte)]) ^ c.s2[((xr >> 8) as byte)]) + c.s3[(xr as byte)]) ^ c.p[3]
    xr ^= (((c.s0[((xl >> 24) as byte)] + c.s1[((xl >> 16) as byte)]) ^ c.s2[((xl >> 8) as byte)]) + c.s3[(xl as byte)]) ^ c.p[2]
    xl ^= (((c.s0[((xr >> 24) as byte)] + c.s1[((xr >> 16) as byte)]) ^ c.s2[((xr >> 8) as byte)]) + c.s3[(xr as byte)]) ^ c.p[1]
    xr ^= c.p[0]
    return (xr, xl)
}
