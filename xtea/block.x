// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

/*
	Implementation adapted from Needham and Wheeler's paper:
	http://www.cix.co.uk/~klockstone/xtea.pdf

	A precalculated look up table is used during encryption/decryption for values that are based purely on the key.
*/

module xtea

// XTEA is based on 64 rounds.
const NUM_ROUNDS = 64

// blockToUint32 reads an 8 byte slice into two uint32s.
// The block is treated as big endian.
function block_to_uint32(src: [byte]) -> (uint32, uint32) {
    let r0 = ((src[0] as uint32) << 24) | ((src[1] as uint32) << 16) | ((src[2] as uint32) << 8) | (src[3] as uint32)
    let r1 = ((src[4] as uint32) << 24) | ((src[5] as uint32) << 16) | ((src[6] as uint32) << 8) | (src[7] as uint32)
    return (r0, r1)
}

// uint32ToBlock writes two uint32s into an 8 byte data block.
// Values are written as big endian.
function uint32_to_block(v0: uint32, v1: uint32, mutable dst: [byte]) {
    dst[0] = ((v0 >> 24) as byte)
    dst[1] = ((v0 >> 16) as byte)
    dst[2] = ((v0 >> 8) as byte)
    dst[3] = (v0 as byte)
    dst[4] = ((v1 >> 24) as byte)
    dst[5] = ((v1 >> 16) as byte)
    dst[6] = ((v1 >> 8) as byte)
    dst[7] = ((v1 >> 0) as byte)
}

// encryptBlock encrypts a single 8 byte block using XTEA.
function encrypt_block(c: &Cipher, dst: [byte], src: [byte]) {
    let (mutable v0, mutable v1) = block_to_uint32(src)
    {
        let mutable i = 0
        while i < NUM_ROUNDS {
            v0 += (((v1 << 4) ^ (v1 >> 5)) + v1) ^ c.table[i]
            i += 1
            v1 += (((v0 << 4) ^ (v0 >> 5)) + v0) ^ c.table[i]
            i += 1
        }
    }
    uint32_to_block(v0, v1, dst)
}

// decryptBlock decrypts a single 8 byte block using XTEA.
function decrypt_block(c: &Cipher, dst: [byte], src: [byte]) {
    let (mutable v0, mutable v1) = block_to_uint32(src)
    {
        let mutable i = NUM_ROUNDS
        while i > 0 {
            i -= 1
            v1 -= (((v0 << 4) ^ (v0 >> 5)) + v0) ^ c.table[i]
            i -= 1
            v0 -= (((v1 << 4) ^ (v1 >> 5)) + v1) ^ c.table[i]
        }
    }
    uint32_to_block(v0, v1, dst)
}
