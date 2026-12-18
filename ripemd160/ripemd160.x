// Copyright 2010 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package ripemd160 implements the RIPEMD-160 hash algorithm.
//
// Deprecated: RIPEMD-160 is a legacy hash and should not be used for new
// applications. Also, this package does not and will not provide an optimized
// implementation. Instead, use a modern hash like SHA-256 (from crypto/sha256).

module ripemd160

import crypto
import hash

function init() {
    crypto::register_hash(crypto::RIPEMD160, new)
}

// The size of the checksum in bytes.
export const SIZE = 20

// The block size of the hash algorithm in bytes.
export const BLOCK_SIZE = 64

const S0 = 0x67452301
const S1 = 0xefcdab89
const S2 = 0x98badcfe
const S3 = 0x10325476
const S4 = 0xc3d2e1f0

// digest represents the partial evaluation of a checksum.
struct Digest {
    s: [uint32; 5],
    x: [byte; BLOCK_SIZE],
    nx: integer,
    tc: uint64,
}

export function (mutable d: &Digest).reset() {
    (d.s[0], d.s[1], d.s[2], d.s[3], d.s[4]) = (S0, S1, S2, S3, S4)
    d.nx = 0
    d.tc = 0
}

// New returns a new hash.Hash computing the checksum.
export function new() -> hash::Hash {
    let result = &Digest {}
    result.reset()
    return result
}

export function (d: &Digest).size() -> integer {
    return SIZE
}

export function (d: &Digest).block_size() -> integer {
    return BLOCK_SIZE
}

export function (mutable d: &Digest).write(mutable p: [byte]) -> (integer, Error) {
    let mutable nn: integer = 0
    _ = nn
    nn = p.length()
    d.tc += (nn as uint64)
    if d.nx > 0 {
        let mutable n_2 = p.length()
        if n_2 > (BLOCK_SIZE - d.nx) {
            n_2 = BLOCK_SIZE - d.nx
        }
        {
            let mutable i = 0
            while i < n_2 {
                d.x[d.nx + i] = p[i]
                i += 1
            }
        }
        d.nx += n_2
        if d.nx == BLOCK_SIZE {
            block(d, d.x[0..])
            d.nx = 0
        }
        p = p[n_2..]
    }
    let mutable n_3 = block(d, p)
    p = p[n_3..]
    if p.length() > 0 {
        d.nx = d.x[..].copy_from(p)
    }
    return (nn, nil)
}

export function (d0: &Digest).sum(in: [byte]) -> [byte] {
    let d = *d0
    let mutable tc = d.tc
    let mutable tmp: [byte; 64] = ([byte; 64])::zero()
    tmp[0] = 0x80
    if (tc % 64) < 56 {
        d.write(tmp[0..<56 - (tc % 64)])
    } else {
        d.write(tmp[0..<(64 + 56) - (tc % 64)])
    }
    tc <<= 3
    {
        let mutable i = (0 as uint)
        while i < 8 {
            tmp[i] = ((tc >> (8 * i)) as byte)
            i += 1
        }
    }
    d.write(tmp[0..<8])
    if d.nx != 0 {
        panic("d.nx != 0")
    }
    let mutable digest: [byte; SIZE] = ([byte; SIZE])::zero()
    for (i_1, s) in d.s {
        digest[i_1 * 4] = (s as byte)
        digest[(i_1 * 4) + 1] = ((s >> 8) as byte)
        digest[(i_1 * 4) + 2] = ((s >> 16) as byte)
        digest[(i_1 * 4) + 3] = ((s >> 24) as byte)
    }
    return in.extend(digest[..])
}
