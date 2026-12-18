// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package md4 implements the MD4 hash algorithm as defined in RFC 1320.
//
// Deprecated: MD4 is cryptographically broken and should only be used
// where compatibility with legacy systems, not security, is the goal. Instead,
// use a secure hash like SHA-256 (from crypto/sha256).

module md4

import crypto
import hash

function init() {
    crypto::register_hash(crypto::MD4, new)
}

// The size of an MD4 checksum in bytes.
export const SIZE = 16

// The blocksize of MD4 in bytes.
export const BLOCK_SIZE = 64

const CHUNK = 64
const INIT0 = 0x67452301
const INIT1 = 0xEFCDAB89
const INIT2 = 0x98BADCFE
const INIT3 = 0x10325476

// digest represents the partial evaluation of a checksum.
struct Digest {
    s: [uint32; 4],
    x: [byte; CHUNK],
    nx: integer,
    len: uint64,
}

export function (mutable d: &Digest).reset() {
    d.s[0] = INIT0
    d.s[1] = INIT1
    d.s[2] = INIT2
    d.s[3] = INIT3
    d.nx = 0
    d.len = 0
}

// New returns a new hash.Hash computing the MD4 checksum.
export function new() -> hash::Hash {
    let d = &Digest {}
    d.reset()
    return d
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
    d.len += (nn as uint64)
    if d.nx > 0 {
        let mutable n = p.length()
        if n > (CHUNK - d.nx) {
            n = CHUNK - d.nx
        }
        {
            let mutable i = 0
            while i < n {
                d.x[d.nx + i] = p[i]
                i += 1
            }
        }
        d.nx += n
        if d.nx == CHUNK {
            block(d, d.x[0..])
            d.nx = 0
        }
        p = p[n..]
    }
    let mutable n_1 = block(d, p)
    p = p[n_1..]
    if p.length() > 0 {
        d.nx = d.x[..].copy_from(p)
    }
    return (nn, nil)
}

export function (d0: &Digest).sum(mutable in: [byte]) -> [byte] {
    let d = &Digest {}
    *d = *d0
    let mutable len_1 = d.len
    let mutable tmp: [byte; 64] = ([byte; 64])::zero()
    tmp[0] = 0x80
    if (len_1 % 64) < 56 {
        d.write(tmp[0..<56 - (len_1 % 64)])
    } else {
        d.write(tmp[0..<(64 + 56) - (len_1 % 64)])
    }
    len_1 <<= 3
    {
        let mutable i = (0 as uint)
        while i < 8 {
            tmp[i] = ((len_1 >> (8 * i)) as byte)
            i += 1
        }
    }
    d.write(tmp[0..<8])
    if d.nx != 0 {
        panic("d.nx != 0")
    }
    for s in d.s {
        in = in.appending(((s >> 0) as byte))
        in = in.appending(((s >> 8) as byte))
        in = in.appending(((s >> 16) as byte))
        in = in.appending(((s >> 24) as byte))
    }
    return in
}
