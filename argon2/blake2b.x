// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module argon2

import encoding.binary
import hash
import "golang.org/x/crypto/blake2b"

// blake2bHash computes an arbitrary long hash value of in
// and writes the hash to out.
function blake2b_hash(mutable out: [byte], in: [byte]) {
    let mutable b2: hash::Hash = nil
    {
        let n = out.length()
        if n < blake2b::SIZE {
            (b2, _) = blake2b::new(n, nil)
        } else {
            (b2, _) = blake2b::new512(nil)
        }
    }
    let buffer: [byte; blake2b::SIZE] = ([byte; blake2b::SIZE])::zero()
    binary::little_endian.put_uint32(buffer[..<4], (out.length() as uint32))
    b2.write(buffer[..<4])
    b2.write(in)
    if out.length() <= blake2b::SIZE {
        b2.sum(out[..<0])
        return
    }
    let out_len = out.length()
    b2.sum(buffer[..<0])
    b2.reset()
    out.copy_from(buffer[..<32])
    out = out[32..]
    while out.length() > blake2b::SIZE {
        b2.write(buffer[..])
        b2.sum(buffer[..<0])
        out.copy_from(buffer[..<32])
        out = out[32..]
        b2.reset()
    }
    if (out_len % blake2b::SIZE) > 0 {
        let r = ((out_len + 31) / 32) - 2
        (b2, _) = blake2b::new(out_len - (32 * r), nil)
    }
    b2.write(buffer[..])
    b2.sum(out[..<0])
}
