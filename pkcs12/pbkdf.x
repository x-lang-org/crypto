// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module pkcs12

import bytes
import crypto.sha1
import math.big

let one = big::new_int(1)

// sha1Sum returns the SHA-1 hash of in.
function sha1_sum(in: [byte]) -> [byte] {
    let sum = sha1::sum(in)
    return sum[..]
}

// fillWithRepeats returns v*ceiling(len(pattern) / v) bytes consisting of
// repeats of pattern.
function fill_with_repeats(pattern: [byte], v: integer) -> [byte] {
    if pattern.length() == 0 {
        return nil
    }
    let output_len = v * (((pattern.length() + v) - 1) / v)
    return bytes::repeat(pattern, ((output_len + pattern.length()) - 1) / pattern.length())[..<output_len]
}

function pbkdf(hash: ([byte]) -> [byte], u: integer, v: integer, salt: [byte], password: [byte], r: integer, id: byte, size: integer) -> [byte] {
    let mutable d: [byte] = nil
    {
        let mutable i = 0
        while i < v {
            d = d.appending(id)
            i += 1
        }
    }
    let s = fill_with_repeats(salt, v)
    let p = fill_with_repeats(password, v)
    let i_1 = s.extend(p)
    let c = ((size + u) - 1) / u
    let a = ([byte])::with_length(c * 20)
    let mutable ij_buf: [byte] = nil
    {
        let mutable i_2 = 0
        while i_2 < c {
            let mutable ai = hash(d.extend(i_1))
            {
                let mutable j = 1
                while j < r {
                    ai = hash(ai)
                    j += 1
                }
            }
            a[i_2 * 20..].copy_from(ai[..])
            if i_2 < (c - 1) {
                let mutable b: [byte] = nil
                while b.length() < v {
                    b = b.extend(ai[..])
                }
                b = b[..<v]
                {
                    let bbi = (&big::Int {}).set_bytes(b)
                    let ij = &big::Int {}
                    {
                        let mutable j_1 = 0
                        while j_1 < (i_1.length() / v) {
                            ij.set_bytes(i_1[j_1 * v..<(j_1 + 1) * v])
                            ij.add(ij, bbi)
                            ij.add(ij, one)
                            let mutable ijb = ij.bytes()
                            if ijb.length() > v {
                                ijb = ijb[ijb.length() - v..]
                            }
                            if ijb.length() < v {
                                if ij_buf == nil {
                                    ij_buf = ([byte])::with_length(v)
                                }
                                let bytes_short = v - ijb.length()
                                {
                                    let mutable i_3 = 0
                                    while i_3 < bytes_short {
                                        ij_buf[i_3] = 0
                                        i_3 += 1
                                    }
                                }
                                ij_buf[bytes_short..].copy_from(ijb)
                                ijb = ij_buf
                            }
                            i_1[j_1 * v..<(j_1 + 1) * v].copy_from(ijb)
                            j_1 += 1
                        }
                    }
                }
            }
            i_2 += 1
        }
    }
    return a[..<size]
}
