// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module bcrypt

import encoding.base64

const ALPHABET = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

let bc_encoding = base64::new_encoding(ALPHABET)

function base64_encode(src: [byte]) -> [byte] {
    let mutable n = bc_encoding.encoded_len(src.length())
    let dst = ([byte])::with_length(n)
    bc_encoding.encode(dst, src)
    while dst[n - 1] == '=' {
        n -= 1
    }
    return dst[..<n]
}

function base64_decode(mutable src: [byte]) -> ([byte], Error) {
    let num_of_equals = 4 - (src.length() % 4)
    {
        let mutable i = 0
        while i < num_of_equals {
            src = src.appending('=')
            i += 1
        }
    }
    let dst = ([byte])::with_length(bc_encoding.decoded_len(src.length()))
    let (n, err) = bc_encoding.decode(dst, src)
    if err != nil {
        return (nil, err)
    }
    return (dst[..<n], nil)
}
