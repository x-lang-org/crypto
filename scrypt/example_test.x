// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module scrypt_test

import encoding.base64
import fmt
import log
import "golang.org/x/crypto/scrypt"

export function example() {
    let salt = ([byte]) { 0xc8, 0x28, 0xf2, 0x58, 0xa7, 0x6a, 0xad, 0x7b }
    let (dk, err) = scrypt::key(("some password" as [byte]), salt, 1 << 15, 8, 1, 32)
    if err != nil {
        log::fatal(err)
    }
    fmt::println(base64::std_encoding.encode_to_string(dk))
}
