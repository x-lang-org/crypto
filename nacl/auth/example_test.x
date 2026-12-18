// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module auth_test

import encoding.hex
import fmt
import "golang.org/x/crypto/nacl/auth"

export function example() {
    let (secret_key_bytes, err) = hex::decode_string("6368616e676520746869732070617373776f726420746f206120736563726574")
    if err != nil {
        panic(err)
    }
    let secret_key: [byte; 32] = ([byte; 32])::zero()
    secret_key[..].copy_from(secret_key_bytes)
    let mac = auth::sum(("hello world" as [byte]), &secret_key)
    fmt::printf("%x\n", *mac)
    let result = auth::verify(mac[..], ("hello world" as [byte]), &secret_key)
    fmt::println(result)
    let bad_result = auth::verify(mac[..], ("different message" as [byte]), &secret_key)
    fmt::println(bad_result)
}
