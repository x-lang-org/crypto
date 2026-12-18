// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module secretbox_test

import crypto.rand
import encoding.hex
import fmt
import io
import "golang.org/x/crypto/nacl/secretbox"

export function example() {
    let (secret_key_bytes, err) = hex::decode_string("6368616e676520746869732070617373776f726420746f206120736563726574")
    if err != nil {
        panic(err)
    }
    let secret_key: [byte; 32] = ([byte; 32])::zero()
    secret_key[..].copy_from(secret_key_bytes)
    let nonce: [byte; 24] = ([byte; 24])::zero()
    {
        let (_, err_1) = io::read_full(rand::reader, nonce[..])
        if err_1 != nil {
            panic(err_1)
        }
    }
    let encrypted = secretbox::seal(nonce[..], ("hello world" as [byte]), &nonce, &secret_key)
    let decrypt_nonce: [byte; 24] = ([byte; 24])::zero()
    decrypt_nonce[..].copy_from(encrypted[..<24])
    let (decrypted, ok) = secretbox::open(nil, encrypted[24..], &decrypt_nonce, &secret_key)
    if not ok {
        panic("decryption error")
    }
    fmt::println((decrypted as string))
}
