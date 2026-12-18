// Copyright 2014 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module hkdf_test

import bytes
import crypto.rand
import crypto.sha256
import fmt
import io
import "golang.org/x/crypto/hkdf"

// Usage example that expands one master secret into three other
// cryptographically secure keys.
export function example_usage() {
    let hash = sha256::new
    let secret = ([byte]) { 0x00, 0x01, 0x02, 0x03 }
    let salt = ([byte])::with_length(hash().size())
    {
        let (_, err) = rand::read(salt)
        if err != nil {
            panic(err)
        }
    }
    let info = ("hkdf example" as [byte])
    let hkdf_1 = hkdf::new(hash, secret, salt, info)
    let mutable keys: [[byte]] = nil
    {
        let mutable i = 0
        while i < 3 {
            let key = ([byte])::with_length(16)
            {
                let (_, err_1) = io::read_full(hkdf_1, key)
                if err_1 != nil {
                    panic(err_1)
                }
            }
            keys = keys.appending(key)
            i += 1
        }
    }
    for i_1 in 0..<keys.length() {
        fmt::printf("Key #%d: %v\n", i_1 + 1, not bytes::equal(keys[i_1], ([byte])::with_length(16)))
    }
}
