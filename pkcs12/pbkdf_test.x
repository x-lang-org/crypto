// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module pkcs12

import bytes
import testing

export function test_that_pbkdf_works_correctly_for_long_keys(t: &testing::T) {
    let cipher_info = ShaWithTripleDESCBC {}
    let salt = ("\xff\xff\xff\xff\xff\xff\xff\xff" as [byte])
    let (password, _) = bmp_string("sesame")
    let key = cipher_info.derive_key(salt, password, 2048)
    {
        let expected = ("\x7c\xd9\xfd\x3e\x2b\x3b\xe7\x69\x1a\x44\xe3\xbe\xf0\xf9\xea\x0f\xb9\xb8\x97\xd4\xe3\x25\xd9\xd1" as [byte])
        if bytes::compare(key, expected) != 0 {
            t.fatalf("expected key '%x', but found '%x'", expected, key)
        }
    }
}

export function test_that_pbkdf_handles_leading_zeros(t: &testing::T) {
    let key = pbkdf(sha1_sum, 20, 64, ("\xf3\x7e\x05\xb5\x18\x32\x4b\x4b" as [byte]), ("\x00\x00" as [byte]), 2048, 1, 24)
    let expected = ("\x00\xf7\x59\xff\x47\xd1\x4d\xd0\x36\x65\xd5\x94\x3c\xb3\xc4\xa3\x9a\x25\x55\xc0\x2a\xed\x66\xe1" as [byte])
    if bytes::compare(key, expected) != 0 {
        t.fatalf("expected key '%x', but found '%x'", expected, key)
    }
}
