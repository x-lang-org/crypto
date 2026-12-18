// Copyright 2010 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module cast5

import bytes
import encoding.hex
import testing

// This test vector is taken from RFC 2144, App B.1.
// Since the other two test vectors are for reduced-round variants, we can't
// use them.
let basic_tests = ([struct { key: string, plain_text: string, cipher_text: string }]) { struct { key: string, plain_text: string, cipher_text: string } { key: "0123456712345678234567893456789a", plain_text: "0123456789abcdef", cipher_text: "238b4fe5847e44b2" } }

export function test_basic(t: &testing::T) {
    for (i, test) in basic_tests {
        let (key, _) = hex::decode_string(test.key)
        let (plain_text, _) = hex::decode_string(test.plain_text)
        let (expected, _) = hex::decode_string(test.cipher_text)
        let (c, err) = new_cipher(key)
        if err != nil {
            t.errorf("#%d: failed to create Cipher: %s", i, err)
            continue
        }
        let cipher_text: [byte; BLOCK_SIZE] = ([byte; BLOCK_SIZE])::zero()
        c.encrypt(cipher_text[..], plain_text)
        if not bytes::equal(cipher_text[..], expected) {
            t.errorf("#%d: got:%x want:%x", i, cipher_text, expected)
        }
        let plain_text_again: [byte; BLOCK_SIZE] = ([byte; BLOCK_SIZE])::zero()
        c.decrypt(plain_text_again[..], cipher_text[..])
        if not bytes::equal(plain_text_again[..], plain_text) {
            t.errorf("#%d: got:%x want:%x", i, plain_text_again, plain_text)
        }
    }
}

// TestFull performs the test specified in RFC 2144, App B.2.
// However, due to the length of time taken, it's disabled here and a more
// limited version is included, below.
export function test_full(t: &testing::T) {
    if testing::short() {
        return
    }
    let (a, b) = iterate(1000000)
    const EXPECTED_A = "eea9d0a249fd3ba6b3436fb89d6dca92"
    const EXPECTED_B = "b2c95eb00c31ad7180ac05b8e83d696e"
    if hex::encode_to_string(a) != EXPECTED_A {
        t.errorf("a: got:%x want:%s", a, EXPECTED_A)
    }
    if hex::encode_to_string(b) != EXPECTED_B {
        t.errorf("b: got:%x want:%s", b, EXPECTED_B)
    }
}

function iterate(iterations: integer) -> ([byte], [byte]) {
    const INIT_VALUE_HEX = "0123456712345678234567893456789a"
    let (init_value, _) = hex::decode_string(INIT_VALUE_HEX)
    let a: [byte; 16] = ([byte; 16])::zero()
    let b: [byte; 16] = ([byte; 16])::zero()
    a[..].copy_from(init_value)
    b[..].copy_from(init_value)
    {
        let mutable i = 0
        while i < iterations {
            let (mutable c, _) = new_cipher(b[..])
            c.encrypt(a[..<8], a[..<8])
            c.encrypt(a[8..], a[8..])
            (c, _) = new_cipher(a[..])
            c.encrypt(b[..<8], b[..<8])
            c.encrypt(b[8..], b[8..])
            i += 1
        }
    }
    return (a[..], b[..])
}

export function test_limited(t: &testing::T) {
    let (a, b) = iterate(1000)
    const EXPECTED_A = "23f73b14b02a2ad7dfb9f2c35644798d"
    const EXPECTED_B = "e5bf37eff14c456a40b21ce369370a9f"
    if hex::encode_to_string(a) != EXPECTED_A {
        t.errorf("a: got:%x want:%s", a, EXPECTED_A)
    }
    if hex::encode_to_string(b) != EXPECTED_B {
        t.errorf("b: got:%x want:%s", b, EXPECTED_B)
    }
}
