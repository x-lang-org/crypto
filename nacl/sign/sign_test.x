// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module sign

import bytes
import crypto.rand
import encoding.hex
import testing

let (test_signed_message, _) = hex::decode_string("26a0a47f733d02ddb74589b6cbd6f64a7dab1947db79395a1a9e00e4c902c0f185b119897b89b248d16bab4ea781b5a3798d25c2984aec833dddab57e0891e0d68656c6c6f20776f726c64")

let test_message = test_signed_message[OVERHEAD..]

let mutable test_public_key: [byte; 32]

let mutable test_private_key = ([byte; 64]) { 0x98, 0x3c, 0x6a, 0xa6, 0x21, 0xcc, 0xbb, 0xb2, 0xa7, 0xe8, 0x97, 0x94, 0xde, 0x5f, 0xf8, 0x11, 0x8a, 0xf3, 0x33, 0x1a, 0x03, 0x5c, 0x43, 0x99, 0x03, 0x13, 0x2d, 0xd7, 0xb4, 0xc4, 0x8b, 0xb0, 0xf6, 0x33, 0x20, 0xa3, 0x34, 0x8b, 0x7b, 0xe2, 0xfe, 0xb4, 0xe7, 0x3a, 0x54, 0x08, 0x2d, 0xd7, 0x0c, 0xb7, 0xc0, 0xe3, 0xbf, 0x62, 0x6c, 0x55, 0xf0, 0x33, 0x28, 0x52, 0xf8, 0x48, 0x7d, 0xfd }

function init() {
    test_public_key[..].copy_from(test_private_key[32..])
}

export function test_sign(t: &testing::T) {
    let signed_message = sign(nil, test_message, &test_private_key)
    if not bytes::equal(signed_message, test_signed_message) {
        t.fatalf("signed message did not match, got\n%x\n, expected\n%x", signed_message, test_signed_message)
    }
}

export function test_open(t: &testing::T) {
    let (message, mutable ok) = open(nil, test_signed_message, &test_public_key)
    if not ok {
        t.fatalf("valid signed message not successfully verified")
    }
    if not bytes::equal(message, test_message) {
        t.fatalf("message did not match, got\n%x\n, expected\n%x", message, test_message)
    }
    (_, ok) = open(nil, test_signed_message[1..], &test_public_key)
    if ok {
        t.fatalf("invalid signed message successfully verified")
    }
    let mutable bad_message = ([byte])::with_length(test_signed_message.length())
    bad_message.copy_from(test_signed_message)
    bad_message[5] ^= 1
    {
        let (_, mutable ok_1) = open(nil, bad_message, &test_public_key)
        if ok_1 {
            t.fatalf("Open succeeded with a corrupt message")
        }
    }
    let mutable bad_public_key: [byte; 32] = ([byte; 32])::zero()
    bad_public_key[..].copy_from(test_public_key[..])
    bad_public_key[5] ^= 1
    {
        let (_, mutable ok_2) = open(nil, test_signed_message, &bad_public_key)
        if ok_2 {
            t.fatalf("Open succeeded with a corrupt public key")
        }
    }
}

export function test_generate_sign_open(t: &testing::T) {
    let (public_key, private_key, _) = generate_key(rand::reader)
    let signed_message = sign(nil, test_message, private_key)
    let (message, ok) = open(nil, signed_message, public_key)
    if not ok {
        t.fatalf("failed to verify signed message")
    }
    if not bytes::equal(message, test_message) {
        t.fatalf("verified message does not match signed message, got\n%x\n, expected\n%x", message, test_message)
    }
}
