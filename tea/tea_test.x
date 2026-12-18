// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module tea

import bytes
import testing

// A sample test key for when we just want to initialize a cipher
let test_key = ([byte]) { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF }

// Test that the block size for tea is correct
export function test_blocksize(t: &testing::T) {
    let (c, err) = new_cipher(test_key)
    if err != nil {
        t.fatalf("NewCipher returned error: %s", err)
    }
    {
        let result = c.block_size()
        if result != BLOCK_SIZE {
            t.errorf("cipher.BlockSize returned %d, but expected %d", result, BLOCK_SIZE)
        }
    }
}

// Test that invalid key sizes return an error
export function test_invalid_key_size(t: &testing::T) {
    let key: [byte; KEY_SIZE + 1] = ([byte; KEY_SIZE + 1])::zero()
    {
        let (_, err) = new_cipher(key[..])
        if err == nil {
            t.errorf("invalid key size %d didn't result in an error.", key.length())
        }
    }
    {
        let (_, err_1) = new_cipher(key[..<KEY_SIZE - 1])
        if err_1 == nil {
            t.errorf("invalid key size %d didn't result in an error.", KEY_SIZE - 1)
        }
    }
}

// Test Vectors
struct TeaTest {
    rounds: integer,
    key: [byte],
    plaintext: [byte],
    ciphertext: [byte],
}

let tea_tests = ([TeaTest]) { TeaTest { rounds: NUM_ROUNDS, key: ([byte]) { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 }, plaintext: ([byte]) { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 }, ciphertext: ([byte]) { 0x41, 0xea, 0x3a, 0x0a, 0x94, 0xba, 0xa9, 0x40 } }, TeaTest { rounds: NUM_ROUNDS, key: ([byte]) { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }, plaintext: ([byte]) { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }, ciphertext: ([byte]) { 0x31, 0x9b, 0xbe, 0xfb, 0x01, 0x6a, 0xbd, 0xb2 } }, TeaTest { rounds: 16, key: ([byte]) { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 }, plaintext: ([byte]) { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 }, ciphertext: ([byte]) { 0xed, 0x28, 0x5d, 0xa1, 0x45, 0x5b, 0x33, 0xc1 } } }

// Test encryption
export function test_cipher_encrypt(t: &testing::T) {
    for (i, test) in tea_tests {
        let (c, err) = new_cipher_with_rounds(test.key, test.rounds)
        if err != nil {
            t.fatalf("#%d: NewCipher returned error: %s", i, err)
        }
        let ciphertext: [byte; BLOCK_SIZE] = ([byte; BLOCK_SIZE])::zero()
        c.encrypt(ciphertext[..], test.plaintext)
        if not bytes::equal(ciphertext[..], test.ciphertext) {
            t.errorf("#%d: incorrect ciphertext. Got %x, wanted %x", i, ciphertext, test.ciphertext)
        }
        let plaintext2: [byte; BLOCK_SIZE] = ([byte; BLOCK_SIZE])::zero()
        c.decrypt(plaintext2[..], ciphertext[..])
        if not bytes::equal(plaintext2[..], test.plaintext) {
            t.errorf("#%d: incorrect plaintext. Got %x, wanted %x", i, plaintext2, test.plaintext)
        }
    }
}
