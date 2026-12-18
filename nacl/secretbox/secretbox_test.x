// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module secretbox

import bytes
import crypto.rand
import encoding.hex
import testing

export function test_seal_open(t: &testing::T) {
    let key: [byte; 32] = ([byte; 32])::zero()
    let nonce: [byte; 24] = ([byte; 24])::zero()
    rand::reader.read(key[..])
    rand::reader.read(nonce[..])
    let mutable box: [byte] = nil
    let mutable opened: [byte] = nil
    {
        let mutable msg_len = 0
        while msg_len < 128 {
            let message = ([byte])::with_length(msg_len)
            rand::reader.read(message)
            box = seal(box[..<0], message, &nonce, &key)
            let mutable ok: boolean = false
            (opened, ok) = open(opened[..<0], box, &nonce, &key)
            if not ok {
                t.errorf("%d: failed to open box", msg_len)
                msg_len += 17
                continue
            }
            if not bytes::equal(opened, message) {
                t.errorf("%d: got %x, expected %x", msg_len, opened, message)
                msg_len += 17
                continue
            }
            msg_len += 17
        }
    }
    for i in 0..<box.length() {
        box[i] ^= 0x20
        let (_, mutable ok_1) = open(opened[..<0], box, &nonce, &key)
        if ok_1 {
            t.errorf("box was opened after corrupting byte %d", i)
        }
        box[i] ^= 0x20
    }
}

export function test_secret_box(t: &testing::T) {
    let mutable key: [byte; 32] = ([byte; 32])::zero()
    let mutable nonce: [byte; 24] = ([byte; 24])::zero()
    let mutable message: [byte; 64] = ([byte; 64])::zero()
    for i in 0..<key[..].length() {
        key[i] = 1
    }
    for i_1 in 0..<nonce[..].length() {
        nonce[i_1] = 2
    }
    for i_2 in 0..<message[..].length() {
        message[i_2] = 3
    }
    let box = seal(nil, message[..], &nonce, &key)
    let (expected, _) = hex::decode_string("8442bc313f4626f1359e3b50122b6ce6fe66ddfe7d39d14e637eb4fd5b45beadab55198df6ab5368439792a23c87db70acb6156dc5ef957ac04f6276cf6093b84be77ff0849cc33e34b7254d5a8f65ad")
    if not bytes::equal(box, expected) {
        t.fatalf("box didn't match, got\n%x\n, expected\n%x", box, expected)
    }
}

export function test_append(t: &testing::T) {
    let key: [byte; 32] = ([byte; 32])::zero()
    let nonce: [byte; 24] = ([byte; 24])::zero()
    let message: [byte; 8] = ([byte; 8])::zero()
    let mutable out = ([byte])::with_length(4)
    let mutable box = seal(out, message[..], &nonce, &key)
    if not bytes::equal(box[..<4], out[..<4]) {
        t.fatalf("Seal didn't correctly append")
    }
    out = ([byte])::with_length_and_capacity(4, 100)
    box = seal(out, message[..], &nonce, &key)
    if not bytes::equal(box[..<4], out[..<4]) {
        t.fatalf("Seal didn't correctly append with sufficient capacity.")
    }
}

function benchmark_seal_size(b: &testing::B, size: integer) {
    let message = ([byte])::with_length(size)
    let mutable out = ([byte])::with_length(size + OVERHEAD)
    let nonce: [byte; 24] = ([byte; 24])::zero()
    let key: [byte; 32] = ([byte; 32])::zero()
    b.set_bytes((size as int64))
    b.reset_timer()
    {
        let mutable i = 0
        while i < b.n {
            out = seal(out[..<0], message, &nonce, &key)
            i += 1
        }
    }
}

export function benchmark_seal8_bytes(b: &testing::B) {
    benchmark_seal_size(b, 8)
}

export function benchmark_seal100_bytes(b: &testing::B) {
    benchmark_seal_size(b, 100)
}

export function benchmark_seal1_k(b: &testing::B) {
    benchmark_seal_size(b, 1024)
}

export function benchmark_seal8_k(b: &testing::B) {
    benchmark_seal_size(b, 8192)
}

function benchmark_open_size(b: &testing::B, size: integer) {
    let msg = ([byte])::with_length(size)
    let result = ([byte])::with_length(size)
    let nonce: [byte; 24] = ([byte; 24])::zero()
    let key: [byte; 32] = ([byte; 32])::zero()
    let box = seal(nil, msg, &nonce, &key)
    b.set_bytes((size as int64))
    b.reset_timer()
    {
        let mutable i = 0
        while i < b.n {
            {
                let (_, ok) = open(result[..<0], box, &nonce, &key)
                if not ok {
                    panic("Open failed")
                }
            }
            i += 1
        }
    }
}

export function benchmark_open8_bytes(b: &testing::B) {
    benchmark_open_size(b, 8)
}

export function benchmark_open100_bytes(b: &testing::B) {
    benchmark_open_size(b, 100)
}

export function benchmark_open1_k(b: &testing::B) {
    benchmark_open_size(b, 1024)
}

export function benchmark_open8_k(b: &testing::B) {
    benchmark_open_size(b, 8192)
}
