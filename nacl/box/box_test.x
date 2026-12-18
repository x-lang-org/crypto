// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module box

import bytes
import crypto.rand
import encoding.hex
import testing
import "golang.org/x/crypto/curve25519"
import "golang.org/x/crypto/nacl/secretbox"
import "golang.org/x/crypto/salsa20/salsa"

export function test_seal_open(t: &testing::T) {
    let (public_key1, private_key1, _) = generate_key(rand::reader)
    let (public_key2, private_key2, _) = generate_key(rand::reader)
    if *private_key1 == *private_key2 {
        t.fatalf("private keys are equal!")
    }
    if *public_key1 == *public_key2 {
        t.fatalf("public keys are equal!")
    }
    let message = ("test message" as [byte])
    let nonce: [byte; 24] = ([byte; 24])::zero()
    let mutable box = seal(nil, message, &nonce, public_key1, private_key2)
    let (opened, ok) = open(nil, box, &nonce, public_key2, private_key1)
    if not ok {
        t.fatalf("failed to open box")
    }
    if not bytes::equal(opened, message) {
        t.fatalf("got %x, want %x", opened, message)
    }
    for i in 0..<box.length() {
        box[i] ^= 0x40
        let (_, ok_1) = open(nil, box, &nonce, public_key2, private_key1)
        if ok_1 {
            t.fatalf("opened box with byte %d corrupted", i)
        }
        box[i] ^= 0x40
    }
}

export function test_box(t: &testing::T) {
    let mutable private_key1: [byte; 32] = ([byte; 32])::zero()
    let mutable private_key2: [byte; 32] = ([byte; 32])::zero()
    for i in 0..<private_key1[..].length() {
        private_key1[i] = 1
    }
    for i_1 in 0..<private_key2[..].length() {
        private_key2[i_1] = 2
    }
    let public_key1: [byte; 32] = ([byte; 32])::zero()
    curve25519::scalar_base_mult(&public_key1, &private_key1)
    let mutable message: [byte; 64] = ([byte; 64])::zero()
    for i_2 in 0..<message[..].length() {
        message[i_2] = 3
    }
    let mutable nonce: [byte; 24] = ([byte; 24])::zero()
    for i_3 in 0..<nonce[..].length() {
        nonce[i_3] = 4
    }
    let box = seal(nil, message[..], &nonce, &public_key1, &private_key2)
    let (expected, _) = hex::decode_string("78ea30b19d2341ebbdba54180f821eec265cf86312549bea8a37652a8bb94f07b78a73ed1708085e6ddd0e943bbdeb8755079a37eb31d86163ce241164a47629c0539f330b4914cd135b3855bc2a2dfc")
    if not bytes::equal(box, expected) {
        t.fatalf("box didn't match, got\n%x\n, expected\n%x", box, expected)
    }
}

export function test_seal_open_anonymous(t: &testing::T) {
    let (public_key, private_key, _) = generate_key(rand::reader)
    let message = ("test message" as [byte])
    let (mutable box, mutable err) = seal_anonymous(nil, message, public_key, nil)
    if err != nil {
        t.fatalf("Unexpected error sealing %v", err)
    }
    let (opened, mutable ok) = open_anonymous(nil, box, public_key, private_key)
    if not ok {
        t.fatalf("failed to open box")
    }
    if not bytes::equal(opened, message) {
        t.fatalf("got %x, want %x", opened, message)
    }
    for i in 0..<box.length() {
        box[i] ^= 0x40
        let (_, mutable ok_1) = open_anonymous(nil, box, public_key, private_key)
        if ok_1 {
            t.fatalf("opened box with byte %d corrupted", i)
        }
        box[i] ^= 0x40
    }
    let mutable out = ("hello" as [byte])
    let mutable orig = (nil as [byte]).extend(out)
    (box, err) = seal_anonymous(out, message, public_key, nil)
    if err != nil {
        t.fatalf("Unexpected error sealing %v", err)
    }
    if not bytes::equal(out, orig) {
        t.fatal("expected out to be unchanged")
    }
    if not bytes::has_prefix(box, orig) {
        t.fatal("expected out to be copied to returned slice")
    }
    (_, ok) = open_anonymous(nil, box[out.length()..], public_key, private_key)
    if not ok {
        t.fatalf("failed to open box")
    }
    out = ([byte])::with_capacity(1000).extend(("hello" as [byte]))
    orig = (nil as [byte]).extend(out)
    (box, err) = seal_anonymous(out, message, public_key, nil)
    if err != nil {
        t.fatalf("Unexpected error sealing %v", err)
    }
    if not bytes::equal(out, orig) {
        t.fatal("expected out to be unchanged")
    }
    if &out[0] != &box[0] {
        t.fatal("expected box to point to out")
    }
    (_, ok) = open_anonymous(nil, box[out.length()..], public_key, private_key)
    if not ok {
        t.fatalf("failed to open box")
    }
}

export function test_sealed_box(t: &testing::T) {
    let mutable private_key: [byte; 32] = ([byte; 32])::zero()
    for i in 0..<private_key[..].length() {
        private_key[i] = 1
    }
    let public_key: [byte; 32] = ([byte; 32])::zero()
    curve25519::scalar_base_mult(&public_key, &private_key)
    let mutable message: [byte; 64] = ([byte; 64])::zero()
    for i_1 in 0..<message[..].length() {
        message[i_1] = 3
    }
    let fake_rand = bytes::new_reader(([byte]) { 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5 })
    let (mutable box, err) = seal_anonymous(nil, message[..], &public_key, fake_rand)
    if err != nil {
        t.fatalf("Unexpected error sealing %v", err)
    }
    let (expected, _) = hex::decode_string("50a61409b1ddd0325e9b16b700e719e9772c07000b1bd7786e907c653d20495d2af1697137a53b1b1dfc9befc49b6eeb38f86be720e155eb2be61976d2efb34d67ecd44a6ad634625eb9c288bfc883431a84ab0f5557dfe673aa6f74c19f033e648a947358cfcc606397fa1747d5219a")
    if not bytes::equal(box, expected) {
        t.fatalf("box didn't match, got\n%x\n, expected\n%x", box, expected)
    }
    (box, _) = hex::decode_string("3462e0640728247a6f581e3812850d6edc3dcad1ea5d8184c072f62fb65cb357e27ffa8b76f41656bc66a0882c4d359568410665746d27462a700f01e314f382edd7aae9064879b0f8ba7b88866f88f5e4fbd7649c850541877f9f33ebd25d46d9cbcce09b69a9ba07f0eb1d105d4264")
    let (result, ok) = open_anonymous(nil, box, &public_key, &private_key)
    if not ok {
        t.fatalf("failed to open box")
    }
    if not bytes::equal(result, message[..]) {
        t.fatalf("message didn't match, got\n%x\n, expected\n%x", result, message[..])
    }
}

// lowOrderPoints are some of the Curve25519 points of small order, for which
// X25519 produces an all-zero output regardless of the scalar.
let low_order_points = ([string]) { "0000000000000000000000000000000000000000000000000000000000000000", "0100000000000000000000000000000000000000000000000000000000000000", "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800", "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f" }

export function test_low_order_points(t: &testing::T) {
    let (public_key, private_key, _) = generate_key(rand::reader)
    let message = ("test message" as [byte])
    let nonce: [byte; 24] = ([byte; 24])::zero()
    let zero_shared_key: [byte; 32] = ([byte; 32])::zero()
    salsa::h_salsa20(&zero_shared_key, &zeros, &zero_shared_key, &salsa::sigma)
    let must_panic = function(t_1: &testing::T, name: string, f: () -> unit) {
        t_1.helper()
        defer function() {
            if recover() == nil {
                t_1.errorf("%s did not panic", name)
            }
        }()
        f()
    }
    for p in low_order_points {
        t.run(p, function(t_2: &testing::T) {
            let low_order: [byte; 32] = ([byte; 32])::zero()
            {
                let (_, err) = hex::decode(low_order[..], (p as [byte]))
                if err != nil {
                    t_2.fatal(err)
                }
            }
            must_panic(t_2, "Precompute", function() {
                let shared_key: [byte; 32] = ([byte; 32])::zero()
                precompute(&shared_key, &low_order, private_key)
            })
            must_panic(t_2, "Seal", function() {
                seal(nil, message, &nonce, &low_order, private_key)
            })
            {
                let (_, err_1) = seal_anonymous(nil, message, &low_order, nil)
                if err_1 == nil {
                    t_2.error("SealAnonymous did not return an error")
                }
            }
            let mutable box = secretbox::seal(nil, message, &nonce, &zero_shared_key)
            {
                let (_, ok) = open(nil, box, &nonce, &low_order, private_key)
                if ok {
                    t_2.error("Open accepted a box from a low-order public key")
                }
            }
            let anon_nonce: [byte; 24] = ([byte; 24])::zero()
            {
                let err_2 = seal_nonce(&low_order, public_key, &anon_nonce)
                if err_2 != nil {
                    t_2.fatal(err_2)
                }
            }
            box = secretbox::seal(low_order[..], message, &anon_nonce, &zero_shared_key)
            {
                let (_, ok_1) = open_anonymous(nil, box, public_key, private_key)
                if ok_1 {
                    t_2.error("OpenAnonymous accepted a box with a low-order ephemeral key")
                }
            }
        })
    }
}
