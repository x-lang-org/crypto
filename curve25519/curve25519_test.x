// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module curve25519_test

import bytes
import crypto.rand
import encoding.hex
import testing
import "golang.org/x/crypto/curve25519"

const EXPECTED_HEX = "89161fde887b2b53de549af483940106ecc114d6982daa98256de23bdf77661a"

export function test_x25519_basepoint(t: &testing::T) {
    let mutable x = ([byte])::with_length(32)
    x[0] = 1
    {
        let mutable i = 0
        while i < 200 {
            let mutable err: Error = nil
            (x, err) = curve25519::x25519(x, curve25519::basepoint)
            if err != nil {
                t.fatal(err)
            }
            i += 1
        }
    }
    let result = hex::encode_to_string(x)
    if result != EXPECTED_HEX {
        t.errorf("incorrect result: got %s, want %s", result, EXPECTED_HEX)
    }
}

export function test_low_order_points(t: &testing::T) {
    let scalar = ([byte])::with_length(curve25519::SCALAR_SIZE)
    {
        let (_, err) = rand::read(scalar)
        if err != nil {
            t.fatal(err)
        }
    }
    for (i, p) in low_order_points {
        let (out, err_1) = curve25519::x25519(scalar, p)
        if err_1 == nil {
            t.errorf("%d: expected error, got nil", i)
        }
        if out != nil {
            t.errorf("%d: expected nil output, got %x", i, out)
        }
    }
}

export function test_test_vectors(t: &testing::T) {
    t.run("Legacy", function(t_1: &testing::T) {
        test_test_vectors_1(t_1, curve25519::scalar_mult)
    })
    t.run("X25519", function(t_2: &testing::T) {
        test_test_vectors_1(t_2, function(dst: &[byte; 32], scalar: &[byte; 32], point: &[byte; 32]) {
            let (out, err) = curve25519::x25519(scalar[..], point[..])
            if err != nil {
                t_2.fatal(err)
            }
            dst[..].copy_from(out)
        })
    })
}

function test_test_vectors_1(t: &testing::T, scalar_mult: (dst: &[byte; 32], scalar: &[byte; 32], point: &[byte; 32]) -> unit) {
    for tv in test_vectors {
        let got: [byte; 32] = ([byte; 32])::zero()
        scalar_mult(&got, &tv.in, &tv.base)
        if not bytes::equal(got[..], tv.expect[..]) {
            t.logf("    in = %x", tv.in)
            t.logf("  base = %x", tv.base)
            t.logf("   got = %x", got)
            t.logf("expect = %x", tv.expect)
            t.fail()
        }
    }
}

// TestHighBitIgnored tests the following requirement in RFC 7748:
//
//	When receiving such an array, implementations of X25519 (but not X448) MUST
//	mask the most significant bit in the final byte.
//
// Regression test for issue #30095.
export function test_high_bit_ignored(t: &testing::T) {
    let s: [byte; 32] = ([byte; 32])::zero()
    let mutable u: [byte; 32] = ([byte; 32])::zero()
    rand::read(s[..])
    rand::read(u[..])
    let hi0: [byte; 32] = ([byte; 32])::zero()
    let hi1: [byte; 32] = ([byte; 32])::zero()
    u[31] &= 0x7f
    curve25519::scalar_mult(&hi0, &s, &u)
    u[31] |= 0x80
    curve25519::scalar_mult(&hi1, &s, &u)
    if not bytes::equal(hi0[..], hi1[..]) {
        t.errorf("high bit of group point should not affect result")
    }
}

let mutable benchmark_sink: byte

export function benchmark_x25519_basepoint(b: &testing::B) {
    let scalar = ([byte])::with_length(curve25519::SCALAR_SIZE)
    {
        let (_, err) = rand::read(scalar)
        if err != nil {
            b.fatal(err)
        }
    }
    b.reset_timer()
    {
        let mutable i = 0
        while i < b.n {
            let (out, err_1) = curve25519::x25519(scalar, curve25519::basepoint)
            if err_1 != nil {
                b.fatal(err_1)
            }
            benchmark_sink ^= out[0]
            i += 1
        }
    }
}

export function benchmark_x25519(b: &testing::B) {
    let scalar = ([byte])::with_length(curve25519::SCALAR_SIZE)
    {
        let (_, err) = rand::read(scalar)
        if err != nil {
            b.fatal(err)
        }
    }
    let (point, err_1) = curve25519::x25519(scalar, curve25519::basepoint)
    if err_1 != nil {
        b.fatal(err_1)
    }
    {
        let (_, err_2) = rand::read(scalar)
        if err_2 != nil {
            b.fatal(err_2)
        }
    }
    b.reset_timer()
    {
        let mutable i = 0
        while i < b.n {
            let (out, err_3) = curve25519::x25519(scalar, point)
            if err_3 != nil {
                b.fatal(err_3)
            }
            benchmark_sink ^= out[0]
            i += 1
        }
    }
}
