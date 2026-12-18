// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package curve25519 provides an implementation of the X25519 function, which
// performs scalar multiplication on the elliptic curve known as Curve25519
// according to [RFC 7748].
//
// The curve25519 package is a wrapper for the X25519 implementation in the
// crypto/ecdh package. It is [frozen] and is not accepting new features.
//
// [RFC 7748]: https://datatracker.ietf.org/doc/html/rfc7748
// [frozen]: https://go.dev/wiki/Frozen

module curve25519

import crypto.ecdh

// ScalarMult sets dst to the product scalar * point.
//
// Deprecated: when provided a low-order point, ScalarMult will set dst to all
// zeroes, irrespective of the scalar. Instead, use the X25519 function, which
// will return an error.
export function scalar_mult(mutable dst: &[byte; 32], scalar: &[byte; 32], point: &[byte; 32]) {
    {
        let (_, err) = x25519_1(dst, scalar[..], point[..])
        if err != nil {
            for i in 0..<dst.length() {
                dst[i] = 0
            }
        }
    }
}

// ScalarBaseMult sets dst to the product scalar * base where base is the
// standard generator.
//
// It is recommended to use the X25519 function with Basepoint instead, as
// copying into fixed size arrays can lead to unexpected bugs.
export function scalar_base_mult(dst: &[byte; 32], scalar: &[byte; 32]) {
    let curve = ecdh::x25519()
    let (priv, err) = curve.new_private_key(scalar[..])
    if err != nil {
        panic("curve25519: " + err.error())
    }
    dst[..].copy_from(priv.public_key().bytes())
}

// ScalarSize is the size of the scalar input to X25519.
export const SCALAR_SIZE = 32
// PointSize is the size of the point input to X25519.
export const POINT_SIZE = 32

// Basepoint is the canonical Curve25519 generator.
export let mutable basepoint: [byte]

let base_point = ([byte; 32]) { 9 }

function init() {
    basepoint = base_point[..]
}

// X25519 returns the result of the scalar multiplication (scalar * point),
// according to RFC 7748, Section 5. scalar, point and the return value are
// slices of 32 bytes.
//
// scalar can be generated at random, for example with crypto/rand. point should
// be either Basepoint or the output of another X25519 call.
//
// If point is Basepoint (but not if it's a different slice with the same
// contents) a precomputed implementation might be used for performance.
export function x25519(scalar: [byte], point: [byte]) -> ([byte], Error) {
    let dst: [byte; 32] = ([byte; 32])::zero()
    return x25519_1(&dst, scalar, point)
}

function x25519_1(dst: &[byte; 32], scalar: [byte], point: [byte]) -> ([byte], Error) {
    let curve = ecdh::x25519()
    let (pub, mutable err) = curve.new_public_key(point)
    if err != nil {
        return (nil, err)
    }
    let (priv, _tmp) = curve.new_private_key(scalar)
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    let (out, _tmp_1) = priv.ecdh(pub)
    err = _tmp_1
    if err != nil {
        return (nil, err)
    }
    dst[..].copy_from(out)
    return (dst[..], nil)
}
