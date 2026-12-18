// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package bn256 implements a particular bilinear group.
//
// Bilinear groups are the basis of many of the new cryptographic protocols
// that have been proposed over the past decade. They consist of a triplet of
// groups (G₁, G₂ and GT) such that there exists a function e(g₁ˣ,g₂ʸ)=gTˣʸ
// (where gₓ is a generator of the respective group). That function is called
// a pairing function.
//
// This package specifically implements the Optimal Ate pairing over a 256-bit
// Barreto-Naehrig curve as described in
// http://cryptojedi.org/papers/dclxvi-20100714.pdf. Its output is compatible
// with the implementation described in that paper.
//
// This package previously claimed to operate at a 128-bit security level.
// However, recent improvements in attacks mean that is no longer true. See
// https://moderncrypto.org/mail-archive/curves/2016/000740.html.
//
// Deprecated: due to its weakened security, new systems should not rely on this
// elliptic curve. This package is frozen, and not implemented in constant time.
// There is a more complete implementation at github.com/cloudflare/bn256, but
// note that it suffers from the same security issues of the underlying curve.

module bn256

import crypto.rand
import io
import math.big

// G1 is an abstract cyclic group. The zero value is suitable for use as the
// output of an operation, but cannot be used as an input.
export struct G1 {
    p: &CurvePoint,
}

// RandomG1 returns x and g₁ˣ where x is a random, non-zero number read from r.
export function random_g1(r: io::Reader) -> (&big::Int, &G1, Error) {
    let mutable k: &big::Int = nil
    let mutable err: Error = nil
    loop {
        (k, err) = rand::int_val(r, order)
        if err != nil {
            return (nil, nil, err)
        }
        if k.sign() > 0 {
            break
        }
    }
    return (k, (&G1 {}).scalar_base_mult(k), nil)
}

export function (e: &G1).string() -> string {
    if e.p == nil {
        return "bn256.G1" + new_curve_point(nil).string()
    }
    return "bn256.G1" + e.p.string()
}

// ScalarBaseMult sets e to g*k where g is the generator of the group and
// then returns e.
export function (mutable e: &G1).scalar_base_mult(k: &big::Int) -> &G1 {
    if e.p == nil {
        e.p = new_curve_point(nil)
    }
    e.p.mul(curve_gen, k, &BnPool {})
    return e
}

// ScalarMult sets e to a*k and then returns e.
export function (mutable e: &G1).scalar_mult(a: &G1, k: &big::Int) -> &G1 {
    if e.p == nil {
        e.p = new_curve_point(nil)
    }
    e.p.mul(a.p, k, &BnPool {})
    return e
}

// Add sets e to a+b and then returns e.
//
// Warning: this function is not complete, it fails for a equal to b.
export function (mutable e: &G1).add(a: &G1, b: &G1) -> &G1 {
    if e.p == nil {
        e.p = new_curve_point(nil)
    }
    e.p.add(a.p, b.p, &BnPool {})
    return e
}

// Neg sets e to -a and then returns e.
export function (mutable e: &G1).neg(a: &G1) -> &G1 {
    if e.p == nil {
        e.p = new_curve_point(nil)
    }
    e.p.negative(a.p)
    return e
}

// Marshal converts n to a byte slice.
export function (e: &G1).marshal() -> [byte] {
    const NUM_BYTES = 256 / 8
    if e.p.is_infinity() {
        return ([byte])::with_length(NUM_BYTES * 2)
    }
    e.p.make_affine(nil)
    let x_bytes = (&big::Int {}).mod(e.p.x, p).bytes()
    let y_bytes = (&big::Int {}).mod(e.p.y, p).bytes()
    let ret = ([byte])::with_length(NUM_BYTES * 2)
    ret[(1 * NUM_BYTES) - x_bytes.length()..].copy_from(x_bytes)
    ret[(2 * NUM_BYTES) - y_bytes.length()..].copy_from(y_bytes)
    return ret
}

// Unmarshal sets e to the result of converting the output of Marshal back into
// a group element and then returns e.
export function (mutable e: &G1).unmarshal(m: [byte]) -> (&G1, boolean) {
    const NUM_BYTES = 256 / 8
    if m.length() != (2 * NUM_BYTES) {
        return (nil, false)
    }
    if e.p == nil {
        e.p = new_curve_point(nil)
    }
    e.p.x.set_bytes(m[0 * NUM_BYTES..<1 * NUM_BYTES])
    e.p.y.set_bytes(m[1 * NUM_BYTES..<2 * NUM_BYTES])
    if (e.p.x.sign() == 0) and (e.p.y.sign() == 0) {
        e.p.y.set_int64(1)
        e.p.z.set_int64(0)
        e.p.t.set_int64(0)
    } else {
        e.p.z.set_int64(1)
        e.p.t.set_int64(1)
        if not e.p.is_on_curve() {
            return (nil, false)
        }
    }
    return (e, true)
}

// G2 is an abstract cyclic group. The zero value is suitable for use as the
// output of an operation, but cannot be used as an input.
export struct G2 {
    p: &TwistPoint,
}

// RandomG2 returns x and g₂ˣ where x is a random, non-zero number read from r.
export function random_g2(r: io::Reader) -> (&big::Int, &G2, Error) {
    let mutable k: &big::Int = nil
    let mutable err: Error = nil
    loop {
        (k, err) = rand::int_val(r, order)
        if err != nil {
            return (nil, nil, err)
        }
        if k.sign() > 0 {
            break
        }
    }
    return (k, (&G2 {}).scalar_base_mult(k), nil)
}

export function (e: &G2).string() -> string {
    if e.p == nil {
        return "bn256.G2" + new_twist_point(nil).string()
    }
    return "bn256.G2" + e.p.string()
}

// ScalarBaseMult sets e to g*k where g is the generator of the group and
// then returns out.
export function (mutable e: &G2).scalar_base_mult(k: &big::Int) -> &G2 {
    if e.p == nil {
        e.p = new_twist_point(nil)
    }
    e.p.mul(twist_gen, k, &BnPool {})
    return e
}

// ScalarMult sets e to a*k and then returns e.
export function (mutable e: &G2).scalar_mult(a: &G2, k: &big::Int) -> &G2 {
    if e.p == nil {
        e.p = new_twist_point(nil)
    }
    e.p.mul(a.p, k, &BnPool {})
    return e
}

// Add sets e to a+b and then returns e.
//
// Warning: this function is not complete, it fails for a equal to b.
export function (mutable e: &G2).add(a: &G2, b: &G2) -> &G2 {
    if e.p == nil {
        e.p = new_twist_point(nil)
    }
    e.p.add(a.p, b.p, &BnPool {})
    return e
}

// Marshal converts n into a byte slice.
export function (n: &G2).marshal() -> [byte] {
    const NUM_BYTES = 256 / 8
    if n.p.is_infinity() {
        return ([byte])::with_length(NUM_BYTES * 4)
    }
    n.p.make_affine(nil)
    let xx_bytes = (&big::Int {}).mod(n.p.x.x, p).bytes()
    let xy_bytes = (&big::Int {}).mod(n.p.x.y, p).bytes()
    let yx_bytes = (&big::Int {}).mod(n.p.y.x, p).bytes()
    let yy_bytes = (&big::Int {}).mod(n.p.y.y, p).bytes()
    let ret = ([byte])::with_length(NUM_BYTES * 4)
    ret[(1 * NUM_BYTES) - xx_bytes.length()..].copy_from(xx_bytes)
    ret[(2 * NUM_BYTES) - xy_bytes.length()..].copy_from(xy_bytes)
    ret[(3 * NUM_BYTES) - yx_bytes.length()..].copy_from(yx_bytes)
    ret[(4 * NUM_BYTES) - yy_bytes.length()..].copy_from(yy_bytes)
    return ret
}

// Unmarshal sets e to the result of converting the output of Marshal back into
// a group element and then returns e.
export function (mutable e: &G2).unmarshal(m: [byte]) -> (&G2, boolean) {
    const NUM_BYTES = 256 / 8
    if m.length() != (4 * NUM_BYTES) {
        return (nil, false)
    }
    if e.p == nil {
        e.p = new_twist_point(nil)
    }
    e.p.x.x.set_bytes(m[0 * NUM_BYTES..<1 * NUM_BYTES])
    e.p.x.y.set_bytes(m[1 * NUM_BYTES..<2 * NUM_BYTES])
    e.p.y.x.set_bytes(m[2 * NUM_BYTES..<3 * NUM_BYTES])
    e.p.y.y.set_bytes(m[3 * NUM_BYTES..<4 * NUM_BYTES])
    if (e.p.x.x.sign() == 0) and (e.p.x.y.sign() == 0) and (e.p.y.x.sign() == 0) and (e.p.y.y.sign() == 0) {
        e.p.y.set_one()
        e.p.z.set_zero()
        e.p.t.set_zero()
    } else {
        e.p.z.set_one()
        e.p.t.set_one()
        if not e.p.is_on_curve() {
            return (nil, false)
        }
    }
    return (e, true)
}

// GT is an abstract cyclic group. The zero value is suitable for use as the
// output of an operation, but cannot be used as an input.
export struct GT {
    p: &GfP12,
}

export function (e: &GT).string() -> string {
    if e.p == nil {
        return "bn256.GT" + new_g_fp12(nil).string()
    }
    return "bn256.GT" + e.p.string()
}

// ScalarMult sets e to a*k and then returns e.
export function (mutable e: &GT).scalar_mult(a: &GT, k: &big::Int) -> &GT {
    if e.p == nil {
        e.p = new_g_fp12(nil)
    }
    e.p.exp(a.p, k, &BnPool {})
    return e
}

// Add sets e to a+b and then returns e.
export function (mutable e: &GT).add(a: &GT, b: &GT) -> &GT {
    if e.p == nil {
        e.p = new_g_fp12(nil)
    }
    e.p.mul(a.p, b.p, &BnPool {})
    return e
}

// Neg sets e to -a and then returns e.
export function (mutable e: &GT).neg(a: &GT) -> &GT {
    if e.p == nil {
        e.p = new_g_fp12(nil)
    }
    e.p.invert(a.p, &BnPool {})
    return e
}

// Marshal converts n into a byte slice.
export function (n: &GT).marshal() -> [byte] {
    n.p.minimal()
    let xxx_bytes = n.p.x.x.x.bytes()
    let xxy_bytes = n.p.x.x.y.bytes()
    let xyx_bytes = n.p.x.y.x.bytes()
    let xyy_bytes = n.p.x.y.y.bytes()
    let xzx_bytes = n.p.x.z.x.bytes()
    let xzy_bytes = n.p.x.z.y.bytes()
    let yxx_bytes = n.p.y.x.x.bytes()
    let yxy_bytes = n.p.y.x.y.bytes()
    let yyx_bytes = n.p.y.y.x.bytes()
    let yyy_bytes = n.p.y.y.y.bytes()
    let yzx_bytes = n.p.y.z.x.bytes()
    let yzy_bytes = n.p.y.z.y.bytes()
    const NUM_BYTES = 256 / 8
    let ret = ([byte])::with_length(NUM_BYTES * 12)
    ret[(1 * NUM_BYTES) - xxx_bytes.length()..].copy_from(xxx_bytes)
    ret[(2 * NUM_BYTES) - xxy_bytes.length()..].copy_from(xxy_bytes)
    ret[(3 * NUM_BYTES) - xyx_bytes.length()..].copy_from(xyx_bytes)
    ret[(4 * NUM_BYTES) - xyy_bytes.length()..].copy_from(xyy_bytes)
    ret[(5 * NUM_BYTES) - xzx_bytes.length()..].copy_from(xzx_bytes)
    ret[(6 * NUM_BYTES) - xzy_bytes.length()..].copy_from(xzy_bytes)
    ret[(7 * NUM_BYTES) - yxx_bytes.length()..].copy_from(yxx_bytes)
    ret[(8 * NUM_BYTES) - yxy_bytes.length()..].copy_from(yxy_bytes)
    ret[(9 * NUM_BYTES) - yyx_bytes.length()..].copy_from(yyx_bytes)
    ret[(10 * NUM_BYTES) - yyy_bytes.length()..].copy_from(yyy_bytes)
    ret[(11 * NUM_BYTES) - yzx_bytes.length()..].copy_from(yzx_bytes)
    ret[(12 * NUM_BYTES) - yzy_bytes.length()..].copy_from(yzy_bytes)
    return ret
}

// Unmarshal sets e to the result of converting the output of Marshal back into
// a group element and then returns e.
export function (mutable e: &GT).unmarshal(m: [byte]) -> (&GT, boolean) {
    const NUM_BYTES = 256 / 8
    if m.length() != (12 * NUM_BYTES) {
        return (nil, false)
    }
    if e.p == nil {
        e.p = new_g_fp12(nil)
    }
    e.p.x.x.x.set_bytes(m[0 * NUM_BYTES..<1 * NUM_BYTES])
    e.p.x.x.y.set_bytes(m[1 * NUM_BYTES..<2 * NUM_BYTES])
    e.p.x.y.x.set_bytes(m[2 * NUM_BYTES..<3 * NUM_BYTES])
    e.p.x.y.y.set_bytes(m[3 * NUM_BYTES..<4 * NUM_BYTES])
    e.p.x.z.x.set_bytes(m[4 * NUM_BYTES..<5 * NUM_BYTES])
    e.p.x.z.y.set_bytes(m[5 * NUM_BYTES..<6 * NUM_BYTES])
    e.p.y.x.x.set_bytes(m[6 * NUM_BYTES..<7 * NUM_BYTES])
    e.p.y.x.y.set_bytes(m[7 * NUM_BYTES..<8 * NUM_BYTES])
    e.p.y.y.x.set_bytes(m[8 * NUM_BYTES..<9 * NUM_BYTES])
    e.p.y.y.y.set_bytes(m[9 * NUM_BYTES..<10 * NUM_BYTES])
    e.p.y.z.x.set_bytes(m[10 * NUM_BYTES..<11 * NUM_BYTES])
    e.p.y.z.y.set_bytes(m[11 * NUM_BYTES..<12 * NUM_BYTES])
    return (e, true)
}

// Pair calculates an Optimal Ate pairing.
export function pair(g1: &G1, g2: &G2) -> &GT {
    return &GT { p: optimal_ate(g2.p, g1.p, &BnPool {}) }
}

// bnPool implements a tiny cache of *big.Int objects that's used to reduce the
// number of allocations made during processing.
struct BnPool {
    bns: [&big::Int],
    count_field: integer,
}

export function (mutable pool: &BnPool).get() -> &big::Int {
    if pool == nil {
        return &big::Int {}
    }
    pool.count_field += 1
    let l = pool.bns.length()
    if l == 0 {
        return &big::Int {}
    }
    let bn = pool.bns[l - 1]
    pool.bns = pool.bns[..<l - 1]
    return bn
}

export function (mutable pool: &BnPool).put(bn: &big::Int) {
    if pool == nil {
        return
    }
    pool.bns = pool.bns.appending(bn)
    pool.count_field -= 1
}

export function (pool: &BnPool).count() -> integer {
    return pool.count_field
}
