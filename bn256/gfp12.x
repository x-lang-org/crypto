// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module bn256

import math.big

// gfP12 implements the field of size p¹² as a quadratic extension of gfP6
// where ω²=τ.
struct GfP12 {
    x: &GfP6,
    y: &GfP6,
}

function new_g_fp12(pool: &BnPool) -> &GfP12 {
    return &GfP12 { x: new_g_fp6(pool), y: new_g_fp6(pool) }
}

export function (e: &GfP12).string() -> string {
    return "(" + e.x.string() + "," + e.y.string() + ")"
}

export function (e: &GfP12).put(pool: &BnPool) {
    e.x.put(pool)
    e.y.put(pool)
}

export function (e: &GfP12).set(a: &GfP12) -> &GfP12 {
    e.x.set(a.x)
    e.y.set(a.y)
    return e
}

export function (e: &GfP12).set_zero() -> &GfP12 {
    e.x.set_zero()
    e.y.set_zero()
    return e
}

export function (e: &GfP12).set_one() -> &GfP12 {
    e.x.set_zero()
    e.y.set_one()
    return e
}

export function (e: &GfP12).minimal() {
    e.x.minimal()
    e.y.minimal()
}

export function (e: &GfP12).is_zero() -> boolean {
    e.minimal()
    return e.x.is_zero() and e.y.is_zero()
}

export function (e: &GfP12).is_one() -> boolean {
    e.minimal()
    return e.x.is_zero() and e.y.is_one()
}

export function (e: &GfP12).conjugate(a: &GfP12) -> &GfP12 {
    e.x.negative(a.x)
    e.y.set(a.y)
    return a
}

export function (e: &GfP12).negative(a: &GfP12) -> &GfP12 {
    e.x.negative(a.x)
    e.y.negative(a.y)
    return e
}

// Frobenius computes (xω+y)^p = x^p ω·ξ^((p-1)/6) + y^p
export function (e: &GfP12).frobenius(a: &GfP12, pool: &BnPool) -> &GfP12 {
    e.x.frobenius(a.x, pool)
    e.y.frobenius(a.y, pool)
    e.x.mul_scalar(e.x, xi_to_p_minus1_over6, pool)
    return e
}

// FrobeniusP2 computes (xω+y)^p² = x^p² ω·ξ^((p²-1)/6) + y^p²
export function (e: &GfP12).frobenius_p2(a: &GfP12, pool: &BnPool) -> &GfP12 {
    e.x.frobenius_p2(a.x)
    e.x.mul_gfp(e.x, xi_to_p_squared_minus1_over6)
    e.y.frobenius_p2(a.y)
    return e
}

export function (e: &GfP12).add(a: &GfP12, b: &GfP12) -> &GfP12 {
    e.x.add(a.x, b.x)
    e.y.add(a.y, b.y)
    return e
}

export function (e: &GfP12).sub(a: &GfP12, b: &GfP12) -> &GfP12 {
    e.x.sub(a.x, b.x)
    e.y.sub(a.y, b.y)
    return e
}

export function (e: &GfP12).mul(a: &GfP12, b: &GfP12, pool: &BnPool) -> &GfP12 {
    let tx = new_g_fp6(pool)
    tx.mul(a.x, b.y, pool)
    let t = new_g_fp6(pool)
    t.mul(b.x, a.y, pool)
    tx.add(tx, t)
    let ty = new_g_fp6(pool)
    ty.mul(a.y, b.y, pool)
    t.mul(a.x, b.x, pool)
    t.mul_tau(t, pool)
    e.y.add(ty, t)
    e.x.set(tx)
    tx.put(pool)
    ty.put(pool)
    t.put(pool)
    return e
}

export function (e: &GfP12).mul_scalar(a: &GfP12, b: &GfP6, pool: &BnPool) -> &GfP12 {
    e.x.mul(a.x, b, pool)
    e.y.mul(a.y, b, pool)
    return e
}

export function (c: &GfP12).exp(a: &GfP12, power: &big::Int, pool: &BnPool) -> &GfP12 {
    let sum = new_g_fp12(pool)
    sum.set_one()
    let t = new_g_fp12(pool)
    {
        let mutable i = power.bit_len() - 1
        while i >= 0 {
            t.square(sum, pool)
            if power.bit(i) != 0 {
                sum.mul(t, a, pool)
            } else {
                sum.set(t)
            }
            i -= 1
        }
    }
    c.set(sum)
    sum.put(pool)
    t.put(pool)
    return c
}

export function (e: &GfP12).square(a: &GfP12, pool: &BnPool) -> &GfP12 {
    let v0 = new_g_fp6(pool)
    v0.mul(a.x, a.y, pool)
    let t = new_g_fp6(pool)
    t.mul_tau(a.x, pool)
    t.add(a.y, t)
    let ty = new_g_fp6(pool)
    ty.add(a.x, a.y)
    ty.mul(ty, t, pool)
    ty.sub(ty, v0)
    t.mul_tau(v0, pool)
    ty.sub(ty, t)
    e.y.set(ty)
    e.x.double(v0)
    v0.put(pool)
    t.put(pool)
    ty.put(pool)
    return e
}

export function (e: &GfP12).invert(a: &GfP12, pool: &BnPool) -> &GfP12 {
    let t1 = new_g_fp6(pool)
    let t2 = new_g_fp6(pool)
    t1.square(a.x, pool)
    t2.square(a.y, pool)
    t1.mul_tau(t1, pool)
    t1.sub(t2, t1)
    t2.invert(t1, pool)
    e.x.negative(a.x)
    e.y.set(a.y)
    e.mul_scalar(e, t2, pool)
    t1.put(pool)
    t2.put(pool)
    return e
}
