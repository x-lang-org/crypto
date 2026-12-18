// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module bn256

import math.big

// gfP6 implements the field of size p⁶ as a cubic extension of gfP2 where τ³=ξ
// and ξ=i+3.
struct GfP6 {
    x: &GfP2,
    y: &GfP2,
    z: &GfP2,
}

function new_g_fp6(pool: &BnPool) -> &GfP6 {
    return &GfP6 { x: new_g_fp2(pool), y: new_g_fp2(pool), z: new_g_fp2(pool) }
}

export function (e: &GfP6).string() -> string {
    return "(" + e.x.string() + "," + e.y.string() + "," + e.z.string() + ")"
}

export function (e: &GfP6).put(pool: &BnPool) {
    e.x.put(pool)
    e.y.put(pool)
    e.z.put(pool)
}

export function (e: &GfP6).set(a: &GfP6) -> &GfP6 {
    e.x.set(a.x)
    e.y.set(a.y)
    e.z.set(a.z)
    return e
}

export function (e: &GfP6).set_zero() -> &GfP6 {
    e.x.set_zero()
    e.y.set_zero()
    e.z.set_zero()
    return e
}

export function (e: &GfP6).set_one() -> &GfP6 {
    e.x.set_zero()
    e.y.set_zero()
    e.z.set_one()
    return e
}

export function (e: &GfP6).minimal() {
    e.x.minimal()
    e.y.minimal()
    e.z.minimal()
}

export function (e: &GfP6).is_zero() -> boolean {
    return e.x.is_zero() and e.y.is_zero() and e.z.is_zero()
}

export function (e: &GfP6).is_one() -> boolean {
    return e.x.is_zero() and e.y.is_zero() and e.z.is_one()
}

export function (e: &GfP6).negative(a: &GfP6) -> &GfP6 {
    e.x.negative(a.x)
    e.y.negative(a.y)
    e.z.negative(a.z)
    return e
}

export function (e: &GfP6).frobenius(a: &GfP6, pool: &BnPool) -> &GfP6 {
    e.x.conjugate(a.x)
    e.y.conjugate(a.y)
    e.z.conjugate(a.z)
    e.x.mul(e.x, xi_to2_p_minus2_over3, pool)
    e.y.mul(e.y, xi_to_p_minus1_over3, pool)
    return e
}

// FrobeniusP2 computes (xτ²+yτ+z)^(p²) = xτ^(2p²) + yτ^(p²) + z
export function (e: &GfP6).frobenius_p2(a: &GfP6) -> &GfP6 {
    e.x.mul_scalar(a.x, xi_to2_p_squared_minus2_over3)
    e.y.mul_scalar(a.y, xi_to_p_squared_minus1_over3)
    e.z.set(a.z)
    return e
}

export function (e: &GfP6).add(a: &GfP6, b: &GfP6) -> &GfP6 {
    e.x.add(a.x, b.x)
    e.y.add(a.y, b.y)
    e.z.add(a.z, b.z)
    return e
}

export function (e: &GfP6).sub(a: &GfP6, b: &GfP6) -> &GfP6 {
    e.x.sub(a.x, b.x)
    e.y.sub(a.y, b.y)
    e.z.sub(a.z, b.z)
    return e
}

export function (e: &GfP6).double(a: &GfP6) -> &GfP6 {
    e.x.double(a.x)
    e.y.double(a.y)
    e.z.double(a.z)
    return e
}

export function (e: &GfP6).mul(a: &GfP6, b: &GfP6, pool: &BnPool) -> &GfP6 {
    let v0 = new_g_fp2(pool)
    v0.mul(a.z, b.z, pool)
    let v1 = new_g_fp2(pool)
    v1.mul(a.y, b.y, pool)
    let v2 = new_g_fp2(pool)
    v2.mul(a.x, b.x, pool)
    let t0 = new_g_fp2(pool)
    t0.add(a.x, a.y)
    let t1 = new_g_fp2(pool)
    t1.add(b.x, b.y)
    let tz = new_g_fp2(pool)
    tz.mul(t0, t1, pool)
    tz.sub(tz, v1)
    tz.sub(tz, v2)
    tz.mul_xi(tz, pool)
    tz.add(tz, v0)
    t0.add(a.y, a.z)
    t1.add(b.y, b.z)
    let ty = new_g_fp2(pool)
    ty.mul(t0, t1, pool)
    ty.sub(ty, v0)
    ty.sub(ty, v1)
    t0.mul_xi(v2, pool)
    ty.add(ty, t0)
    t0.add(a.x, a.z)
    t1.add(b.x, b.z)
    let tx = new_g_fp2(pool)
    tx.mul(t0, t1, pool)
    tx.sub(tx, v0)
    tx.add(tx, v1)
    tx.sub(tx, v2)
    e.x.set(tx)
    e.y.set(ty)
    e.z.set(tz)
    t0.put(pool)
    t1.put(pool)
    tx.put(pool)
    ty.put(pool)
    tz.put(pool)
    v0.put(pool)
    v1.put(pool)
    v2.put(pool)
    return e
}

export function (e: &GfP6).mul_scalar(a: &GfP6, b: &GfP2, pool: &BnPool) -> &GfP6 {
    e.x.mul(a.x, b, pool)
    e.y.mul(a.y, b, pool)
    e.z.mul(a.z, b, pool)
    return e
}

export function (e: &GfP6).mul_gfp(a: &GfP6, b: &big::Int) -> &GfP6 {
    e.x.mul_scalar(a.x, b)
    e.y.mul_scalar(a.y, b)
    e.z.mul_scalar(a.z, b)
    return e
}

// MulTau computes τ·(aτ²+bτ+c) = bτ²+cτ+aξ
export function (e: &GfP6).mul_tau(a: &GfP6, pool: &BnPool) {
    let tz = new_g_fp2(pool)
    tz.mul_xi(a.x, pool)
    let ty = new_g_fp2(pool)
    ty.set(a.y)
    e.y.set(a.z)
    e.x.set(ty)
    e.z.set(tz)
    tz.put(pool)
    ty.put(pool)
}

export function (e: &GfP6).square(a: &GfP6, pool: &BnPool) -> &GfP6 {
    let v0 = new_g_fp2(pool).square(a.z, pool)
    let v1 = new_g_fp2(pool).square(a.y, pool)
    let v2 = new_g_fp2(pool).square(a.x, pool)
    let c0 = new_g_fp2(pool).add(a.x, a.y)
    c0.square(c0, pool)
    c0.sub(c0, v1)
    c0.sub(c0, v2)
    c0.mul_xi(c0, pool)
    c0.add(c0, v0)
    let c1 = new_g_fp2(pool).add(a.y, a.z)
    c1.square(c1, pool)
    c1.sub(c1, v0)
    c1.sub(c1, v1)
    let xi_v2 = new_g_fp2(pool).mul_xi(v2, pool)
    c1.add(c1, xi_v2)
    let c2 = new_g_fp2(pool).add(a.x, a.z)
    c2.square(c2, pool)
    c2.sub(c2, v0)
    c2.add(c2, v1)
    c2.sub(c2, v2)
    e.x.set(c2)
    e.y.set(c1)
    e.z.set(c0)
    v0.put(pool)
    v1.put(pool)
    v2.put(pool)
    c0.put(pool)
    c1.put(pool)
    c2.put(pool)
    xi_v2.put(pool)
    return e
}

export function (e: &GfP6).invert(a: &GfP6, pool: &BnPool) -> &GfP6 {
    let t1 = new_g_fp2(pool)
    let a_1 = new_g_fp2(pool)
    a_1.square(a.z, pool)
    t1.mul(a.x, a.y, pool)
    t1.mul_xi(t1, pool)
    a_1.sub(a_1, t1)
    let b = new_g_fp2(pool)
    b.square(a.x, pool)
    b.mul_xi(b, pool)
    t1.mul(a.y, a.z, pool)
    b.sub(b, t1)
    let c = new_g_fp2(pool)
    c.square(a.y, pool)
    t1.mul(a.x, a.z, pool)
    c.sub(c, t1)
    let f = new_g_fp2(pool)
    f.mul(c, a.y, pool)
    f.mul_xi(f, pool)
    t1.mul(a_1, a.z, pool)
    f.add(f, t1)
    t1.mul(b, a.x, pool)
    t1.mul_xi(t1, pool)
    f.add(f, t1)
    f.invert(f, pool)
    e.x.mul(c, f, pool)
    e.y.mul(b, f, pool)
    e.z.mul(a_1, f, pool)
    t1.put(pool)
    a_1.put(pool)
    b.put(pool)
    c.put(pool)
    f.put(pool)
    return e
}
