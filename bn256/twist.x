// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module bn256

import math.big

// twistPoint implements the elliptic curve y²=x³+3/ξ over GF(p²). Points are
// kept in Jacobian form and t=z² when valid. The group G₂ is the set of
// n-torsion points of this curve over GF(p²) (where n = Order)
struct TwistPoint {
    x: &GfP2,
    y: &GfP2,
    z: &GfP2,
    t: &GfP2,
}

let twist_b = &GfP2 { x: big_from_base10("6500054969564660373279643874235990574282535810762300357187714502686418407178"), y: big_from_base10("45500384786952622612957507119651934019977750675336102500314001518804928850249") }

// twistGen is the generator of group G₂.
let twist_gen = &TwistPoint { x: &GfP2 { x: big_from_base10("21167961636542580255011770066570541300993051739349375019639421053990175267184"), y: big_from_base10("64746500191241794695844075326670126197795977525365406531717464316923369116492") }, y: &GfP2 { x: big_from_base10("20666913350058776956210519119118544732556678129809273996262322366050359951122"), y: big_from_base10("17778617556404439934652658462602675281523610326338642107814333856843981424549") }, z: &GfP2 { x: big_from_base10("0"), y: big_from_base10("1") }, t: &GfP2 { x: big_from_base10("0"), y: big_from_base10("1") } }

function new_twist_point(pool: &BnPool) -> &TwistPoint {
    return &TwistPoint { x: new_g_fp2(pool), y: new_g_fp2(pool), z: new_g_fp2(pool), t: new_g_fp2(pool) }
}

export function (c: &TwistPoint).string() -> string {
    return "(" + c.x.string() + ", " + c.y.string() + ", " + c.z.string() + ")"
}

export function (c: &TwistPoint).put(pool: &BnPool) {
    c.x.put(pool)
    c.y.put(pool)
    c.z.put(pool)
    c.t.put(pool)
}

export function (c: &TwistPoint).set(a: &TwistPoint) {
    c.x.set(a.x)
    c.y.set(a.y)
    c.z.set(a.z)
    c.t.set(a.t)
}

// IsOnCurve returns true iff c is on the curve where c must be in affine form.
export function (c: &TwistPoint).is_on_curve() -> boolean {
    let pool = &BnPool {}
    let yy = new_g_fp2(pool).square(c.y, pool)
    let xxx = new_g_fp2(pool).square(c.x, pool)
    xxx.mul(xxx, c.x, pool)
    yy.sub(yy, xxx)
    yy.sub(yy, twist_b)
    yy.minimal()
    return (yy.x.sign() == 0) and (yy.y.sign() == 0)
}

export function (c: &TwistPoint).set_infinity() {
    c.z.set_zero()
}

export function (c: &TwistPoint).is_infinity() -> boolean {
    return c.z.is_zero()
}

export function (c: &TwistPoint).add(a: &TwistPoint, b: &TwistPoint, pool: &BnPool) {
    if a.is_infinity() {
        c.set(b)
        return
    }
    if b.is_infinity() {
        c.set(a)
        return
    }
    let z1z1 = new_g_fp2(pool).square(a.z, pool)
    let z2z2 = new_g_fp2(pool).square(b.z, pool)
    let u1 = new_g_fp2(pool).mul(a.x, z2z2, pool)
    let u2 = new_g_fp2(pool).mul(b.x, z1z1, pool)
    let t = new_g_fp2(pool).mul(b.z, z2z2, pool)
    let s1 = new_g_fp2(pool).mul(a.y, t, pool)
    t.mul(a.z, z1z1, pool)
    let s2 = new_g_fp2(pool).mul(b.y, t, pool)
    let h = new_g_fp2(pool).sub(u2, u1)
    let x_equal = h.is_zero()
    t.add(h, h)
    let i = new_g_fp2(pool).square(t, pool)
    let j = new_g_fp2(pool).mul(h, i, pool)
    t.sub(s2, s1)
    let y_equal = t.is_zero()
    if x_equal and y_equal {
        c.double(a, pool)
        return
    }
    let r = new_g_fp2(pool).add(t, t)
    let v = new_g_fp2(pool).mul(u1, i, pool)
    let t4 = new_g_fp2(pool).square(r, pool)
    t.add(v, v)
    let t6 = new_g_fp2(pool).sub(t4, j)
    c.x.sub(t6, t)
    t.sub(v, c.x)
    t4.mul(s1, j, pool)
    t6.add(t4, t4)
    t4.mul(r, t, pool)
    c.y.sub(t4, t6)
    t.add(a.z, b.z)
    t4.square(t, pool)
    t.sub(t4, z1z1)
    t4.sub(t, z2z2)
    c.z.mul(t4, h, pool)
    z1z1.put(pool)
    z2z2.put(pool)
    u1.put(pool)
    u2.put(pool)
    t.put(pool)
    s1.put(pool)
    s2.put(pool)
    h.put(pool)
    i.put(pool)
    j.put(pool)
    r.put(pool)
    v.put(pool)
    t4.put(pool)
    t6.put(pool)
}

export function (c: &TwistPoint).double(a: &TwistPoint, pool: &BnPool) {
    let a_1 = new_g_fp2(pool).square(a.x, pool)
    let b = new_g_fp2(pool).square(a.y, pool)
    let c_1 = new_g_fp2(pool).square(b, pool)
    let t = new_g_fp2(pool).add(a.x, b)
    let t2 = new_g_fp2(pool).square(t, pool)
    t.sub(t2, a_1)
    t2.sub(t, c_1)
    let d = new_g_fp2(pool).add(t2, t2)
    t.add(a_1, a_1)
    let e = new_g_fp2(pool).add(t, a_1)
    let f = new_g_fp2(pool).square(e, pool)
    t.add(d, d)
    c.x.sub(f, t)
    t.add(c_1, c_1)
    t2.add(t, t)
    t.add(t2, t2)
    c.y.sub(d, c.x)
    t2.mul(e, c.y, pool)
    c.y.sub(t2, t)
    t.mul(a.y, a.z, pool)
    c.z.add(t, t)
    a_1.put(pool)
    b.put(pool)
    c_1.put(pool)
    t.put(pool)
    t2.put(pool)
    d.put(pool)
    e.put(pool)
    f.put(pool)
}

export function (c: &TwistPoint).mul(a: &TwistPoint, scalar: &big::Int, pool: &BnPool) -> &TwistPoint {
    let sum = new_twist_point(pool)
    sum.set_infinity()
    let t = new_twist_point(pool)
    {
        let mutable i = scalar.bit_len()
        while i >= 0 {
            t.double(sum, pool)
            if scalar.bit(i) != 0 {
                sum.add(t, a, pool)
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

// MakeAffine converts c to affine form and returns c. If c is ∞, then it sets
// c to 0 : 1 : 0.
export function (c: &TwistPoint).make_affine(pool: &BnPool) -> &TwistPoint {
    if c.z.is_one() {
        return c
    }
    if c.is_infinity() {
        c.x.set_zero()
        c.y.set_one()
        c.z.set_zero()
        c.t.set_zero()
        return c
    }
    let z_inv = new_g_fp2(pool).invert(c.z, pool)
    let t = new_g_fp2(pool).mul(c.y, z_inv, pool)
    let z_inv2 = new_g_fp2(pool).square(z_inv, pool)
    c.y.mul(t, z_inv2, pool)
    t.mul(c.x, z_inv2, pool)
    c.x.set(t)
    c.z.set_one()
    c.t.set_one()
    z_inv.put(pool)
    t.put(pool)
    z_inv2.put(pool)
    return c
}

export function (c: &TwistPoint).negative(a: &TwistPoint, pool: &BnPool) {
    c.x.set(a.x)
    c.y.set_zero()
    c.y.sub(c.y, a.y)
    c.z.set(a.z)
    c.t.set_zero()
}
