// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module bn256

import math.big

// curvePoint implements the elliptic curve y²=x³+3. Points are kept in
// Jacobian form and t=z² when valid. G₁ is the set of points of this curve on
// GF(p).
struct CurvePoint {
    x: &big::Int,
    y: &big::Int,
    z: &big::Int,
    t: &big::Int,
}

let curve_b = (&big::Int {}).set_int64(3)

// curveGen is the generator of G₁.
let curve_gen = &CurvePoint { x: (&big::Int {}).set_int64(1), y: (&big::Int {}).set_int64(-2), z: (&big::Int {}).set_int64(1), t: (&big::Int {}).set_int64(1) }

function new_curve_point(pool: &BnPool) -> &CurvePoint {
    return &CurvePoint { x: pool.get(), y: pool.get(), z: pool.get(), t: pool.get() }
}

export function (c: &CurvePoint).string() -> string {
    c.make_affine(&BnPool {})
    return "(" + c.x.string() + ", " + c.y.string() + ")"
}

export function (c: &CurvePoint).put(pool: &BnPool) {
    pool.put(c.x)
    pool.put(c.y)
    pool.put(c.z)
    pool.put(c.t)
}

export function (c: &CurvePoint).set(a: &CurvePoint) {
    c.x.set(a.x)
    c.y.set(a.y)
    c.z.set(a.z)
    c.t.set(a.t)
}

// IsOnCurve returns true iff c is on the curve where c must be in affine form.
export function (c: &CurvePoint).is_on_curve() -> boolean {
    let yy = (&big::Int {}).mul(c.y, c.y)
    let xxx = (&big::Int {}).mul(c.x, c.x)
    xxx.mul(xxx, c.x)
    yy.sub(yy, xxx)
    yy.sub(yy, curve_b)
    if (yy.sign() < 0) or (yy.cmp(p) >= 0) {
        yy.mod(yy, p)
    }
    return yy.sign() == 0
}

export function (c: &CurvePoint).set_infinity() {
    c.z.set_int64(0)
}

export function (c: &CurvePoint).is_infinity() -> boolean {
    return c.z.sign() == 0
}

export function (c: &CurvePoint).add(a: &CurvePoint, b: &CurvePoint, pool: &BnPool) {
    if a.is_infinity() {
        c.set(b)
        return
    }
    if b.is_infinity() {
        c.set(a)
        return
    }
    let z1z1 = pool.get().mul(a.z, a.z)
    z1z1.mod(z1z1, p)
    let z2z2 = pool.get().mul(b.z, b.z)
    z2z2.mod(z2z2, p)
    let u1 = pool.get().mul(a.x, z2z2)
    u1.mod(u1, p)
    let u2 = pool.get().mul(b.x, z1z1)
    u2.mod(u2, p)
    let t = pool.get().mul(b.z, z2z2)
    t.mod(t, p)
    let s1 = pool.get().mul(a.y, t)
    s1.mod(s1, p)
    t.mul(a.z, z1z1)
    t.mod(t, p)
    let s2 = pool.get().mul(b.y, t)
    s2.mod(s2, p)
    let h = pool.get().sub(u2, u1)
    let x_equal = h.sign() == 0
    t.add(h, h)
    let i = pool.get().mul(t, t)
    i.mod(i, p)
    let j = pool.get().mul(h, i)
    j.mod(j, p)
    t.sub(s2, s1)
    let y_equal = t.sign() == 0
    if x_equal and y_equal {
        c.double(a, pool)
        return
    }
    let r = pool.get().add(t, t)
    let v = pool.get().mul(u1, i)
    v.mod(v, p)
    let t4 = pool.get().mul(r, r)
    t4.mod(t4, p)
    t.add(v, v)
    let t6 = pool.get().sub(t4, j)
    c.x.sub(t6, t)
    t.sub(v, c.x)
    t4.mul(s1, j)
    t4.mod(t4, p)
    t6.add(t4, t4)
    t4.mul(r, t)
    t4.mod(t4, p)
    c.y.sub(t4, t6)
    t.add(a.z, b.z)
    t4.mul(t, t)
    t4.mod(t4, p)
    t.sub(t4, z1z1)
    t4.sub(t, z2z2)
    c.z.mul(t4, h)
    c.z.mod(c.z, p)
    pool.put(z1z1)
    pool.put(z2z2)
    pool.put(u1)
    pool.put(u2)
    pool.put(t)
    pool.put(s1)
    pool.put(s2)
    pool.put(h)
    pool.put(i)
    pool.put(j)
    pool.put(r)
    pool.put(v)
    pool.put(t4)
    pool.put(t6)
}

export function (c: &CurvePoint).double(a: &CurvePoint, pool: &BnPool) {
    let a_1 = pool.get().mul(a.x, a.x)
    a_1.mod(a_1, p)
    let b = pool.get().mul(a.y, a.y)
    b.mod(b, p)
    let c_1 = pool.get().mul(b, b)
    c_1.mod(c_1, p)
    let t = pool.get().add(a.x, b)
    let t2 = pool.get().mul(t, t)
    t2.mod(t2, p)
    t.sub(t2, a_1)
    t2.sub(t, c_1)
    let d = pool.get().add(t2, t2)
    t.add(a_1, a_1)
    let e = pool.get().add(t, a_1)
    let f = pool.get().mul(e, e)
    f.mod(f, p)
    t.add(d, d)
    c.x.sub(f, t)
    t.add(c_1, c_1)
    t2.add(t, t)
    t.add(t2, t2)
    c.y.sub(d, c.x)
    t2.mul(e, c.y)
    t2.mod(t2, p)
    c.y.sub(t2, t)
    t.mul(a.y, a.z)
    t.mod(t, p)
    c.z.add(t, t)
    pool.put(a_1)
    pool.put(b)
    pool.put(c_1)
    pool.put(t)
    pool.put(t2)
    pool.put(d)
    pool.put(e)
    pool.put(f)
}

export function (c: &CurvePoint).mul(a: &CurvePoint, scalar: &big::Int, pool: &BnPool) -> &CurvePoint {
    let sum = new_curve_point(pool)
    sum.set_infinity()
    let t = new_curve_point(pool)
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
export function (c: &CurvePoint).make_affine(pool: &BnPool) -> &CurvePoint {
    {
        let words = c.z.bits()
        if (words.length() == 1) and (words[0] == 1) {
            return c
        }
    }
    if c.is_infinity() {
        c.x.set_int64(0)
        c.y.set_int64(1)
        c.z.set_int64(0)
        c.t.set_int64(0)
        return c
    }
    let z_inv = pool.get().mod_inverse(c.z, p)
    let t = pool.get().mul(c.y, z_inv)
    t.mod(t, p)
    let z_inv2 = pool.get().mul(z_inv, z_inv)
    z_inv2.mod(z_inv2, p)
    c.y.mul(t, z_inv2)
    c.y.mod(c.y, p)
    t.mul(c.x, z_inv2)
    t.mod(t, p)
    c.x.set(t)
    c.z.set_int64(1)
    c.t.set_int64(1)
    pool.put(z_inv)
    pool.put(t)
    pool.put(z_inv2)
    return c
}

export function (c: &CurvePoint).negative(a: &CurvePoint) {
    c.x.set(a.x)
    c.y.neg(a.y)
    c.z.set(a.z)
    c.t.set_int64(0)
}
