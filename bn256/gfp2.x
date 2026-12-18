// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module bn256

import math.big

// gfP2 implements a field of size p² as a quadratic extension of the base
// field where i²=-1.
struct GfP2 {
    x: &big::Int,
    y: &big::Int,
}

function new_g_fp2(pool: &BnPool) -> &GfP2 {
    return &GfP2 { x: pool.get(), y: pool.get() }
}

export function (e: &GfP2).string() -> string {
    let x = (&big::Int {}).mod(e.x, p)
    let y = (&big::Int {}).mod(e.y, p)
    return "(" + x.string() + "," + y.string() + ")"
}

export function (e: &GfP2).put(pool: &BnPool) {
    pool.put(e.x)
    pool.put(e.y)
}

export function (e: &GfP2).set(a: &GfP2) -> &GfP2 {
    e.x.set(a.x)
    e.y.set(a.y)
    return e
}

export function (e: &GfP2).set_zero() -> &GfP2 {
    e.x.set_int64(0)
    e.y.set_int64(0)
    return e
}

export function (e: &GfP2).set_one() -> &GfP2 {
    e.x.set_int64(0)
    e.y.set_int64(1)
    return e
}

export function (e: &GfP2).minimal() {
    if (e.x.sign() < 0) or (e.x.cmp(p) >= 0) {
        e.x.mod(e.x, p)
    }
    if (e.y.sign() < 0) or (e.y.cmp(p) >= 0) {
        e.y.mod(e.y, p)
    }
}

export function (e: &GfP2).is_zero() -> boolean {
    return (e.x.sign() == 0) and (e.y.sign() == 0)
}

export function (e: &GfP2).is_one() -> boolean {
    if e.x.sign() != 0 {
        return false
    }
    let words = e.y.bits()
    return (words.length() == 1) and (words[0] == 1)
}

export function (e: &GfP2).conjugate(a: &GfP2) -> &GfP2 {
    e.y.set(a.y)
    e.x.neg(a.x)
    return e
}

export function (e: &GfP2).negative(a: &GfP2) -> &GfP2 {
    e.x.neg(a.x)
    e.y.neg(a.y)
    return e
}

export function (e: &GfP2).add(a: &GfP2, b: &GfP2) -> &GfP2 {
    e.x.add(a.x, b.x)
    e.y.add(a.y, b.y)
    return e
}

export function (e: &GfP2).sub(a: &GfP2, b: &GfP2) -> &GfP2 {
    e.x.sub(a.x, b.x)
    e.y.sub(a.y, b.y)
    return e
}

export function (e: &GfP2).double(a: &GfP2) -> &GfP2 {
    e.x.lsh(a.x, 1)
    e.y.lsh(a.y, 1)
    return e
}

export function (c: &GfP2).exp(a: &GfP2, power: &big::Int, pool: &BnPool) -> &GfP2 {
    let sum = new_g_fp2(pool)
    sum.set_one()
    let t = new_g_fp2(pool)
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

// See "Multiplication and Squaring in Pairing-Friendly Fields",
// http://eprint.iacr.org/2006/471.pdf
export function (e: &GfP2).mul(a: &GfP2, b: &GfP2, pool: &BnPool) -> &GfP2 {
    let tx = pool.get().mul(a.x, b.y)
    let t = pool.get().mul(b.x, a.y)
    tx.add(tx, t)
    tx.mod(tx, p)
    let ty = pool.get().mul(a.y, b.y)
    t.mul(a.x, b.x)
    ty.sub(ty, t)
    e.y.mod(ty, p)
    e.x.set(tx)
    pool.put(tx)
    pool.put(ty)
    pool.put(t)
    return e
}

export function (e: &GfP2).mul_scalar(a: &GfP2, b: &big::Int) -> &GfP2 {
    e.x.mul(a.x, b)
    e.y.mul(a.y, b)
    return e
}

// MulXi sets e=ξa where ξ=i+3 and then returns e.
export function (e: &GfP2).mul_xi(a: &GfP2, pool: &BnPool) -> &GfP2 {
    let tx = pool.get().lsh(a.x, 1)
    tx.add(tx, a.x)
    tx.add(tx, a.y)
    let ty = pool.get().lsh(a.y, 1)
    ty.add(ty, a.y)
    ty.sub(ty, a.x)
    e.x.set(tx)
    e.y.set(ty)
    pool.put(tx)
    pool.put(ty)
    return e
}

export function (e: &GfP2).square(a: &GfP2, pool: &BnPool) -> &GfP2 {
    let t1 = pool.get().sub(a.y, a.x)
    let t2 = pool.get().add(a.x, a.y)
    let ty = pool.get().mul(t1, t2)
    ty.mod(ty, p)
    t1.mul(a.x, a.y)
    t1.lsh(t1, 1)
    e.x.mod(t1, p)
    e.y.set(ty)
    pool.put(t1)
    pool.put(t2)
    pool.put(ty)
    return e
}

export function (e: &GfP2).invert(a: &GfP2, pool: &BnPool) -> &GfP2 {
    let t = pool.get()
    t.mul(a.y, a.y)
    let t2 = pool.get()
    t2.mul(a.x, a.x)
    t.add(t, t2)
    let inv = pool.get()
    inv.mod_inverse(t, p)
    e.x.neg(a.x)
    e.x.mul(e.x, inv)
    e.x.mod(e.x, p)
    e.y.mul(a.y, inv)
    e.y.mod(e.y, p)
    pool.put(t)
    pool.put(t2)
    pool.put(inv)
    return e
}
