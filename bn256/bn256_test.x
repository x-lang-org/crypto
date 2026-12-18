// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module bn256

import bytes
import crypto.rand
import math.big
import testing

export function test_g_fp2_invert(t: &testing::T) {
    let pool = &BnPool {}
    let a = new_g_fp2(pool)
    a.x.set_string("23423492374", 10)
    a.y.set_string("12934872398472394827398470", 10)
    let inv = new_g_fp2(pool)
    inv.invert(a, pool)
    let b = new_g_fp2(pool).mul(inv, a, pool)
    if (b.x.int64() != 0) or (b.y.int64() != 1) {
        t.fatalf("bad result for a^-1*a: %s %s", b.x, b.y)
    }
    a.put(pool)
    b.put(pool)
    inv.put(pool)
    {
        let c = pool.count()
        if c > 0 {
            t.errorf("Pool count non-zero: %d\n", c)
        }
    }
}

function is_zero(n: &big::Int) -> boolean {
    return (&big::Int {}).mod(n, p).int64() == 0
}

function is_one(n: &big::Int) -> boolean {
    return (&big::Int {}).mod(n, p).int64() == 1
}

export function test_g_fp6_invert(t: &testing::T) {
    let pool = &BnPool {}
    let a = new_g_fp6(pool)
    a.x.x.set_string("239487238491", 10)
    a.x.y.set_string("2356249827341", 10)
    a.y.x.set_string("082659782", 10)
    a.y.y.set_string("182703523765", 10)
    a.z.x.set_string("978236549263", 10)
    a.z.y.set_string("64893242", 10)
    let inv = new_g_fp6(pool)
    inv.invert(a, pool)
    let b = new_g_fp6(pool).mul(inv, a, pool)
    if not is_zero(b.x.x) or not is_zero(b.x.y) or not is_zero(b.y.x) or not is_zero(b.y.y) or not is_zero(b.z.x) or not is_one(b.z.y) {
        t.fatalf("bad result for a^-1*a: %s", b)
    }
    a.put(pool)
    b.put(pool)
    inv.put(pool)
    {
        let c = pool.count()
        if c > 0 {
            t.errorf("Pool count non-zero: %d\n", c)
        }
    }
}

export function test_g_fp12_invert(t: &testing::T) {
    let pool = &BnPool {}
    let a = new_g_fp12(pool)
    a.x.x.x.set_string("239846234862342323958623", 10)
    a.x.x.y.set_string("2359862352529835623", 10)
    a.x.y.x.set_string("928836523", 10)
    a.x.y.y.set_string("9856234", 10)
    a.x.z.x.set_string("235635286", 10)
    a.x.z.y.set_string("5628392833", 10)
    a.y.x.x.set_string("252936598265329856238956532167968", 10)
    a.y.x.y.set_string("23596239865236954178968", 10)
    a.y.y.x.set_string("95421692834", 10)
    a.y.y.y.set_string("236548", 10)
    a.y.z.x.set_string("924523", 10)
    a.y.z.y.set_string("12954623", 10)
    let inv = new_g_fp12(pool)
    inv.invert(a, pool)
    let b = new_g_fp12(pool).mul(inv, a, pool)
    if not is_zero(b.x.x.x) or not is_zero(b.x.x.y) or not is_zero(b.x.y.x) or not is_zero(b.x.y.y) or not is_zero(b.x.z.x) or not is_zero(b.x.z.y) or not is_zero(b.y.x.x) or not is_zero(b.y.x.y) or not is_zero(b.y.y.x) or not is_zero(b.y.y.y) or not is_zero(b.y.z.x) or not is_one(b.y.z.y) {
        t.fatalf("bad result for a^-1*a: %s", b)
    }
    a.put(pool)
    b.put(pool)
    inv.put(pool)
    {
        let c = pool.count()
        if c > 0 {
            t.errorf("Pool count non-zero: %d\n", c)
        }
    }
}

export function test_curve_impl(t: &testing::T) {
    let pool = &BnPool {}
    let g = &CurvePoint { x: pool.get().set_int64(1), y: pool.get().set_int64(-2), z: pool.get().set_int64(1), t: pool.get().set_int64(0) }
    let x = pool.get().set_int64(32498273234)
    let x_1 = new_curve_point(pool).mul(g, x, pool)
    let y = pool.get().set_int64(98732423523)
    let y_1 = new_curve_point(pool).mul(g, y, pool)
    let s1 = new_curve_point(pool).mul(x_1, y, pool).make_affine(pool)
    let s2 = new_curve_point(pool).mul(y_1, x, pool).make_affine(pool)
    if (s1.x.cmp(s2.x) != 0) or (s2.x.cmp(s1.x) != 0) {
        t.errorf("DH points don't match: (%s, %s) (%s, %s)", s1.x, s1.y, s2.x, s2.y)
    }
    pool.put(x)
    x_1.put(pool)
    pool.put(y)
    y_1.put(pool)
    s1.put(pool)
    s2.put(pool)
    g.put(pool)
    {
        let c = pool.count()
        if c > 0 {
            t.errorf("Pool count non-zero: %d\n", c)
        }
    }
}

export function test_order_g1(t: &testing::T) {
    let g = (&G1 {}).scalar_base_mult(order)
    if not g.p.is_infinity() {
        t.error("G1 has incorrect order")
    }
    let one = (&G1 {}).scalar_base_mult((&big::Int {}).set_int64(1))
    g.add(g, one)
    g.p.make_affine(nil)
    if (g.p.x.cmp(one.p.x) != 0) or (g.p.y.cmp(one.p.y) != 0) {
        t.errorf("1+0 != 1 in G1")
    }
}

export function test_order_g2(t: &testing::T) {
    let g = (&G2 {}).scalar_base_mult(order)
    if not g.p.is_infinity() {
        t.error("G2 has incorrect order")
    }
    let one = (&G2 {}).scalar_base_mult((&big::Int {}).set_int64(1))
    g.add(g, one)
    g.p.make_affine(nil)
    if (g.p.x.x.cmp(one.p.x.x) != 0) or (g.p.x.y.cmp(one.p.x.y) != 0) or (g.p.y.x.cmp(one.p.y.x) != 0) or (g.p.y.y.cmp(one.p.y.y) != 0) {
        t.errorf("1+0 != 1 in G2")
    }
}

export function test_order_gt(t: &testing::T) {
    let gt = pair(&G1 { p: curve_gen }, &G2 { p: twist_gen })
    let g = (&GT {}).scalar_mult(gt, order)
    if not g.p.is_one() {
        t.error("GT has incorrect order")
    }
}

export function test_bilinearity(t: &testing::T) {
    {
        let mutable i = 0
        while i < 2 {
            let (a, p1, _) = random_g1(rand::reader)
            let (b, p2, _) = random_g2(rand::reader)
            let e1 = pair(p1, p2)
            let e2 = pair(&G1 { p: curve_gen }, &G2 { p: twist_gen })
            e2.scalar_mult(e2, a)
            e2.scalar_mult(e2, b)
            let minus_e2 = (&GT {}).neg(e2)
            e1.add(e1, minus_e2)
            if not e1.p.is_one() {
                t.fatalf("bad pairing result: %s", e1)
            }
            i += 1
        }
    }
}

export function test_g1_marshal(t: &testing::T) {
    let g = (&G1 {}).scalar_base_mult((&big::Int {}).set_int64(1))
    let mutable form = g.marshal()
    let (_, mutable ok) = (&G1 {}).unmarshal(form)
    if not ok {
        t.fatalf("failed to unmarshal")
    }
    g.scalar_base_mult(order)
    form = g.marshal()
    let (g2, _tmp) = (&G1 {}).unmarshal(form)
    ok = _tmp
    if not ok {
        t.fatalf("failed to unmarshal ∞")
    }
    if not g2.p.is_infinity() {
        t.fatalf("∞ unmarshaled incorrectly")
    }
}

export function test_g2_marshal(t: &testing::T) {
    let g = (&G2 {}).scalar_base_mult((&big::Int {}).set_int64(1))
    let mutable form = g.marshal()
    let (_, mutable ok) = (&G2 {}).unmarshal(form)
    if not ok {
        t.fatalf("failed to unmarshal")
    }
    g.scalar_base_mult(order)
    form = g.marshal()
    let (g2, _tmp) = (&G2 {}).unmarshal(form)
    ok = _tmp
    if not ok {
        t.fatalf("failed to unmarshal ∞")
    }
    if not g2.p.is_infinity() {
        t.fatalf("∞ unmarshaled incorrectly")
    }
}

export function test_g1_identity(t: &testing::T) {
    let g = (&G1 {}).scalar_base_mult((&big::Int {}).set_int64(0))
    if not g.p.is_infinity() {
        t.error("failure")
    }
}

export function test_g2_identity(t: &testing::T) {
    let g = (&G2 {}).scalar_base_mult((&big::Int {}).set_int64(0))
    if not g.p.is_infinity() {
        t.error("failure")
    }
}

export function test_tripartite_diffie_hellman(t: &testing::T) {
    let (a, _) = rand::int_val(rand::reader, order)
    let (b, _) = rand::int_val(rand::reader, order)
    let (c, _) = rand::int_val(rand::reader, order)
    let (pa, _) = (&G1 {}).unmarshal((&G1 {}).scalar_base_mult(a).marshal())
    let (qa, _) = (&G2 {}).unmarshal((&G2 {}).scalar_base_mult(a).marshal())
    let (pb, _) = (&G1 {}).unmarshal((&G1 {}).scalar_base_mult(b).marshal())
    let (qb, _) = (&G2 {}).unmarshal((&G2 {}).scalar_base_mult(b).marshal())
    let (pc, _) = (&G1 {}).unmarshal((&G1 {}).scalar_base_mult(c).marshal())
    let (qc, _) = (&G2 {}).unmarshal((&G2 {}).scalar_base_mult(c).marshal())
    let k1 = pair(pb, qc)
    k1.scalar_mult(k1, a)
    let k1_bytes = k1.marshal()
    let k2 = pair(pc, qa)
    k2.scalar_mult(k2, b)
    let k2_bytes = k2.marshal()
    let k3 = pair(pa, qb)
    k3.scalar_mult(k3, c)
    let k3_bytes = k3.marshal()
    if not bytes::equal(k1_bytes, k2_bytes) or not bytes::equal(k2_bytes, k3_bytes) {
        t.errorf("keys didn't agree")
    }
}

export function benchmark_pairing(b: &testing::B) {
    {
        let mutable i = 0
        while i < b.n {
            pair(&G1 { p: curve_gen }, &G2 { p: twist_gen })
            i += 1
        }
    }
}
