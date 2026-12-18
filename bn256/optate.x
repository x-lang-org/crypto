// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module bn256

function line_function_add(r: &TwistPoint, p_1: &TwistPoint, q: &CurvePoint, r2: &GfP2, pool: &BnPool) -> (&GfP2, &GfP2, &GfP2, &TwistPoint) {
    let mutable a: &GfP2 = nil
    _ = a
    let mutable b: &GfP2 = nil
    _ = b
    let mutable c: &GfP2 = nil
    _ = c
    let mutable r_out: &TwistPoint = nil
    _ = r_out
    let b_1 = new_g_fp2(pool).mul(p_1.x, r.t, pool)
    let d = new_g_fp2(pool).add(p_1.y, r.z)
    d.square(d, pool)
    d.sub(d, r2)
    d.sub(d, r.t)
    d.mul(d, r.t, pool)
    let h = new_g_fp2(pool).sub(b_1, r.x)
    let i = new_g_fp2(pool).square(h, pool)
    let e = new_g_fp2(pool).add(i, i)
    e.add(e, e)
    let j = new_g_fp2(pool).mul(h, e, pool)
    let l1 = new_g_fp2(pool).sub(d, r.y)
    l1.sub(l1, r.y)
    let v = new_g_fp2(pool).mul(r.x, e, pool)
    r_out = new_twist_point(pool)
    r_out.x.square(l1, pool)
    r_out.x.sub(r_out.x, j)
    r_out.x.sub(r_out.x, v)
    r_out.x.sub(r_out.x, v)
    r_out.z.add(r.z, h)
    r_out.z.square(r_out.z, pool)
    r_out.z.sub(r_out.z, r.t)
    r_out.z.sub(r_out.z, i)
    let t = new_g_fp2(pool).sub(v, r_out.x)
    t.mul(t, l1, pool)
    let t2 = new_g_fp2(pool).mul(r.y, j, pool)
    t2.add(t2, t2)
    r_out.y.sub(t, t2)
    r_out.t.square(r_out.z, pool)
    t.add(p_1.y, r_out.z)
    t.square(t, pool)
    t.sub(t, r2)
    t.sub(t, r_out.t)
    t2.mul(l1, p_1.x, pool)
    t2.add(t2, t2)
    a = new_g_fp2(pool)
    a.sub(t2, t)
    c = new_g_fp2(pool)
    c.mul_scalar(r_out.z, q.y)
    c.add(c, c)
    b = new_g_fp2(pool)
    b.set_zero()
    b.sub(b, l1)
    b.mul_scalar(b, q.x)
    b.add(b, b)
    b_1.put(pool)
    d.put(pool)
    h.put(pool)
    i.put(pool)
    e.put(pool)
    j.put(pool)
    l1.put(pool)
    v.put(pool)
    t.put(pool)
    t2.put(pool)
    return (a, b, c, r_out)
}

function line_function_double(r: &TwistPoint, q: &CurvePoint, pool: &BnPool) -> (&GfP2, &GfP2, &GfP2, &TwistPoint) {
    let mutable a: &GfP2 = nil
    _ = a
    let mutable b: &GfP2 = nil
    _ = b
    let mutable c: &GfP2 = nil
    _ = c
    let mutable r_out: &TwistPoint = nil
    _ = r_out
    let a_1 = new_g_fp2(pool).square(r.x, pool)
    let b_1 = new_g_fp2(pool).square(r.y, pool)
    let c_1 = new_g_fp2(pool).square(b_1, pool)
    let d = new_g_fp2(pool).add(r.x, b_1)
    d.square(d, pool)
    d.sub(d, a_1)
    d.sub(d, c_1)
    d.add(d, d)
    let e = new_g_fp2(pool).add(a_1, a_1)
    e.add(e, a_1)
    let g = new_g_fp2(pool).square(e, pool)
    r_out = new_twist_point(pool)
    r_out.x.sub(g, d)
    r_out.x.sub(r_out.x, d)
    r_out.z.add(r.y, r.z)
    r_out.z.square(r_out.z, pool)
    r_out.z.sub(r_out.z, b_1)
    r_out.z.sub(r_out.z, r.t)
    r_out.y.sub(d, r_out.x)
    r_out.y.mul(r_out.y, e, pool)
    let t = new_g_fp2(pool).add(c_1, c_1)
    t.add(t, t)
    t.add(t, t)
    r_out.y.sub(r_out.y, t)
    r_out.t.square(r_out.z, pool)
    t.mul(e, r.t, pool)
    t.add(t, t)
    b = new_g_fp2(pool)
    b.set_zero()
    b.sub(b, t)
    b.mul_scalar(b, q.x)
    a = new_g_fp2(pool)
    a.add(r.x, e)
    a.square(a, pool)
    a.sub(a, a_1)
    a.sub(a, g)
    t.add(b_1, b_1)
    t.add(t, t)
    a.sub(a, t)
    c = new_g_fp2(pool)
    c.mul(r_out.z, r.t, pool)
    c.add(c, c)
    c.mul_scalar(c, q.y)
    a_1.put(pool)
    b_1.put(pool)
    c_1.put(pool)
    d.put(pool)
    e.put(pool)
    g.put(pool)
    t.put(pool)
    return (a, b, c, r_out)
}

function mul_line(ret: &GfP12, a: &GfP2, b: &GfP2, c: &GfP2, pool: &BnPool) {
    let a2 = new_g_fp6(pool)
    a2.x.set_zero()
    a2.y.set(a)
    a2.z.set(b)
    a2.mul(a2, ret.x, pool)
    let t3 = new_g_fp6(pool).mul_scalar(ret.y, c, pool)
    let t = new_g_fp2(pool)
    t.add(b, c)
    let t2 = new_g_fp6(pool)
    t2.x.set_zero()
    t2.y.set(a)
    t2.z.set(t)
    ret.x.add(ret.x, ret.y)
    ret.y.set(t3)
    ret.x.mul(ret.x, t2, pool)
    ret.x.sub(ret.x, a2)
    ret.x.sub(ret.x, ret.y)
    a2.mul_tau(a2, pool)
    ret.y.add(ret.y, a2)
    a2.put(pool)
    t3.put(pool)
    t2.put(pool)
    t.put(pool)
}

// sixuPlus2NAF is 6u+2 in non-adjacent form.
let sixu_plus2_naf = ([int8]) { 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0, 0, -1, 0, 1, 0, 1, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, -1, 0, 1, 0, 0, 0, 1, 0, -1, 0, 0, 0, -1, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, -1, 0, -1, 0, 0, 0, 0, 1, 0, 0, 0, 1 }

// miller implements the Miller loop for calculating the Optimal Ate pairing.
// See algorithm 1 from http://cryptojedi.org/papers/dclxvi-20100714.pdf
function miller(q: &TwistPoint, p_1: &CurvePoint, pool: &BnPool) -> &GfP12 {
    let ret = new_g_fp12(pool)
    ret.set_one()
    let a_affine = new_twist_point(pool)
    a_affine.set(q)
    a_affine.make_affine(pool)
    let b_affine = new_curve_point(pool)
    b_affine.set(p_1)
    b_affine.make_affine(pool)
    let minus_a = new_twist_point(pool)
    minus_a.negative(a_affine, pool)
    let mutable r = new_twist_point(pool)
    r.set(a_affine)
    let r2 = new_g_fp2(pool)
    r2.square(a_affine.y, pool)
    {
        let mutable i = sixu_plus2_naf.length() - 1
        while i > 0 {
            let (mutable a, mutable b, mutable c, mutable new_r) = line_function_double(r, b_affine, pool)
            if i != (sixu_plus2_naf.length() - 1) {
                ret.square(ret, pool)
            }
            mul_line(ret, a, b, c, pool)
            a.put(pool)
            b.put(pool)
            c.put(pool)
            r.put(pool)
            r = new_r
            when sixu_plus2_naf[i - 1] is {
                1 => {
                    (a, b, c, new_r) = line_function_add(r, a_affine, b_affine, r2, pool)
                }
                -1 => {
                    (a, b, c, new_r) = line_function_add(r, minus_a, b_affine, r2, pool)
                }
                _ => {
                    i -= 1
                    continue
                }
            }
            mul_line(ret, a, b, c, pool)
            a.put(pool)
            b.put(pool)
            c.put(pool)
            r.put(pool)
            r = new_r
            i -= 1
        }
    }
    let q1 = new_twist_point(pool)
    q1.x.conjugate(a_affine.x)
    q1.x.mul(q1.x, xi_to_p_minus1_over3, pool)
    q1.y.conjugate(a_affine.y)
    q1.y.mul(q1.y, xi_to_p_minus1_over2, pool)
    q1.z.set_one()
    q1.t.set_one()
    let minus_q2 = new_twist_point(pool)
    minus_q2.x.mul_scalar(a_affine.x, xi_to_p_squared_minus1_over3)
    minus_q2.y.set(a_affine.y)
    minus_q2.z.set_one()
    minus_q2.t.set_one()
    r2.square(q1.y, pool)
    let (mutable a_1, mutable b_1, mutable c_1, mutable new_r_1) = line_function_add(r, q1, b_affine, r2, pool)
    mul_line(ret, a_1, b_1, c_1, pool)
    a_1.put(pool)
    b_1.put(pool)
    c_1.put(pool)
    r.put(pool)
    r = new_r_1
    r2.square(minus_q2.y, pool)
    (a_1, b_1, c_1, new_r_1) = line_function_add(r, minus_q2, b_affine, r2, pool)
    mul_line(ret, a_1, b_1, c_1, pool)
    a_1.put(pool)
    b_1.put(pool)
    c_1.put(pool)
    r.put(pool)
    r = new_r_1
    a_affine.put(pool)
    b_affine.put(pool)
    minus_a.put(pool)
    r.put(pool)
    r2.put(pool)
    return ret
}

// finalExponentiation computes the (p¹²-1)/Order-th power of an element of
// GF(p¹²) to obtain an element of GT (steps 13-15 of algorithm 1 from
// http://cryptojedi.org/papers/dclxvi-20100714.pdf)
function final_exponentiation(in: &GfP12, pool: &BnPool) -> &GfP12 {
    let t1 = new_g_fp12(pool)
    t1.x.negative(in.x)
    t1.y.set(in.y)
    let inv = new_g_fp12(pool)
    inv.invert(in, pool)
    t1.mul(t1, inv, pool)
    let t2 = new_g_fp12(pool).frobenius_p2(t1, pool)
    t1.mul(t1, t2, pool)
    let fp = new_g_fp12(pool).frobenius(t1, pool)
    let fp2 = new_g_fp12(pool).frobenius_p2(t1, pool)
    let fp3 = new_g_fp12(pool).frobenius(fp2, pool)
    let (fu, fu2, fu3) = (new_g_fp12(pool), new_g_fp12(pool), new_g_fp12(pool))
    fu.exp(t1, u, pool)
    fu2.exp(fu, u, pool)
    fu3.exp(fu2, u, pool)
    let y3 = new_g_fp12(pool).frobenius(fu, pool)
    let fu2p = new_g_fp12(pool).frobenius(fu2, pool)
    let fu3p = new_g_fp12(pool).frobenius(fu3, pool)
    let y2 = new_g_fp12(pool).frobenius_p2(fu2, pool)
    let y0 = new_g_fp12(pool)
    y0.mul(fp, fp2, pool)
    y0.mul(y0, fp3, pool)
    let (y1, y4, y5) = (new_g_fp12(pool), new_g_fp12(pool), new_g_fp12(pool))
    y1.conjugate(t1)
    y5.conjugate(fu2)
    y3.conjugate(y3)
    y4.mul(fu, fu2p, pool)
    y4.conjugate(y4)
    let y6 = new_g_fp12(pool)
    y6.mul(fu3, fu3p, pool)
    y6.conjugate(y6)
    let t0 = new_g_fp12(pool)
    t0.square(y6, pool)
    t0.mul(t0, y4, pool)
    t0.mul(t0, y5, pool)
    t1.mul(y3, y5, pool)
    t1.mul(t1, t0, pool)
    t0.mul(t0, y2, pool)
    t1.square(t1, pool)
    t1.mul(t1, t0, pool)
    t1.square(t1, pool)
    t0.mul(t1, y1, pool)
    t1.mul(t1, y0, pool)
    t0.square(t0, pool)
    t0.mul(t0, t1, pool)
    inv.put(pool)
    t1.put(pool)
    t2.put(pool)
    fp.put(pool)
    fp2.put(pool)
    fp3.put(pool)
    fu.put(pool)
    fu2.put(pool)
    fu3.put(pool)
    fu2p.put(pool)
    fu3p.put(pool)
    y0.put(pool)
    y1.put(pool)
    y2.put(pool)
    y3.put(pool)
    y4.put(pool)
    y5.put(pool)
    y6.put(pool)
    return t0
}

function optimal_ate(a: &TwistPoint, b: &CurvePoint, pool: &BnPool) -> &GfP12 {
    let e = miller(a, b, pool)
    let ret = final_exponentiation(e, pool)
    e.put(pool)
    if a.is_infinity() or b.is_infinity() {
        ret.set_one()
    }
    return ret
}
