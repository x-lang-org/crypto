// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module bn256

import crypto.rand

export function example_pair() {
    let (a, _) = rand::int_val(rand::reader, order)
    let (b, _) = rand::int_val(rand::reader, order)
    let (c, _) = rand::int_val(rand::reader, order)
    let pa = (&G1 {}).scalar_base_mult(a)
    let qa = (&G2 {}).scalar_base_mult(a)
    let pb = (&G1 {}).scalar_base_mult(b)
    let qb = (&G2 {}).scalar_base_mult(b)
    let pc = (&G1 {}).scalar_base_mult(c)
    let qc = (&G2 {}).scalar_base_mult(c)
    let k1 = pair(pb, qc)
    k1.scalar_mult(k1, a)
    let k2 = pair(pc, qa)
    k2.scalar_mult(k2, b)
    let k3 = pair(pa, qb)
    k3.scalar_mult(k3, c)
}
