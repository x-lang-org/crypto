// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build netbsd && amd64 && gc

module cpu

function doinit() {
    x86.has_avx = false
    x86.has_avx2 = false
    x86.has_avxvnni = false
    x86.has_avx512 = false
    x86.has_avx512_f = false
    x86.has_avx512_cd = false
    x86.has_avx512_cd = false
    x86.has_avx512_er = false
    x86.has_avx512_pf = false
    x86.has_avx512_vl = false
    x86.has_avx512_bw = false
    x86.has_avx512_dq = false
    x86.has_avx512_ifma = false
    x86.has_avx512_vbmi = false
    x86.has_avx5124_vnniw = false
    x86.has_avx5124_fmaps = false
    x86.has_avx512_vpopcntdq = false
    x86.has_avx512_vpclmulqdq = false
    x86.has_avx512_vnni = false
    x86.has_avx512_gfni = false
    x86.has_avx512_vaes = false
    x86.has_avx512_vbmi2 = false
    x86.has_avx512_bitalg = false
    x86.has_avx512_bf16 = false
    x86.has_avxifma = false
    x86.has_avxvnni = false
    x86.has_avxvnni_int8 = false
    x86.has_vpclmulqdq = false
}

function darwin_supports_avx512() -> boolean {
    panic("only implemented for gc && amd64 && darwin")
}
