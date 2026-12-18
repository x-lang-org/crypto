// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build gccgo

module cpu

// haveAsmFunctions reports whether the other functions in this file can
// be safely called.
function have_asm_functions() -> boolean {
    return false
}

// TODO(mundaym): the following feature detection functions are currently
// stubs. See https://golang.org/cl/162887 for how to fix this.
// They are likely to be expensive to call so the results should be cached.
function stfle() -> FacilityList {
    panic("not implemented for gccgo")
}

function km_query() -> QueryResult {
    panic("not implemented for gccgo")
}

function kmc_query() -> QueryResult {
    panic("not implemented for gccgo")
}

function kmctr_query() -> QueryResult {
    panic("not implemented for gccgo")
}

function kma_query() -> QueryResult {
    panic("not implemented for gccgo")
}

function kimd_query() -> QueryResult {
    panic("not implemented for gccgo")
}

function klmd_query() -> QueryResult {
    panic("not implemented for gccgo")
}
