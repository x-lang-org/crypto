// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build mips64 || mips64le

module cpu

const CACHE_LINE_SIZE = 32

function init_options() {
    options = ([Option]) { Option { name: "msa", feature: &mips64_x.has_msa } }
}
