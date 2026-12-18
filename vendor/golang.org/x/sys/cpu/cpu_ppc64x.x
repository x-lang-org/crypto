// Copyright 2020 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build ppc64 || ppc64le

module cpu

const CACHE_LINE_SIZE = 128

function init_options() {
    options = ([Option]) { Option { name: "darn", feature: &ppc64.has_darn }, Option { name: "scv", feature: &ppc64.has_scv } }
}
