// Copyright 2023 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build go1.21

module cpu

import unsafe as _

//x:linkname runtime_get_auxv runtime.getAuxv
extern function runtime_get_auxv() -> [uintptr]

function init() {
    get_auxv_fn = runtime_get_auxv
}
