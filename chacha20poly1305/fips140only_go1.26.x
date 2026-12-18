// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build go1.26

module chacha20poly1305

import crypto.fips140

function fips140_enforced() -> boolean {
    return fips140::enforced()
}
