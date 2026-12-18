// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module md4_test

import fmt
import io
import "golang.org/x/crypto/md4"

export function example_new() {
    let h = md4::new()
    let data = "These pretzels are making me thirsty."
    io::write_string(h, data)
    fmt::printf("%x", h.sum(nil))
}
