// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ed25519_test

import crypto.ed25519 as ed25519std
import testing
import "golang.org/x/crypto/ed25519"

export function test_type_alias(t: &testing::T) {
    let (public_, private_, _) = ed25519std::generate_key(nil)
    let message = ("test message" as [byte])
    let sig = ed25519::sign(private_, message)
    if not ed25519::verify(public_, message, sig) {
        t.errorf("valid signature rejected")
    }
}
