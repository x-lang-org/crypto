// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module bundle

import crypto.x509
import testing

export function test_roots_can_be_parsed(t: &testing::T) {
    for root in roots() {
        {
            let (_, err) = x509::parse_certificate(root.certificate)
            if err != nil {
                t.fatalf("Could not parse root certificate: %v", err)
            }
        }
    }
}
