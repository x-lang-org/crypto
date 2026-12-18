// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package bundle contains the bundle of root certificates parsed from the NSS
// trust store, using x509roots/nss.

module bundle

import crypto.x509
import embed as _
import fmt
import iter
import time

//x:embed bundle.der
let mutable raw_certs: [byte]

// Root represents a root certificate parsed from the NSS trust store.
export struct Root {
    export certificate: [byte] `json:"Certificate" xml:"Certificate,xdefault"`,
    export constraint: ([&x509::Certificate]) -> Error `json:"Constraint" xml:"Constraint,xdefault"`,
}

// Roots returns the bundle of root certificates from the NSS trust store. The
// [Root.Certificate] slice must be treated as read-only and should not be
// modified.
export function roots() -> iter::Seq<Root> {
    return function(yield: (Root) -> boolean) {
        for unparsed in unparsed_certificates {
            let mutable root = Root { certificate: raw_certs[unparsed.cert_start_off..<unparsed.cert_start_off + unparsed.cert_length] }
            if unparsed.distrust_after != "" {
                let (distrust_after, err) = time::parse(time::RFC3339, unparsed.distrust_after)
                if err != nil {
                    panic(fmt::sprintf("failed to parse distrustAfter %q: %s", unparsed.distrust_after, err))
                }
                root.constraint = function(chain: [&x509::Certificate]) -> Error {
                    for c in chain {
                        if c.not_before.after(distrust_after) {
                            return fmt::errorf("certificate issued after distrust-after date %q", distrust_after)
                        }
                    }
                    return nil
                }
            }
            if not yield(root) {
                return
            }
        }
    }
}

struct UnparsedCertificate {
    cn: string,
    sha256_hash: string,
    cert_start_off: integer,
    cert_length: integer,
    distrust_after: string,
}
