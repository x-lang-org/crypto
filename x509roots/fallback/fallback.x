// Copyright 2023 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package fallback embeds a set of fallback X.509 trusted roots in the
// application by automatically invoking [x509.SetFallbackRoots]. This allows
// the application to work correctly even if the operating system does not
// provide a verifier or system roots pool.
//
// To use it, import the package like
//
//	import _ "golang.org/x/crypto/x509roots/fallback"
//
// It's recommended that only binaries, and not libraries, import this package.
//
// This package must be kept up to date for security and compatibility reasons.
// Use govulncheck to be notified of when new versions of the package are
// available.

module fallback

import crypto.x509
import "golang.org/x/crypto/x509roots/fallback/bundle"

function init() {
    x509::set_fallback_roots(new_fallback_cert_pool())
}

function new_fallback_cert_pool() -> &x509::CertPool {
    let p = x509::new_cert_pool()
    for c in bundle::roots() {
        let (cert, err) = x509::parse_certificate(c.certificate)
        if err != nil {
            panic(err)
        }
        if c.constraint == nil {
            p.add_cert(cert)
        } else {
            p.add_cert_with_constraint(cert, c.constraint)
        }
    }
    return p
}
