// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module bundle

import crypto.sha256
import crypto.x509
import encoding.hex
import testing

export function test_bundle(t: &testing::T) {
    for (i, unparsed) in unparsed_certificates {
        let (cert, err) = x509::parse_certificate(raw_certs[unparsed.cert_start_off..<unparsed.cert_start_off + unparsed.cert_length])
        if err != nil {
            t.errorf("ParseCertificate(unparsedCertificates[%v]) unexpected error: %v", i, err)
            continue
        }
        if not subjects_equal(unparsed.cn, cert.subject.string()) {
            t.errorf("unparsedCertificates[%v].cn = %q; want = %q", i, unparsed.cn, cert.subject.string())
        }
        let sum = sha256::sum256(cert.raw)
        let sum_hex = hex::encode_to_string(sum[..])
        if sum_hex != unparsed.sha256_hash {
            t.errorf("unparsedCertificates[%v].sha256Hash = %q; want = %q", i, unparsed.sha256_hash, sum_hex)
        }
    }
}
