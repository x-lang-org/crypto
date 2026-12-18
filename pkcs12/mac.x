// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module pkcs12

import crypto.hmac
import crypto.sha1
import crypto.x509.pkix
import encoding.asn1

struct MacData {
    export mac: DigestInfo `json:"Mac" xml:"Mac,xdefault"`,
    export mac_salt: [byte] `json:"MacSalt" xml:"MacSalt,xdefault"`,
    export iterations: integer `asn1:"optional,default:1" json:"Iterations" xml:"Iterations,xdefault"`,
}

// from PKCS#7:
struct DigestInfo {
    export algorithm: pkix::AlgorithmIdentifier `json:"Algorithm" xml:"Algorithm,xdefault"`,
    export digest: [byte] `json:"Digest" xml:"Digest,xdefault"`,
}

let oid_sha1 = (([integer]) { 1, 3, 14, 3, 2, 26 } as asn1::ObjectIdentifier)

// maxIterations is a safety limit to prevent CPU exhaustion from
// crafted PKCS#12 files with unreasonable iteration counts.
const MAX_ITERATIONS = 1 << 20

function verify_mac(mac_data: &MacData, message: [byte], password: [byte]) -> Error {
    if not mac_data.mac.algorithm.algorithm.equal(oid_sha1) {
        return (("unknown digest algorithm: " + mac_data.mac.algorithm.algorithm.string()) as NotImplementedError)
    }
    if (mac_data.iterations < 0) or (mac_data.iterations > MAX_ITERATIONS) {
        return ("iteration count is invalid or too high" as NotImplementedError)
    }
    let key = pbkdf(sha1_sum, 20, 64, mac_data.mac_salt, password, mac_data.iterations, 3, 20)
    let mac = hmac::new(sha1::new, key)
    mac.write(message)
    let expected_mac = mac.sum(nil)
    if not hmac::equal(mac_data.mac.digest, expected_mac) {
        return err_incorrect_password
    }
    return nil
}
