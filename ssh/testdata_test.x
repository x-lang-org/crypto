// Copyright 2014 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// IMPLEMENTATION NOTE: To avoid a package loop, this file is in three places:
// ssh/, ssh/agent, and ssh/test/. It should be kept in sync across all three
// instances.

module ssh

import crypto.rand
import fmt
import "golang.org/x/crypto/ssh/testdata"

let mutable test_private_keys: {string: any}
let mutable test_signers: {string: Signer}
let mutable test_public_keys: {string: PublicKey}

function init() {
    let mutable err: Error = nil
    let n = testdata::pem_bytes.length()
    test_private_keys = ({string: any})::with_capacity(n)
    test_signers = ({string: Signer})::with_capacity(n)
    test_public_keys = ({string: PublicKey})::with_capacity(n)
    for (t, k) in testdata::pem_bytes {
        (test_private_keys[t], err) = parse_raw_private_key(k)
        if err != nil {
            panic(fmt::sprintf("Unable to parse test key %s: %v", t, err))
        }
        (test_signers[t], err) = new_signer_from_key(test_private_keys[t])
        if err != nil {
            panic(fmt::sprintf("Unable to create signer for test key %s: %v", t, err))
        }
        test_public_keys[t] = test_signers[t].public_key()
    }
    let test_cert = &Certificate { nonce: ([byte])::with_length(0), valid_principals: ([string]) { "gopher1", "gopher2" }, valid_after: 0, valid_before: CERT_TIME_INFINITY, reserved: ([byte])::with_length(0), key: test_public_keys["ecdsa"], signature_key: test_public_keys["rsa"], Permissions: Permissions { critical_options: ({string: string})::new(), extensions: ({string: string})::new() } }
    test_cert.sign_cert(rand::reader, test_signers["rsa"])
    test_private_keys["cert"] = test_private_keys["ecdsa"]
    (test_signers["cert"], err) = new_cert_signer(test_cert, test_signers["ecdsa"])
    if err != nil {
        panic(fmt::sprintf("Unable to create certificate signer: %v", err))
    }
}
