// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build !go1.27 || fips140v1.0

module agent

import errors
import testing
import "golang.org/x/crypto/ssh"

export function test_composite_add_unsupported(t: &testing::T) {
    let pub = ([byte])::with_length(1344)
    let cert_blob = ssh::marshal(struct { export name: string `json:"Name" xml:"Name,xdefault"`, export nonce: [byte] `json:"Nonce" xml:"Nonce,xdefault"`, export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"` } { name: ssh::CERT_ALGO_MLDSA44_ED25519, nonce: ([byte])::with_length(32), key_bytes: pub })
    let s = &Server { agent: new_keyring() }
    for tt in ([struct { algo: string, key: [byte] }]) { struct { algo: string, key: [byte] } { algo: ssh::KEY_ALGO_MLDSA44_ED25519, key: pub }, struct { algo: string, key: [byte] } { algo: ssh::CERT_ALGO_MLDSA44_ED25519, key: cert_blob } } {
        let req = ([byte]) { AGENT_ADD_IDENTITY }.extend(ssh::marshal(struct { export name: string `json:"Name" xml:"Name,xdefault"`, export key: [byte] `json:"Key" xml:"Key,xdefault"`, export priv: [byte] `json:"Priv" xml:"Priv,xdefault"`, export comment: string `json:"Comment" xml:"Comment,xdefault"` } { name: tt.algo, key: tt.key, priv: ([byte])::with_length(64), comment: "" }))
        {
            let err = s.insert_identity(req)
            if not errors::is(err, errors::err_unsupported) {
                t.errorf("insertIdentity(%s): got %v, want %v", tt.algo, err, errors::err_unsupported)
            }
        }
    }
    let (agent, cleanup) = start_agent(t, new_keyring())
    defer cleanup()
    {
        let err_1 = agent.add(AddedKey { private_key: &ssh::CompositePrivateKey {} })
        if not errors::is(err_1, errors::err_unsupported) {
            t.errorf("Add: got %v, want %v", err_1, errors::err_unsupported)
        }
    }
}
