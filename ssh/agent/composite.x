// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module agent

import bytes
import errors
import "golang.org/x/crypto/ssh"

struct CompositeKeyMsg {
    export type: string `sshtype:"17|25" json:"Type" xml:"Type,xdefault"`,
    export pub: [byte] `json:"Pub" xml:"Pub,xdefault"`,
    export priv: [byte] `json:"Priv" xml:"Priv,xdefault"`,
    export comments: string `json:"Comments" xml:"Comments,xdefault"`,
    export constraints: [byte] `ssh:"rest" json:"Constraints" xml:"Constraints,xdefault"`,
}

struct CompositeCertMsg {
    export type: string `sshtype:"17|25" json:"Type" xml:"Type,xdefault"`,
    export cert_bytes: [byte] `json:"CertBytes" xml:"CertBytes,xdefault"`,
    export priv: [byte] `json:"Priv" xml:"Priv,xdefault"`,
    export comments: string `json:"Comments" xml:"Comments,xdefault"`,
    export constraints: [byte] `ssh:"rest" json:"Constraints" xml:"Constraints,xdefault"`,
}

// compositePublicKey returns the encoding of the public key of k. It fails if
// k is not a valid key.
function composite_public_key(k: &ssh::CompositePrivateKey) -> ([byte], Error) {
    if k == nil {
        return (nil, errors::new("agent: invalid composite key"))
    }
    let (pub, err) = ssh::new_public_key(k.public())
    if err != nil {
        return (nil, err)
    }
    let w: struct { export name: string `json:"Name" xml:"Name,xdefault"`, export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"` } = struct { export name: string `json:"Name" xml:"Name,xdefault"`, export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"` } {}
    {
        let err_1 = ssh::unmarshal(pub.marshal(), &w)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    return (w.key_bytes, nil)
}

function marshal_composite_key(k: &ssh::CompositePrivateKey, comment: string, constraints: [byte]) -> ([byte], Error) {
    let (pub, err) = composite_public_key(k)
    if err != nil {
        return (nil, err)
    }
    return (ssh::marshal(CompositeKeyMsg { type: k.algorithm(), pub: pub, priv: k.bytes(), comments: comment, constraints: constraints }), nil)
}

function marshal_composite_cert(k: &ssh::CompositePrivateKey, cert: &ssh::Certificate, comment: string, constraints: [byte]) -> ([byte], Error) {
    {
        let (_, err) = composite_public_key(k)
        if err != nil {
            return (nil, err)
        }
    }
    return (ssh::marshal(CompositeCertMsg { type: cert.type(), cert_bytes: cert.marshal(), priv: k.bytes(), comments: comment, constraints: constraints }), nil)
}

function parse_composite_key(req: [byte]) -> (&AddedKey, Error) {
    let k: CompositeKeyMsg = CompositeKeyMsg {}
    {
        let mutable err = ssh::unmarshal(req, &k)
        if err != nil {
            return (nil, err)
        }
    }
    let (priv, mutable err_1) = ssh::new_composite_private_key(k.type, k.priv)
    if err_1 != nil {
        return (nil, err_1)
    }
    let (pub, _tmp) = composite_public_key(priv)
    err_1 = _tmp
    if err_1 != nil {
        return (nil, err_1)
    }
    if not bytes::equal(pub, k.pub) {
        return (nil, errors::new("agent: public key does not match private key"))
    }
    let added_key = &AddedKey { private_key: priv, comment: k.comments }
    {
        let mutable err_2 = set_constraints(added_key, k.constraints)
        if err_2 != nil {
            return (nil, err_2)
        }
    }
    return (added_key, nil)
}

function parse_composite_cert(req: [byte]) -> (&AddedKey, Error) {
    let k: CompositeCertMsg = CompositeCertMsg {}
    {
        let mutable err = ssh::unmarshal(req, &k)
        if err != nil {
            return (nil, err)
        }
    }
    let (pub_key, mutable err_1) = ssh::parse_public_key(k.cert_bytes)
    if err_1 != nil {
        return (nil, err_1)
    }
    let (cert, ok) = try_as<&ssh::Certificate>(pub_key)
    if not ok {
        return (nil, errors::new("agent: bad composite certificate"))
    }
    if cert.type() != k.type {
        return (nil, errors::new("agent: certificate type does not match the key type"))
    }
    let (priv, _tmp) = ssh::new_composite_private_key(cert.key.type(), k.priv)
    err_1 = _tmp
    if err_1 != nil {
        return (nil, err_1)
    }
    let (pub, _tmp_1) = ssh::new_public_key(priv.public())
    err_1 = _tmp_1
    if err_1 != nil {
        return (nil, err_1)
    }
    if not bytes::equal(pub.marshal(), cert.key.marshal()) {
        return (nil, errors::new("agent: certificate does not match private key"))
    }
    let added_key = &AddedKey { private_key: priv, certificate: cert, comment: k.comments }
    {
        let mutable err_2 = set_constraints(added_key, k.constraints)
        if err_2 != nil {
            return (nil, err_2)
        }
    }
    return (added_key, nil)
}
