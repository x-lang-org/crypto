// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module pkcs12

import crypto.x509
import encoding.asn1
import errors

// see https://tools.ietf.org/html/rfc7292#appendix-D
let oid_cert_type_x509_certificate = (([integer]) { 1, 2, 840, 113549, 1, 9, 22, 1 } as asn1::ObjectIdentifier)
let oid_pkcs8_shrounded_key_bag = (([integer]) { 1, 2, 840, 113549, 1, 12, 10, 1, 2 } as asn1::ObjectIdentifier)
let oid_cert_bag = (([integer]) { 1, 2, 840, 113549, 1, 12, 10, 1, 3 } as asn1::ObjectIdentifier)

struct CertBag {
    export id: asn1::ObjectIdentifier `json:"Id" xml:"Id,xdefault"`,
    export data: [byte] `asn1:"tag:0,explicit" json:"Data" xml:"Data,xdefault"`,
}

function decode_pkcs8_shrouded_key_bag(asn1_data: [byte], password: [byte]) -> (any, Error) {
    let mutable private_key: any = nil
    _ = private_key
    let mutable err: Error = nil
    _ = err
    let pkinfo = &EncryptedPrivateKeyInfo {}
    {
        err = unmarshal(asn1_data, pkinfo)
        if err != nil {
            return (nil, errors::new("pkcs12: error decoding PKCS#8 shrouded key bag: " + err.error()))
        }
    }
    let (pk_data, _tmp) = pb_decrypt(pkinfo, password)
    err = _tmp
    if err != nil {
        return (nil, errors::new("pkcs12: error decrypting PKCS#8 shrouded key bag: " + err.error()))
    }
    let ret = &asn1::RawValue {}
    {
        err = unmarshal(pk_data, ret)
        if err != nil {
            return (nil, errors::new("pkcs12: error unmarshaling decrypted private key: " + err.error()))
        }
    }
    {
        (private_key, err) = x509::parse_pkcs8_private_key(pk_data)
        if err != nil {
            return (nil, errors::new("pkcs12: error parsing PKCS#8 private key: " + err.error()))
        }
    }
    return (private_key, nil)
}

function decode_cert_bag(asn1_data: [byte]) -> ([byte], Error) {
    let bag = &CertBag {}
    {
        let err_1 = unmarshal(asn1_data, bag)
        if err_1 != nil {
            return (nil, errors::new("pkcs12: error decoding cert bag: " + err_1.error()))
        }
    }
    if not bag.id.equal(oid_cert_type_x509_certificate) {
        return (nil, ("only X509 certificates are supported" as NotImplementedError))
    }
    return (bag.data, nil)
}
