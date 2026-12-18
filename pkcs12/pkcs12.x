// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package pkcs12 implements some of PKCS#12.
//
// This implementation is distilled from [RFC 7292] and referenced documents.
// It is intended for decoding P12/PFX-stored certificates and keys for use
// with the crypto/tls package.
//
// The pkcs12 package is [frozen] and is not accepting new features.
// If it's missing functionality you need, consider an alternative like
// software.sslmate.com/src/go-pkcs12.
//
// [RFC 7292]: https://datatracker.ietf.org/doc/html/rfc7292
// [frozen]: https://go.dev/wiki/Frozen

module pkcs12

import crypto.ecdsa
import crypto.rsa
import crypto.x509
import crypto.x509.pkix
import encoding.asn1
import encoding.hex
import encoding.pem
import errors

let oid_data_content_type = (([integer]) { 1, 2, 840, 113549, 1, 7, 1 } as asn1::ObjectIdentifier)
let oid_encrypted_data_content_type = (([integer]) { 1, 2, 840, 113549, 1, 7, 6 } as asn1::ObjectIdentifier)
let oid_friendly_name = (([integer]) { 1, 2, 840, 113549, 1, 9, 20 } as asn1::ObjectIdentifier)
let oid_local_key_id = (([integer]) { 1, 2, 840, 113549, 1, 9, 21 } as asn1::ObjectIdentifier)
let oid_microsoft_csp_name = (([integer]) { 1, 3, 6, 1, 4, 1, 311, 17, 1 } as asn1::ObjectIdentifier)
let err_unknown_attribute_oid = errors::new("pkcs12: unknown attribute OID")

struct PfxPdu {
    export version: integer `json:"Version" xml:"Version,xdefault"`,
    export auth_safe: ContentInfo `json:"AuthSafe" xml:"AuthSafe,xdefault"`,
    export mac_data: MacData `asn1:"optional" json:"MacData" xml:"MacData,xdefault"`,
}

struct ContentInfo {
    export content_type: asn1::ObjectIdentifier `json:"ContentType" xml:"ContentType,xdefault"`,
    export content: asn1::RawValue `asn1:"tag:0,explicit,optional" json:"Content" xml:"Content,xdefault"`,
}

struct EncryptedData {
    export version: integer `json:"Version" xml:"Version,xdefault"`,
    export encrypted_content_info: EncryptedContentInfo `json:"EncryptedContentInfo" xml:"EncryptedContentInfo,xdefault"`,
}

struct EncryptedContentInfo {
    export content_type: asn1::ObjectIdentifier `json:"ContentType" xml:"ContentType,xdefault"`,
    export content_encryption_algorithm: pkix::AlgorithmIdentifier `json:"ContentEncryptionAlgorithm" xml:"ContentEncryptionAlgorithm,xdefault"`,
    export encrypted_content: [byte] `asn1:"tag:0,optional" json:"EncryptedContent" xml:"EncryptedContent,xdefault"`,
}

export function (i: EncryptedContentInfo).algorithm() -> pkix::AlgorithmIdentifier {
    return i.content_encryption_algorithm
}

export function (i: EncryptedContentInfo).data() -> [byte] {
    return i.encrypted_content
}

struct SafeBag {
    export id: asn1::ObjectIdentifier `json:"Id" xml:"Id,xdefault"`,
    export value: asn1::RawValue `asn1:"tag:0,explicit" json:"Value" xml:"Value,xdefault"`,
    export attributes: [Pkcs12Attribute] `asn1:"set,optional" json:"Attributes" xml:"Attributes,xdefault"`,
}

struct Pkcs12Attribute {
    export id: asn1::ObjectIdentifier `json:"Id" xml:"Id,xdefault"`,
    export value: asn1::RawValue `asn1:"set" json:"Value" xml:"Value,xdefault"`,
}

struct EncryptedPrivateKeyInfo {
    export algorithm_identifier: pkix::AlgorithmIdentifier `json:"AlgorithmIdentifier" xml:"AlgorithmIdentifier,xdefault"`,
    export encrypted_data: [byte] `json:"EncryptedData" xml:"EncryptedData,xdefault"`,
}

export function (i: EncryptedPrivateKeyInfo).algorithm() -> pkix::AlgorithmIdentifier {
    return i.algorithm_identifier
}

export function (i: EncryptedPrivateKeyInfo).data() -> [byte] {
    return i.encrypted_data
}

// PEM block types
const CERTIFICATE_TYPE = "CERTIFICATE"
const PRIVATE_KEY_TYPE = "PRIVATE KEY"

// unmarshal calls asn1.Unmarshal, but also returns an error if there is any
// trailing data after unmarshaling.
function unmarshal(in: [byte], out: any) -> Error {
    let (trailing, err) = asn1::unmarshal(in, out)
    if err != nil {
        return err
    }
    if trailing.length() != 0 {
        return errors::new("pkcs12: trailing data found")
    }
    return nil
}

// ToPEM converts all "safe bags" contained in pfxData to PEM blocks.
// Unknown attributes are discarded.
//
// Note that although the returned PEM blocks for private keys have type
// "PRIVATE KEY", the bytes are not encoded according to PKCS #8, but according
// to PKCS #1 for RSA keys and SEC 1 for ECDSA keys.
export function to_pem(pfx_data: [byte], password: string) -> ([&pem::Block], Error) {
    let (mutable encoded_password, mutable err) = bmp_string(password)
    if err != nil {
        return (nil, err_incorrect_password)
    }
    let (bags, _tmp, _tmp_1) = get_safe_contents(pfx_data, encoded_password)
    encoded_password = _tmp
    err = _tmp_1
    if err != nil {
        return (nil, err)
    }
    let mutable blocks = ([&pem::Block])::with_capacity(bags.length())
    for bag in bags {
        let (block, mutable err_1) = convert_bag(&bag, encoded_password)
        if err_1 != nil {
            return (nil, err_1)
        }
        blocks = blocks.appending(block)
    }
    return (blocks, nil)
}

function convert_bag(bag: &SafeBag, password: [byte]) -> (&pem::Block, Error) {
    let mutable block = &pem::Block { headers: ({string: string})::new() }
    for attribute in bag.attributes {
        let (k, v, mutable err) = convert_attribute(&attribute)
        if err == err_unknown_attribute_oid {
            continue
        }
        if err != nil {
            return (nil, err)
        }
        block.headers[k] = v
    }
    when {
        bag.id.equal(oid_cert_bag) => {
            block.type = CERTIFICATE_TYPE
            let (certs_data, mutable err_1) = decode_cert_bag(bag.value.bytes)
            if err_1 != nil {
                return (nil, err_1)
            }
            block.bytes = certs_data
        }
        bag.id.equal(oid_pkcs8_shrounded_key_bag) => {
            block.type = PRIVATE_KEY_TYPE
            let (key, mutable err_2) = decode_pkcs8_shrouded_key_bag(bag.value.bytes, password)
            if err_2 != nil {
                return (nil, err_2)
            }
            when key is {
                &rsa::PrivateKey as key_1 => {
                    block.bytes = x509::marshal_pkcs1_private_key(key_1)
                }
                &ecdsa::PrivateKey as key_1 => {
                    (block.bytes, err_2) = x509::marshal_ec_private_key(key_1)
                    if err_2 != nil {
                        return (nil, err_2)
                    }
                }
                _ => {
                    return (nil, errors::new("found unknown private key type in PKCS#8 wrapping"))
                }
            }
        }
        _ => {
            return (nil, errors::new("don't know how to convert a safe bag of type " + bag.id.string()))
        }
    }
    return (block, nil)
}

function convert_attribute(attribute: &Pkcs12Attribute) -> (string, string, Error) {
    let mutable key: string = ""
    _ = key
    let mutable value: string = ""
    _ = value
    let mutable err: Error = nil
    _ = err
    let mutable is_string = false
    when {
        attribute.id.equal(oid_friendly_name) => {
            key = "friendlyName"
            is_string = true
        }
        attribute.id.equal(oid_local_key_id) => {
            key = "localKeyId"
        }
        attribute.id.equal(oid_microsoft_csp_name) => {
            key = "Microsoft CSP Name"
            is_string = true
        }
        _ => {
            return ("", "", err_unknown_attribute_oid)
        }
    }
    if is_string {
        {
            let mutable err_1 = unmarshal(attribute.value.bytes, &attribute.value)
            if err_1 != nil {
                return ("", "", err_1)
            }
        }
        {
            (value, err) = decode_bmp_string(attribute.value.bytes)
            if err != nil {
                return ("", "", err)
            }
        }
    } else {
        let id: [byte] = nil
        {
            let mutable err_2 = unmarshal(attribute.value.bytes, &id)
            if err_2 != nil {
                return ("", "", err_2)
            }
        }
        value = hex::encode_to_string(id)
    }
    return (key, value, nil)
}

// Decode extracts a certificate and private key from pfxData. This function
// assumes that there is only one certificate and only one private key in the
// pfxData; if there are more use ToPEM instead.
export function decode(pfx_data: [byte], password: string) -> (any, &x509::Certificate, Error) {
    let mutable private_key: any = nil
    _ = private_key
    let mutable certificate: &x509::Certificate = nil
    _ = certificate
    let mutable err: Error = nil
    _ = err
    let (mutable encoded_password, _tmp) = bmp_string(password)
    err = _tmp
    if err != nil {
        return (nil, nil, err)
    }
    let (bags, _tmp_1, _tmp_2) = get_safe_contents(pfx_data, encoded_password)
    encoded_password = _tmp_1
    err = _tmp_2
    if err != nil {
        return (nil, nil, err)
    }
    if bags.length() != 2 {
        err = errors::new("pkcs12: expected exactly two safe bags in the PFX PDU")
        return (private_key, certificate, err)
    }
    for bag in bags {
        when {
            bag.id.equal(oid_cert_bag) => {
                if certificate != nil {
                    err = errors::new("pkcs12: expected exactly one certificate bag")
                }
                let (certs_data, mutable err_1) = decode_cert_bag(bag.value.bytes)
                if err_1 != nil {
                    return (nil, nil, err_1)
                }
                let (certs, _tmp_3) = x509::parse_certificates(certs_data)
                err_1 = _tmp_3
                if err_1 != nil {
                    return (nil, nil, err_1)
                }
                if certs.length() != 1 {
                    err_1 = errors::new("pkcs12: expected exactly one certificate in the certBag")
                    return (nil, nil, err_1)
                }
                certificate = certs[0]
            }
            bag.id.equal(oid_pkcs8_shrounded_key_bag) => {
                if private_key != nil {
                    err = errors::new("pkcs12: expected exactly one key bag")
                    return (nil, nil, err)
                }
                {
                    (private_key, err) = decode_pkcs8_shrouded_key_bag(bag.value.bytes, encoded_password)
                    if err != nil {
                        return (nil, nil, err)
                    }
                }
            }
        }
    }
    if certificate == nil {
        return (nil, nil, errors::new("pkcs12: certificate missing"))
    }
    if private_key == nil {
        return (nil, nil, errors::new("pkcs12: private key missing"))
    }
    return (private_key, certificate, err)
}

function get_safe_contents(p12_data: [byte], mutable password: [byte]) -> ([SafeBag], [byte], Error) {
    let mutable bags: [SafeBag] = nil
    _ = bags
    let mutable err: Error = nil
    _ = err
    let pfx = &PfxPdu {}
    {
        let mutable err_1 = unmarshal(p12_data, pfx)
        if err_1 != nil {
            return (nil, nil, errors::new("pkcs12: error reading P12 data: " + err_1.error()))
        }
    }
    if pfx.version != 3 {
        return (nil, nil, ("can only decode v3 PFX PDU's" as NotImplementedError))
    }
    if not pfx.auth_safe.content_type.equal(oid_data_content_type) {
        return (nil, nil, ("only password-protected PFX is implemented" as NotImplementedError))
    }
    {
        let mutable err_2 = unmarshal(pfx.auth_safe.content.bytes, &pfx.auth_safe.content)
        if err_2 != nil {
            return (nil, nil, err_2)
        }
    }
    if pfx.mac_data.mac.algorithm.algorithm.length() == 0 {
        return (nil, nil, errors::new("pkcs12: no MAC in data"))
    }
    {
        let mutable err_3 = verify_mac(&pfx.mac_data, pfx.auth_safe.content.bytes, password)
        if err_3 != nil {
            if (err_3 == err_incorrect_password) and (password.length() == 2) and (password[0] == 0) and (password[1] == 0) {
                password = nil
                err_3 = verify_mac(&pfx.mac_data, pfx.auth_safe.content.bytes, password)
            }
            if err_3 != nil {
                return (nil, nil, err_3)
            }
        }
    }
    let authenticated_safe: [ContentInfo] = nil
    {
        let mutable err_4 = unmarshal(pfx.auth_safe.content.bytes, &authenticated_safe)
        if err_4 != nil {
            return (nil, nil, err_4)
        }
    }
    if authenticated_safe.length() != 2 {
        return (nil, nil, ("expected exactly two items in the authenticated safe" as NotImplementedError))
    }
    for ci in authenticated_safe {
        let mutable data: [byte] = nil
        when {
            ci.content_type.equal(oid_data_content_type) => {
                {
                    let mutable err_5 = unmarshal(ci.content.bytes, &data)
                    if err_5 != nil {
                        return (nil, nil, err_5)
                    }
                }
            }
            ci.content_type.equal(oid_encrypted_data_content_type) => {
                let encrypted_data: EncryptedData = EncryptedData {}
                {
                    let mutable err_6 = unmarshal(ci.content.bytes, &encrypted_data)
                    if err_6 != nil {
                        return (nil, nil, err_6)
                    }
                }
                if encrypted_data.version != 0 {
                    return (nil, nil, ("only version 0 of EncryptedData is supported" as NotImplementedError))
                }
                {
                    (data, err) = pb_decrypt(encrypted_data.encrypted_content_info, password)
                    if err != nil {
                        return (nil, nil, err)
                    }
                }
            }
            _ => {
                return (nil, nil, ("only data and encryptedData content types are supported in authenticated safe" as NotImplementedError))
            }
        }
        let safe_contents: [SafeBag] = nil
        {
            let mutable err_7 = unmarshal(data, &safe_contents)
            if err_7 != nil {
                return (nil, nil, err_7)
            }
        }
        bags = bags.extend(safe_contents)
    }
    return (bags, password, nil)
}
