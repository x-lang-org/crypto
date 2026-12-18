// Copyright 2013 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package ocsp parses OCSP responses as specified in RFC 2560. OCSP responses
// are signed messages attesting to the validity of a certificate for a small
// period of time. This is used to manage revocation for X.509 certificates.

module ocsp

import crypto
import crypto.ecdsa
import crypto.elliptic
import crypto.rand
import crypto.rsa
import crypto.sha1 as _
import crypto.sha256 as _
import crypto.sha512 as _
import crypto.x509
import crypto.x509.pkix
import encoding.asn1
import errors
import fmt
import math.big
import strconv
import time

let id_pkixocsp_basic = (([integer]) { 1, 3, 6, 1, 5, 5, 7, 48, 1, 1 } as asn1::ObjectIdentifier)

// ResponseStatus contains the result of an OCSP request. See
// https://tools.ietf.org/html/rfc6960#section-2.3
export type ResponseStatus = integer

export const SUCCESS: ResponseStatus = 0
export const MALFORMED: ResponseStatus = 1
export const INTERNAL_ERROR: ResponseStatus = 2
export const TRY_LATER: ResponseStatus = 3
// Status code four is unused in OCSP. See
// https://tools.ietf.org/html/rfc6960#section-4.2.1
export const SIGNATURE_REQUIRED: ResponseStatus = 5
export const UNAUTHORIZED: ResponseStatus = 6

export function (r: ResponseStatus).string() -> string {
    when r is {
        SUCCESS => {
            return "success"
        }
        MALFORMED => {
            return "malformed"
        }
        INTERNAL_ERROR => {
            return "internal error"
        }
        TRY_LATER => {
            return "try later"
        }
        SIGNATURE_REQUIRED => {
            return "signature required"
        }
        UNAUTHORIZED => {
            return "unauthorized"
        }
        _ => {
            return "unknown OCSP status: " + strconv::itoa((r as integer))
        }
    }
}

// ResponseError is an error that may be returned by ParseResponse to indicate
// that the response itself is an error, not just that it's indicating that a
// certificate is revoked, unknown, etc.
export struct ResponseError {
    export status: ResponseStatus `json:"Status" xml:"Status,xdefault"`,
}

export function (r: ResponseError).error() -> string {
    return "ocsp: error from server: " + r.status.string()
}

struct CertID {
    export hash_algorithm: pkix::AlgorithmIdentifier `json:"HashAlgorithm" xml:"HashAlgorithm,xdefault"`,
    export name_hash: [byte] `json:"NameHash" xml:"NameHash,xdefault"`,
    export issuer_key_hash: [byte] `json:"IssuerKeyHash" xml:"IssuerKeyHash,xdefault"`,
    export serial_number: &big::Int `json:"SerialNumber" xml:"SerialNumber,xdefault"`,
}

// https://tools.ietf.org/html/rfc2560#section-4.1.1
struct OcspRequest {
    export tbs_request: TbsRequest `json:"TBSRequest" xml:"TBSRequest,xdefault"`,
    export optional_signature: asn1::RawValue `asn1:"explicit,tag:0,optional" json:"OptionalSignature" xml:"OptionalSignature,xdefault"`,
}

struct TbsRequest {
    export version: integer `asn1:"explicit,tag:0,default:0,optional" json:"Version" xml:"Version,xdefault"`,
    export requestor_name: pkix::RDNSequence `asn1:"explicit,tag:1,optional" json:"RequestorName" xml:"RequestorName,xdefault"`,
    export request_list: [Request_1] `json:"RequestList" xml:"RequestList,xdefault"`,
}

struct Request_1 {
    export cert: CertID `json:"Cert" xml:"Cert,xdefault"`,
}

struct ResponseASN1 {
    export status: asn1::Enumerated `json:"Status" xml:"Status,xdefault"`,
    export response: ResponseBytes `asn1:"explicit,tag:0,optional" json:"Response" xml:"Response,xdefault"`,
}

struct ResponseBytes {
    export response_type: asn1::ObjectIdentifier `json:"ResponseType" xml:"ResponseType,xdefault"`,
    export response: [byte] `json:"Response" xml:"Response,xdefault"`,
}

struct BasicResponse {
    export tbs_response_data: ResponseData `json:"TBSResponseData" xml:"TBSResponseData,xdefault"`,
    export signature_algorithm: pkix::AlgorithmIdentifier `json:"SignatureAlgorithm" xml:"SignatureAlgorithm,xdefault"`,
    export signature: asn1::BitString `json:"Signature" xml:"Signature,xdefault"`,
    export certificates: [asn1::RawValue] `asn1:"explicit,tag:0,optional" json:"Certificates" xml:"Certificates,xdefault"`,
}

struct ResponseData {
    export raw: asn1::RawContent `json:"Raw" xml:"Raw,xdefault"`,
    export version: integer `asn1:"optional,default:0,explicit,tag:0" json:"Version" xml:"Version,xdefault"`,
    export raw_responder_id: asn1::RawValue `json:"RawResponderID" xml:"RawResponderID,xdefault"`,
    export produced_at: time::Time `asn1:"generalized" json:"ProducedAt" xml:"ProducedAt,xdefault"`,
    export responses: [SingleResponse] `json:"Responses" xml:"Responses,xdefault"`,
}

struct SingleResponse {
    export cert_id: CertID `json:"CertID" xml:"CertID,xdefault"`,
    export good: asn1::Flag `asn1:"tag:0,optional" json:"Good" xml:"Good,xdefault"`,
    export revoked: RevokedInfo `asn1:"tag:1,optional" json:"Revoked" xml:"Revoked,xdefault"`,
    export unknown: asn1::Flag `asn1:"tag:2,optional" json:"Unknown" xml:"Unknown,xdefault"`,
    export this_update: time::Time `asn1:"generalized" json:"ThisUpdate" xml:"ThisUpdate,xdefault"`,
    export next_update: time::Time `asn1:"generalized,explicit,tag:0,optional" json:"NextUpdate" xml:"NextUpdate,xdefault"`,
    export single_extensions: [pkix::Extension] `asn1:"explicit,tag:1,optional" json:"SingleExtensions" xml:"SingleExtensions,xdefault"`,
}

struct RevokedInfo {
    export revocation_time: time::Time `asn1:"generalized" json:"RevocationTime" xml:"RevocationTime,xdefault"`,
    export reason: asn1::Enumerated `asn1:"explicit,tag:0,optional" json:"Reason" xml:"Reason,xdefault"`,
}

let oid_signature_md2_with_rsa = asn1::ObjectIdentifier { 1, 2, 840, 113549, 1, 1, 2 }
let oid_signature_md5_with_rsa = asn1::ObjectIdentifier { 1, 2, 840, 113549, 1, 1, 4 }
let oid_signature_sha1_with_rsa = asn1::ObjectIdentifier { 1, 2, 840, 113549, 1, 1, 5 }
let oid_signature_sha256_with_rsa = asn1::ObjectIdentifier { 1, 2, 840, 113549, 1, 1, 11 }
let oid_signature_sha384_with_rsa = asn1::ObjectIdentifier { 1, 2, 840, 113549, 1, 1, 12 }
let oid_signature_sha512_with_rsa = asn1::ObjectIdentifier { 1, 2, 840, 113549, 1, 1, 13 }
let oid_signature_dsa_with_sha1 = asn1::ObjectIdentifier { 1, 2, 840, 10040, 4, 3 }
let oid_signature_dsa_with_sha256 = asn1::ObjectIdentifier { 2, 16, 840, 1, 101, 3, 4, 3, 2 }
let oid_signature_ecdsa_with_sha1 = asn1::ObjectIdentifier { 1, 2, 840, 10045, 4, 1 }
let oid_signature_ecdsa_with_sha256 = asn1::ObjectIdentifier { 1, 2, 840, 10045, 4, 3, 2 }
let oid_signature_ecdsa_with_sha384 = asn1::ObjectIdentifier { 1, 2, 840, 10045, 4, 3, 3 }
let oid_signature_ecdsa_with_sha512 = asn1::ObjectIdentifier { 1, 2, 840, 10045, 4, 3, 4 }

let hash_oi_ds = ({crypto::Hash: asn1::ObjectIdentifier}) { crypto::SHA1: (([integer]) { 1, 3, 14, 3, 2, 26 } as asn1::ObjectIdentifier), crypto::SHA256: (([integer]) { 2, 16, 840, 1, 101, 3, 4, 2, 1 } as asn1::ObjectIdentifier), crypto::SHA384: (([integer]) { 2, 16, 840, 1, 101, 3, 4, 2, 2 } as asn1::ObjectIdentifier), crypto::SHA512: (([integer]) { 2, 16, 840, 1, 101, 3, 4, 2, 3 } as asn1::ObjectIdentifier) }

// TODO(rlb): This is also from crypto/x509, so same comment as AGL's below
let signature_algorithm_details = ([struct { algo: x509::SignatureAlgorithm, oid: asn1::ObjectIdentifier, pub_key_algo: x509::PublicKeyAlgorithm, hash: crypto::Hash }]) { struct { algo: x509::SignatureAlgorithm, oid: asn1::ObjectIdentifier, pub_key_algo: x509::PublicKeyAlgorithm, hash: crypto::Hash } { algo: x509::MD2_WITH_RSA, oid: oid_signature_md2_with_rsa, pub_key_algo: x509::RSA, hash: (0 as crypto::Hash) }, struct { algo: x509::SignatureAlgorithm, oid: asn1::ObjectIdentifier, pub_key_algo: x509::PublicKeyAlgorithm, hash: crypto::Hash } { algo: x509::MD5_WITH_RSA, oid: oid_signature_md5_with_rsa, pub_key_algo: x509::RSA, hash: crypto::MD5 }, struct { algo: x509::SignatureAlgorithm, oid: asn1::ObjectIdentifier, pub_key_algo: x509::PublicKeyAlgorithm, hash: crypto::Hash } { algo: x509::SHA1_WITH_RSA, oid: oid_signature_sha1_with_rsa, pub_key_algo: x509::RSA, hash: crypto::SHA1 }, struct { algo: x509::SignatureAlgorithm, oid: asn1::ObjectIdentifier, pub_key_algo: x509::PublicKeyAlgorithm, hash: crypto::Hash } { algo: x509::SHA256_WITH_RSA, oid: oid_signature_sha256_with_rsa, pub_key_algo: x509::RSA, hash: crypto::SHA256 }, struct { algo: x509::SignatureAlgorithm, oid: asn1::ObjectIdentifier, pub_key_algo: x509::PublicKeyAlgorithm, hash: crypto::Hash } { algo: x509::SHA384_WITH_RSA, oid: oid_signature_sha384_with_rsa, pub_key_algo: x509::RSA, hash: crypto::SHA384 }, struct { algo: x509::SignatureAlgorithm, oid: asn1::ObjectIdentifier, pub_key_algo: x509::PublicKeyAlgorithm, hash: crypto::Hash } { algo: x509::SHA512_WITH_RSA, oid: oid_signature_sha512_with_rsa, pub_key_algo: x509::RSA, hash: crypto::SHA512 }, struct { algo: x509::SignatureAlgorithm, oid: asn1::ObjectIdentifier, pub_key_algo: x509::PublicKeyAlgorithm, hash: crypto::Hash } { algo: x509::DSA_WITH_SHA1, oid: oid_signature_dsa_with_sha1, pub_key_algo: x509::DSA, hash: crypto::SHA1 }, struct { algo: x509::SignatureAlgorithm, oid: asn1::ObjectIdentifier, pub_key_algo: x509::PublicKeyAlgorithm, hash: crypto::Hash } { algo: x509::DSA_WITH_SHA256, oid: oid_signature_dsa_with_sha256, pub_key_algo: x509::DSA, hash: crypto::SHA256 }, struct { algo: x509::SignatureAlgorithm, oid: asn1::ObjectIdentifier, pub_key_algo: x509::PublicKeyAlgorithm, hash: crypto::Hash } { algo: x509::ECDSA_WITH_SHA1, oid: oid_signature_ecdsa_with_sha1, pub_key_algo: x509::ECDSA, hash: crypto::SHA1 }, struct { algo: x509::SignatureAlgorithm, oid: asn1::ObjectIdentifier, pub_key_algo: x509::PublicKeyAlgorithm, hash: crypto::Hash } { algo: x509::ECDSA_WITH_SHA256, oid: oid_signature_ecdsa_with_sha256, pub_key_algo: x509::ECDSA, hash: crypto::SHA256 }, struct { algo: x509::SignatureAlgorithm, oid: asn1::ObjectIdentifier, pub_key_algo: x509::PublicKeyAlgorithm, hash: crypto::Hash } { algo: x509::ECDSA_WITH_SHA384, oid: oid_signature_ecdsa_with_sha384, pub_key_algo: x509::ECDSA, hash: crypto::SHA384 }, struct { algo: x509::SignatureAlgorithm, oid: asn1::ObjectIdentifier, pub_key_algo: x509::PublicKeyAlgorithm, hash: crypto::Hash } { algo: x509::ECDSA_WITH_SHA512, oid: oid_signature_ecdsa_with_sha512, pub_key_algo: x509::ECDSA, hash: crypto::SHA512 } }

// TODO(rlb): This is also from crypto/x509, so same comment as AGL's below
function signing_params_for_public_key(pub: any, requested_sig_algo: x509::SignatureAlgorithm) -> (crypto::Hash, pkix::AlgorithmIdentifier, Error) {
    let mutable hash_func: crypto::Hash = 0
    _ = hash_func
    let mutable sig_algo: pkix::AlgorithmIdentifier = pkix::AlgorithmIdentifier {}
    _ = sig_algo
    let mutable err: Error = nil
    _ = err
    let mutable pub_type: x509::PublicKeyAlgorithm = 0
    when pub is {
        &rsa::PublicKey => {
            pub_type = x509::RSA
            hash_func = crypto::SHA256
            sig_algo.algorithm = oid_signature_sha256_with_rsa
            sig_algo.parameters = asn1::RawValue { tag: 5 }
        }
        &ecdsa::PublicKey as pub_1 => {
            pub_type = x509::ECDSA
            when pub_1.curve is {
                elliptic::p224() | elliptic::p256() => {
                    hash_func = crypto::SHA256
                    sig_algo.algorithm = oid_signature_ecdsa_with_sha256
                }
                elliptic::p384() => {
                    hash_func = crypto::SHA384
                    sig_algo.algorithm = oid_signature_ecdsa_with_sha384
                }
                elliptic::p521() => {
                    hash_func = crypto::SHA512
                    sig_algo.algorithm = oid_signature_ecdsa_with_sha512
                }
                _ => {
                    err = errors::new("x509: unknown elliptic curve")
                }
            }
        }
        _ => {
            err = errors::new("x509: only RSA and ECDSA keys supported")
        }
    }
    if err != nil {
        return (hash_func, sig_algo, err)
    }
    if requested_sig_algo == 0 {
        return (hash_func, sig_algo, err)
    }
    let mutable found = false
    for details in signature_algorithm_details {
        if details.algo == requested_sig_algo {
            if details.pub_key_algo != pub_type {
                err = errors::new("x509: requested SignatureAlgorithm does not match private key type")
                return (hash_func, sig_algo, err)
            }
            (sig_algo.algorithm, hash_func) = (details.oid, details.hash)
            if hash_func == 0 {
                err = errors::new("x509: cannot sign with hash function requested")
                return (hash_func, sig_algo, err)
            }
            found = true
            break
        }
    }
    if not found {
        err = errors::new("x509: unknown SignatureAlgorithm")
    }
    return (hash_func, sig_algo, err)
}

// TODO(agl): this is taken from crypto/x509 and so should probably be exported
// from crypto/x509 or crypto/x509/pkix.
function get_signature_algorithm_from_oid(oid: asn1::ObjectIdentifier) -> x509::SignatureAlgorithm {
    for details in signature_algorithm_details {
        if oid.equal(details.oid) {
            return details.algo
        }
    }
    return x509::UNKNOWN_SIGNATURE_ALGORITHM
}

// TODO(rlb): This is not taken from crypto/x509, but it's of the same general form.
function get_hash_algorithm_from_oid(target: asn1::ObjectIdentifier) -> crypto::Hash {
    for (hash, oid) in hash_oi_ds {
        if oid.equal(target) {
            return hash
        }
    }
    return (0 as crypto::Hash)
}

function get_oid_from_hash_algorithm(target: crypto::Hash) -> asn1::ObjectIdentifier {
    for (hash, oid) in hash_oi_ds {
        if hash == target {
            return oid
        }
    }
    return nil
}

// The status values that can be expressed in OCSP. See RFC 6960.
// These are used for the Response.Status field.
// Good means that the certificate is valid.
export const GOOD = 0
// Revoked means that the certificate has been deliberately revoked.
export const REVOKED = 1
// Unknown means that the OCSP responder doesn't know about the certificate.
export const UNKNOWN = 2
// ServerFailed is unused and was never used (see
// https://go-review.googlesource.com/#/c/18944). ParseResponse will
// return a ResponseError when an error response is parsed.
export const SERVER_FAILED = 3

// The enumerated reasons for revoking a certificate. See RFC 5280.
export const UNSPECIFIED = 0
export const KEY_COMPROMISE = 1
export const CA_COMPROMISE = 2
export const AFFILIATION_CHANGED = 3
export const SUPERSEDED = 4
export const CESSATION_OF_OPERATION = 5
export const CERTIFICATE_HOLD = 6
export const REMOVE_FROM_CRL = 8
export const PRIVILEGE_WITHDRAWN = 9
export const AA_COMPROMISE = 10

// Request represents an OCSP request. See RFC 6960.
export struct Request {
    export hash_algorithm: crypto::Hash `json:"HashAlgorithm" xml:"HashAlgorithm,xdefault"`,
    export issuer_name_hash: [byte] `json:"IssuerNameHash" xml:"IssuerNameHash,xdefault"`,
    export issuer_key_hash: [byte] `json:"IssuerKeyHash" xml:"IssuerKeyHash,xdefault"`,
    export serial_number: &big::Int `json:"SerialNumber" xml:"SerialNumber,xdefault"`,
}

// Marshal marshals the OCSP request to ASN.1 DER encoded form.
export function (req: &Request).marshal() -> ([byte], Error) {
    let hash_alg = get_oid_from_hash_algorithm(req.hash_algorithm)
    if hash_alg == nil {
        return (nil, errors::new("unknown hash algorithm"))
    }
    return asn1::marshal(OcspRequest { tbs_request: TbsRequest { version: 0, request_list: ([Request_1]) { Request_1 { cert: CertID { hash_algorithm: pkix::AlgorithmIdentifier { algorithm: hash_alg, parameters: asn1::RawValue { tag: 5 } }, name_hash: req.issuer_name_hash, issuer_key_hash: req.issuer_key_hash, serial_number: req.serial_number } } } } })
}

// Response represents an OCSP response containing a single SingleResponse. See
// RFC 6960.
export struct Response {
    export raw: [byte] `json:"Raw" xml:"Raw,xdefault"`,
    export status: integer `json:"Status" xml:"Status,xdefault"`,
    export serial_number: &big::Int `json:"SerialNumber" xml:"SerialNumber,xdefault"`,
    export produced_at: time::Time `json:"ProducedAt" xml:"ProducedAt,xdefault"`,
    export this_update: time::Time `json:"ThisUpdate" xml:"ThisUpdate,xdefault"`,
    export next_update: time::Time `json:"NextUpdate" xml:"NextUpdate,xdefault"`,
    export revoked_at: time::Time `json:"RevokedAt" xml:"RevokedAt,xdefault"`,
    export revocation_reason: integer `json:"RevocationReason" xml:"RevocationReason,xdefault"`,
    export certificate: &x509::Certificate `json:"Certificate" xml:"Certificate,xdefault"`,
    export tbs_response_data: [byte] `json:"TBSResponseData" xml:"TBSResponseData,xdefault"`,
    export signature: [byte] `json:"Signature" xml:"Signature,xdefault"`,
    export signature_algorithm: x509::SignatureAlgorithm `json:"SignatureAlgorithm" xml:"SignatureAlgorithm,xdefault"`,
    export issuer_hash: crypto::Hash `json:"IssuerHash" xml:"IssuerHash,xdefault"`,
    export raw_responder_name: [byte] `json:"RawResponderName" xml:"RawResponderName,xdefault"`,
    export responder_key_hash: [byte] `json:"ResponderKeyHash" xml:"ResponderKeyHash,xdefault"`,
    export extensions: [pkix::Extension] `json:"Extensions" xml:"Extensions,xdefault"`,
    export extra_extensions: [pkix::Extension] `json:"ExtraExtensions" xml:"ExtraExtensions,xdefault"`,
}

// These are pre-serialized error responses for the various non-success codes
// defined by OCSP. The Unauthorized code in particular can be used by an OCSP
// responder that supports only pre-signed responses as a response to requests
// for certificates with unknown status. See RFC 5019.
export let malformed_request_error_response = ([byte]) { 0x30, 0x03, 0x0A, 0x01, 0x01 }
export let internal_error_error_response = ([byte]) { 0x30, 0x03, 0x0A, 0x01, 0x02 }
export let try_later_error_response = ([byte]) { 0x30, 0x03, 0x0A, 0x01, 0x03 }
export let sig_requred_error_response = ([byte]) { 0x30, 0x03, 0x0A, 0x01, 0x05 }
export let unauthorized_error_response = ([byte]) { 0x30, 0x03, 0x0A, 0x01, 0x06 }

// CheckSignatureFrom checks that the signature in resp is a valid signature
// from issuer. This should only be used if resp.Certificate is nil. Otherwise,
// the OCSP response contained an intermediate certificate that created the
// signature. That signature is checked by ParseResponse and only
// resp.Certificate remains to be validated.
export function (resp: &Response).check_signature_from(issuer: &x509::Certificate) -> Error {
    return issuer.check_signature(resp.signature_algorithm, resp.tbs_response_data, resp.signature)
}

// ParseError results from an invalid OCSP response.
export type ParseError = string

export function (p: ParseError).error() -> string {
    return (p as string)
}

// ParseRequest parses an OCSP request in DER form. It only supports
// requests for a single certificate identifier. If a request includes
// multiple certificate identifiers, only the first will be included in
// the parsed Request. Signed requests are not supported. If a request
// includes a signature, it will result in a ParseError.
export function parse_request(bytes: [byte]) -> (&Request, Error) {
    let req: OcspRequest = OcspRequest {}
    let (rest, err) = asn1::unmarshal(bytes, &req)
    if err != nil {
        return (nil, err)
    }
    if rest.length() > 0 {
        return (nil, ("trailing data in OCSP request" as ParseError))
    }
    if req.optional_signature.full_bytes.length() > 0 {
        return (nil, ("signed OCSP requests are not supported" as ParseError))
    }
    if req.tbs_request.request_list.length() == 0 {
        return (nil, ("OCSP request contains no request body" as ParseError))
    }
    let inner_request = req.tbs_request.request_list[0]
    let hash_func = get_hash_algorithm_from_oid(inner_request.cert.hash_algorithm.algorithm)
    if hash_func == (0 as crypto::Hash) {
        return (nil, ("OCSP request uses unknown hash function" as ParseError))
    }
    return (&Request { hash_algorithm: hash_func, issuer_name_hash: inner_request.cert.name_hash, issuer_key_hash: inner_request.cert.issuer_key_hash, serial_number: inner_request.cert.serial_number }, nil)
}

// ParseResponse parses an OCSP response in DER form. The response must contain
// only one certificate status. To parse the status of a specific certificate
// from a response which may contain multiple statuses, use ParseResponseForCert
// instead.
//
// If the response contains an embedded certificate, then that certificate will
// be used to verify the response signature. If the response contains an
// embedded certificate and issuer is not nil, then issuer will be used to verify
// the signature on the embedded certificate.
//
// If the response does not contain an embedded certificate and issuer is not
// nil, then issuer will be used to verify the response signature.
//
// Invalid responses and parse failures will result in a ParseError.
// Error responses will result in a ResponseError.
export function parse_response(bytes: [byte], issuer: &x509::Certificate) -> (&Response, Error) {
    return parse_response_for_cert(bytes, nil, issuer)
}

// ParseResponseForCert acts identically to ParseResponse, except it supports
// parsing responses that contain multiple statuses. If the response contains
// multiple statuses and cert is not nil, then ParseResponseForCert will return
// the first status which contains a matching serial, otherwise it will return an
// error. If cert is nil, then the first status in the response will be returned.
export function parse_response_for_cert(bytes: [byte], cert: &x509::Certificate, issuer: &x509::Certificate) -> (&Response, Error) {
    let resp: ResponseASN1 = ResponseASN1 {}
    let (mutable rest, mutable err) = asn1::unmarshal(bytes, &resp)
    if err != nil {
        return (nil, err)
    }
    if rest.length() > 0 {
        return (nil, ("trailing data in OCSP response" as ParseError))
    }
    {
        let status = (resp.status as ResponseStatus)
        if status != SUCCESS {
            return (nil, ResponseError { status: status })
        }
    }
    if not resp.response.response_type.equal(id_pkixocsp_basic) {
        return (nil, ("bad OCSP response type" as ParseError))
    }
    let basic_resp: BasicResponse = BasicResponse {}
    (rest, err) = asn1::unmarshal(resp.response.response, &basic_resp)
    if err != nil {
        return (nil, err)
    }
    if rest.length() > 0 {
        return (nil, ("trailing data in OCSP response" as ParseError))
    }
    {
        let n = basic_resp.tbs_response_data.responses.length()
        if (n == 0) or ((cert == nil) and (n > 1)) {
            return (nil, ("OCSP response contains bad number of responses" as ParseError))
        }
    }
    let mutable single_resp: SingleResponse = SingleResponse {}
    if cert == nil {
        single_resp = basic_resp.tbs_response_data.responses[0]
    } else {
        let mutable match = false
        for resp_1 in basic_resp.tbs_response_data.responses {
            if cert.serial_number.cmp(resp_1.cert_id.serial_number) == 0 {
                single_resp = resp_1
                match = true
                break
            }
        }
        if not match {
            return (nil, ("no response matching the supplied certificate" as ParseError))
        }
    }
    let mutable ret = &Response { raw: bytes, tbs_response_data: basic_resp.tbs_response_data.raw, signature: basic_resp.signature.right_align(), signature_algorithm: get_signature_algorithm_from_oid(basic_resp.signature_algorithm.algorithm), extensions: single_resp.single_extensions, serial_number: single_resp.cert_id.serial_number, produced_at: basic_resp.tbs_response_data.produced_at, this_update: single_resp.this_update, next_update: single_resp.next_update }
    let raw_responder_id = basic_resp.tbs_response_data.raw_responder_id
    when raw_responder_id.tag is {
        1 => {
            let rdn: pkix::RDNSequence = nil
            {
                let (mutable rest_1, mutable err_1) = asn1::unmarshal(raw_responder_id.bytes, &rdn)
                if (err_1 != nil) or (rest_1.length() != 0) {
                    return (nil, ("invalid responder name" as ParseError))
                }
            }
            ret.raw_responder_name = raw_responder_id.bytes
        }
        2 => {
            {
                let (mutable rest_2, mutable err_2) = asn1::unmarshal(raw_responder_id.bytes, &ret.responder_key_hash)
                if (err_2 != nil) or (rest_2.length() != 0) {
                    return (nil, ("invalid responder key hash" as ParseError))
                }
            }
        }
        _ => {
            return (nil, ("invalid responder id tag" as ParseError))
        }
    }
    if basic_resp.certificates.length() > 0 {
        (ret.certificate, err) = x509::parse_certificate(basic_resp.certificates[0].full_bytes)
        if err != nil {
            return (nil, err)
        }
        {
            let mutable err_3 = ret.check_signature_from(ret.certificate)
            if err_3 != nil {
                return (nil, (("bad signature on embedded certificate: " + err_3.error()) as ParseError))
            }
        }
        if issuer != nil {
            {
                let mutable err_4 = issuer.check_signature(ret.certificate.signature_algorithm, ret.certificate.raw_tbs_certificate, ret.certificate.signature)
                if err_4 != nil {
                    return (nil, (("bad OCSP signature: " + err_4.error()) as ParseError))
                }
            }
        }
    } else if issuer != nil {
        {
            let mutable err_5 = ret.check_signature_from(issuer)
            if err_5 != nil {
                return (nil, (("bad OCSP signature: " + err_5.error()) as ParseError))
            }
        }
    }
    for ext in single_resp.single_extensions {
        if ext.critical {
            return (nil, ("unsupported critical extension" as ParseError))
        }
    }
    for (h, oid) in hash_oi_ds {
        if single_resp.cert_id.hash_algorithm.algorithm.equal(oid) {
            ret.issuer_hash = h
            break
        }
    }
    if ret.issuer_hash == 0 {
        return (nil, ("unsupported issuer hash algorithm" as ParseError))
    }
    when {
        (single_resp.good as boolean) => {
            ret.status = GOOD
        }
        (single_resp.unknown as boolean) => {
            ret.status = UNKNOWN
        }
        _ => {
            ret.status = REVOKED
            ret.revoked_at = single_resp.revoked.revocation_time
            ret.revocation_reason = (single_resp.revoked.reason as integer)
        }
    }
    return (ret, nil)
}

// RequestOptions contains options for constructing OCSP requests.
export struct RequestOptions {
    export hash_field: crypto::Hash `json:"Hash" xml:"Hash,xdefault"`,
}

function (opts: &RequestOptions).hash() -> crypto::Hash {
    if (opts == nil) or (opts.hash_field == 0) {
        return crypto::SHA1
    }
    return opts.hash_field
}

// CreateRequest returns a DER-encoded, OCSP request for the status of cert. If
// opts is nil then sensible defaults are used.
export function create_request(cert: &x509::Certificate, issuer: &x509::Certificate, opts: &RequestOptions) -> ([byte], Error) {
    let hash_func = opts.hash()
    let (_, ok) = hash_oi_ds[hash_func]
    if not ok {
        return (nil, x509::err_unsupported_algorithm)
    }
    if not hash_func.available() {
        return (nil, x509::err_unsupported_algorithm)
    }
    let h = opts.hash().new()
    let public_key_info: struct { export algorithm: pkix::AlgorithmIdentifier `json:"Algorithm" xml:"Algorithm,xdefault"`, export public_key: asn1::BitString `json:"PublicKey" xml:"PublicKey,xdefault"` } = struct { export algorithm: pkix::AlgorithmIdentifier `json:"Algorithm" xml:"Algorithm,xdefault"`, export public_key: asn1::BitString `json:"PublicKey" xml:"PublicKey,xdefault"` } {}
    {
        let (_, err) = asn1::unmarshal(issuer.raw_subject_public_key_info, &public_key_info)
        if err != nil {
            return (nil, err)
        }
    }
    h.write(public_key_info.public_key.right_align())
    let issuer_key_hash = h.sum(nil)
    h.reset()
    h.write(issuer.raw_subject)
    let issuer_name_hash = h.sum(nil)
    let req = &Request { hash_algorithm: hash_func, issuer_name_hash: issuer_name_hash, issuer_key_hash: issuer_key_hash, serial_number: cert.serial_number }
    return req.marshal()
}

// CreateResponse returns a DER-encoded OCSP response with the specified contents.
// The fields in the response are populated as follows:
//
// The responder cert is used to populate the responder's name field, and the
// certificate itself is provided alongside the OCSP response signature.
//
// The issuer cert is used to populate the IssuerNameHash and IssuerKeyHash fields.
//
// The template is used to populate the SerialNumber, Status, RevokedAt,
// RevocationReason, ThisUpdate, and NextUpdate fields.
//
// If template.IssuerHash is not set, SHA1 will be used.
//
// The ProducedAt date is automatically set to the current date, to the nearest minute.
export function create_response(issuer: &x509::Certificate, responder_cert: &x509::Certificate, mutable template: Response, priv: crypto::Signer) -> ([byte], Error) {
    let public_key_info: struct { export algorithm: pkix::AlgorithmIdentifier `json:"Algorithm" xml:"Algorithm,xdefault"`, export public_key: asn1::BitString `json:"PublicKey" xml:"PublicKey,xdefault"` } = struct { export algorithm: pkix::AlgorithmIdentifier `json:"Algorithm" xml:"Algorithm,xdefault"`, export public_key: asn1::BitString `json:"PublicKey" xml:"PublicKey,xdefault"` } {}
    {
        let (_, mutable err) = asn1::unmarshal(issuer.raw_subject_public_key_info, &public_key_info)
        if err != nil {
            return (nil, err)
        }
    }
    if template.issuer_hash == 0 {
        template.issuer_hash = crypto::SHA1
    }
    let hash_oid = get_oid_from_hash_algorithm(template.issuer_hash)
    if hash_oid == nil {
        return (nil, errors::new("unsupported issuer hash algorithm"))
    }
    if not template.issuer_hash.available() {
        return (nil, fmt::errorf("issuer hash algorithm %v not linked into binary", template.issuer_hash))
    }
    let h = template.issuer_hash.new()
    h.write(public_key_info.public_key.right_align())
    let issuer_key_hash = h.sum(nil)
    h.reset()
    h.write(issuer.raw_subject)
    let issuer_name_hash = h.sum(nil)
    let mutable inner_response = SingleResponse { cert_id: CertID { hash_algorithm: pkix::AlgorithmIdentifier { algorithm: hash_oid, parameters: asn1::RawValue { tag: 5 } }, name_hash: issuer_name_hash, issuer_key_hash: issuer_key_hash, serial_number: template.serial_number }, this_update: template.this_update.utc(), next_update: template.next_update.utc(), single_extensions: template.extra_extensions }
    when template.status is {
        GOOD => {
            inner_response.good = true
        }
        UNKNOWN => {
            inner_response.unknown = true
        }
        REVOKED => {
            inner_response.revoked = RevokedInfo { revocation_time: template.revoked_at.utc(), reason: (template.revocation_reason as asn1::Enumerated) }
        }
    }
    let raw_responder_id = asn1::RawValue { class: 2, tag: 1, is_compound: true, bytes: responder_cert.raw_subject }
    let tbs_response_data = ResponseData { version: 0, raw_responder_id: raw_responder_id, produced_at: time::now().truncate(time::MINUTE).utc(), responses: ([SingleResponse]) { inner_response } }
    let (tbs_response_data_der, mutable err_1) = asn1::marshal(tbs_response_data)
    if err_1 != nil {
        return (nil, err_1)
    }
    let (hash_func, signature_algorithm, _tmp) = signing_params_for_public_key(priv.public(), template.signature_algorithm)
    err_1 = _tmp
    if err_1 != nil {
        return (nil, err_1)
    }
    let response_hash = hash_func.new()
    response_hash.write(tbs_response_data_der)
    let (signature, _tmp_1) = priv.sign(rand::reader, response_hash.sum(nil), hash_func)
    err_1 = _tmp_1
    if err_1 != nil {
        return (nil, err_1)
    }
    let mutable response = BasicResponse { tbs_response_data: tbs_response_data, signature_algorithm: signature_algorithm, signature: asn1::BitString { bytes: signature, bit_length: 8 * signature.length() } }
    if template.certificate != nil {
        response.certificates = ([asn1::RawValue]) { asn1::RawValue { full_bytes: template.certificate.raw } }
    }
    let (response_der, _tmp_2) = asn1::marshal(response)
    err_1 = _tmp_2
    if err_1 != nil {
        return (nil, err_1)
    }
    return asn1::marshal(ResponseASN1 { status: (SUCCESS as asn1::Enumerated), response: ResponseBytes { response_type: id_pkixocsp_basic, response: response_der } })
}
