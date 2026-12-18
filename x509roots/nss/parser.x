// Copyright 2023 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package nss provides functionality for parsing NSS certdata.txt
// formatted certificate lists and extracting serverAuth roots. Most
// users should not use this package themselves, and should instead
// rely on the golang.org/x/crypto/x509roots/fallback package which
// calls x509.SetFallbackRoots on a pre-parsed set of roots.

module nss

import bufio
import bytes
import crypto.sha1
import crypto.x509
import errors
import fmt
import io
import strconv
import strings
import time

// Constraint is a constraint to be applied to a certificate or
// certificate chain.
export interface Constraint {
    function kind() -> Kind
}

// Kind is the constraint kind, using the NSS enumeration.
export type Kind = integer

export const CKA_NSS_SERVER_DISTRUST_AFTER: Kind = 0

// DistrustAfter is a Constraint that indicates a certificate has a
// CKA_NSS_SERVER_DISTRUST_AFTER constraint. This constraint defines a date
// after which any certificate issued which is rooted by the constrained
// certificate should be distrusted.
export type DistrustAfter = time::Time

export function (self_recv: DistrustAfter).kind() -> Kind {
    return CKA_NSS_SERVER_DISTRUST_AFTER
}

// A Certificate represents a single trusted serverAuth certificate in the NSS
// certdata.txt list and any constraints that should be applied to chains
// rooted by it.
export struct Certificate {
    export x509: &x509::Certificate `json:"X509" xml:"X509,xdefault"`,
    export constraints: [Constraint] `json:"Constraints" xml:"Constraints,xdefault"`,
}

function parse_mulit_line_octal(s: &bufio::Scanner) -> ([byte], Error) {
    let buf = bytes::new_buffer(nil)
    while s.scan() {
        if s.text() == "END" {
            break
        }
        let (b, err) = strconv::unquote(fmt::sprintf("\"%s\"", s.text()))
        if err != nil {
            return (nil, err)
        }
        buf.write((b as [byte]))
    }
    return (buf.bytes(), nil)
}

struct CertObj {
    c: &x509::Certificate,
    export distrust_after: &time::Time `json:"DistrustAfter" xml:"DistrustAfter,xdefault"`,
}

function parse_cert_class(s: &bufio::Scanner) -> ([byte; sha1::SIZE], &CertObj, Error) {
    let mutable h: [byte; sha1::SIZE] = ([byte; sha1::SIZE])::zero()
    let mutable co = &CertObj {}
    while s.scan() {
        let l = s.text()
        if l == "" {
            break
        }
        if strings::has_prefix(l, "CKA_VALUE") {
            let (b, mutable err) = parse_mulit_line_octal(s)
            if err != nil {
                return (h, nil, err)
            }
            (co.c, err) = x509::parse_certificate(b)
            if err != nil {
                return (h, nil, err)
            }
            h = sha1::sum(b)
        } else if strings::has_prefix(l, "CKA_NSS_MOZILLA_CA_POLICY CK_BBOOL CK_FALSE") {
            return (h, nil, nil)
        } else if l == "CKA_NSS_SERVER_DISTRUST_AFTER MULTILINE_OCTAL" {
            let (date_str, mutable err_1) = parse_mulit_line_octal(s)
            if err_1 != nil {
                return (h, nil, err_1)
            }
            let (t, _tmp) = time::parse("060102150405Z0700", (date_str as string))
            err_1 = _tmp
            if err_1 != nil {
                return (h, nil, err_1)
            }
            co.distrust_after = &t
        }
    }
    if co.c == nil {
        return (h, nil, errors::new("malformed CKO_CERTIFICATE object"))
    }
    return (h, co, nil)
}

struct TrustObj {
    trusted: boolean,
}

function parse_trust_class(s: &bufio::Scanner) -> ([byte; sha1::SIZE], &TrustObj, Error) {
    let h: [byte; sha1::SIZE] = ([byte; sha1::SIZE])::zero()
    let mutable to = &TrustObj { trusted: false }
    while s.scan() {
        let l = s.text()
        if l == "" {
            break
        }
        if l == "CKA_CERT_SHA1_HASH MULTILINE_OCTAL" {
            let (hash, err) = parse_mulit_line_octal(s)
            if err != nil {
                return (h, nil, err)
            }
            h[..].copy_from(hash)
        } else if l == "CKA_TRUST_SERVER_AUTH CK_TRUST CKT_NSS_TRUSTED_DELEGATOR" {
            to.trusted = true
        }
    }
    return (h, to, nil)
}

// manualExclusions contains a map of SHA1 fingerprints of roots that we manually exclude
// from the bundle for various reasons.
let manual_exclusions = ({string: boolean}) { "3143649becce27eced3a3f0b8f0de4e891ddeeca": true }

// Parse parses a NSS certdata.txt formatted file, returning only
// trusted serverAuth roots, as well as any additional constraints. This parser
// is very opinionated, only returning roots that are currently trusted for
// serverAuth. As such roots returned by this package should only be used for
// making trust decisions about serverAuth certificates, as the trust status for
// other uses is not considered. Using the roots returned by this package for
// trust decisions should be done carefully.
//
// Some roots returned by the parser may include additional constraints
// (currently only DistrustAfter) which need to be considered when verifying
// certificates which chain to them.
//
// Parse is not intended to be a general purpose parser for certdata.txt.
export function parse(r: io::Reader) -> ([&Certificate], Error) {
    let scanner = bufio::new_scanner(r)
    struct NssEntry {
        cert: &CertObj,
        trust: &TrustObj,
    }
    let mutable entries = ({[byte; sha1::SIZE]: &NssEntry})::new()
    while scanner.scan() {
        if not strings::has_prefix(scanner.text(), "CKA_CLASS") {
            continue
        }
        let f = strings::fields(scanner.text())
        if f.length() != 3 {
            return (nil, errors::new("malformed CKA_CLASS"))
        }
        when f[2] is {
            "CKO_CERTIFICATE" => {
                let (h, co, err) = parse_cert_class(scanner)
                if err != nil {
                    return (nil, err)
                }
                if co != nil {
                    let (mutable e, ok) = entries[h]
                    if not ok {
                        e = &NssEntry {}
                        entries[h] = e
                    }
                    e.cert = co
                }
            }
            "CKO_NSS_TRUST" => {
                let (h_1, to, err_1) = parse_trust_class(scanner)
                if err_1 != nil {
                    return (nil, err_1)
                }
                if to != nil {
                    let (mutable e_1, ok_1) = entries[h_1]
                    if not ok_1 {
                        e_1 = &NssEntry {}
                        entries[h_1] = e_1
                    }
                    e_1.trust = to
                }
            }
        }
    }
    {
        let err_2 = scanner.err()
        if err_2 != nil {
            return (nil, err_2)
        }
    }
    let mutable certs: [&Certificate] = nil
    for (h_2, e_2) in entries {
        if (e_2.cert == nil) and (e_2.trust != nil) {
            continue
        } else if (e_2.cert != nil) and (e_2.trust == nil) {
            return (nil, fmt::errorf("missing trust object for certificate with SHA1 hash: %x", h_2))
        }
        if not e_2.trust.trusted {
            continue
        }
        if manual_exclusions[fmt::sprintf("%x", h_2)] {
            continue
        }
        let mutable nss_cert = &Certificate { x509: e_2.cert.c }
        if e_2.cert.distrust_after != nil {
            nss_cert.constraints = nss_cert.constraints.appending(((*e_2.cert.distrust_after) as DistrustAfter))
        }
        certs = certs.appending(nss_cert)
    }
    return (certs, nil)
}
