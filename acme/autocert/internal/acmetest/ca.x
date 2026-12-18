// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package acmetest provides types for testing acme and autocert packages.
//
// TODO: Consider moving this to x/crypto/acme/internal/acmetest for acme tests as well.

module acmetest

import context
import crypto
import crypto.ecdsa
import crypto.elliptic
import crypto.rand
import crypto.rsa
import crypto.tls
import crypto.x509
import crypto.x509.pkix
import encoding.asn1
import encoding.base64
import encoding.json
import encoding.pem
import fmt
import io
import math.big
import net
import net.http
import net.http.httptest
import path
import strconv
import strings
import sync
import testing
import time
import "golang.org/x/crypto/acme"

// CAServer is a simple test server which implements ACME spec bits needed for testing.
export struct CAServer {
    root_key: crypto::Signer,
    root_cert: [byte],
    root_template: &x509::Certificate,
    t: &testing::T,
    server: &httptest::Server,
    issuer: pkix::Name,
    challenge_types_field: [string],
    url_field: string,
    roots_field: &x509::CertPool,
    eab_required: boolean,
    mu: sync::Mutex,
    cert_count: integer,
    acct_registered: boolean,
    domain_addr: {string: string},
    domain_get_cert: {string: GetCertificateFunc},
    domain_handler: {string: http::Handler},
    valid_authz: {string: &Authorization},
    authorizations: [&Authorization],
    orders: [&Order],
    errors: [Error],
}

type GetCertificateFunc = (hello: &tls::ClientHelloInfo) -> (&tls::Certificate, Error)

// NewCAServer creates a new ACME test server. The returned CAServer issues
// certs signed with the CA roots available in the Roots field.
export function new_ca_server(t: &testing::T) -> &CAServer {
    let mutable ca = &CAServer { t: t, challenge_types_field: ([string]) { "fake-01", "tls-alpn-01", "http-01" }, domain_addr: ({string: string})::new(), domain_get_cert: ({string: GetCertificateFunc})::new(), domain_handler: ({string: http::Handler})::new(), valid_authz: ({string: &Authorization})::new() }
    ca.server = httptest::new_unstarted_server((ca.handle as http::HandlerFunc))
    let (r, err) = rand::int_val(rand::reader, big::new_int(1000000))
    if err != nil {
        panic(fmt::sprintf("rand.Int: %v", err))
    }
    ca.issuer = pkix::Name { organization: ([string]) { "Test Acme Co" }, common_name: "Root CA " + r.string() }
    return ca
}

function (mutable ca: &CAServer).generate_root() {
    let (key, mutable err) = ecdsa::generate_key(elliptic::p256(), rand::reader)
    if err != nil {
        panic(fmt::sprintf("ecdsa.GenerateKey: %v", err))
    }
    let tmpl = &x509::Certificate { serial_number: big::new_int(1), subject: ca.issuer, not_before: time::now(), not_after: time::now().add(365 * 24 * time::HOUR), key_usage: x509::KEY_USAGE_CERT_SIGN, basic_constraints_valid: true, is_ca: true }
    let (der, _tmp) = x509::create_certificate(rand::reader, tmpl, tmpl, &key.public_key, key)
    err = _tmp
    if err != nil {
        panic(fmt::sprintf("x509.CreateCertificate: %v", err))
    }
    let (cert, _tmp_1) = x509::parse_certificate(der)
    err = _tmp_1
    if err != nil {
        panic(fmt::sprintf("x509.ParseCertificate: %v", err))
    }
    ca.roots_field = x509::new_cert_pool()
    ca.roots_field.add_cert(cert)
    ca.root_key = key
    ca.root_cert = der
    ca.root_template = tmpl
}

// IssuerName sets the name of the issuing CA.
export function (mutable ca: &CAServer).issuer_name(name: pkix::Name) -> &CAServer {
    if ca.url_field != "" {
        panic("IssuerName must be called before Start")
    }
    ca.issuer = name
    return ca
}

// ChallengeTypes sets the supported challenge types.
export function (mutable ca: &CAServer).challenge_types(types: [string]...) -> &CAServer {
    if ca.url_field != "" {
        panic("ChallengeTypes must be called before Start")
    }
    ca.challenge_types_field = types
    return ca
}

// URL returns the server address, after Start has been called.
export function (ca: &CAServer).url() -> string {
    if ca.url_field == "" {
        panic("URL called before Start")
    }
    return ca.url_field
}

// Roots returns a pool containing the CA root.
export function (ca: &CAServer).roots() -> &x509::CertPool {
    if ca.url_field == "" {
        panic("Roots called before Start")
    }
    return ca.roots_field
}

// ExternalAccountRequired makes an EAB JWS required for account registration.
export function (mutable ca: &CAServer).external_account_required() -> &CAServer {
    if ca.url_field != "" {
        panic("ExternalAccountRequired must be called before Start")
    }
    ca.eab_required = true
    return ca
}

// Start starts serving requests. The server address becomes available in the
// URL field.
export function (mutable ca: &CAServer).start() -> &CAServer {
    if ca.url_field == "" {
        ca.generate_root()
        ca.server.start()
        ca.t.cleanup(ca.server.close)
        ca.url_field = ca.server.url
    }
    return ca
}

function (ca: &CAServer).server_url(format: string, arg: [any]...) -> string {
    return ca.server.url + fmt::sprintf(format, arg...)
}

function (ca: &CAServer).addr(domain: string) -> (string, boolean) {
    ca.mu.lock()
    defer ca.mu.unlock()
    let (addr, ok) = ca.domain_addr[domain]
    return (addr, ok)
}

function (ca: &CAServer).get_cert(domain: string) -> (GetCertificateFunc, boolean) {
    ca.mu.lock()
    defer ca.mu.unlock()
    let (f, ok) = ca.domain_get_cert[domain]
    return (f, ok)
}

function (ca: &CAServer).get_handler(domain: string) -> (http::Handler, boolean) {
    ca.mu.lock()
    defer ca.mu.unlock()
    let (h, ok) = ca.domain_handler[domain]
    return (h, ok)
}

function (ca: &CAServer).http_errorf(w: http::ResponseWriter, code: integer, format: string, a: [any]...) {
    let s = fmt::sprintf(format, a...)
    ca.t.errorf(format, a...)
    http::error_val(w, s, code)
}

// Resolve adds a domain to address resolution for the ca to dial to
// when validating challenges for the domain authorization.
export function (mutable ca: &CAServer).resolve(domain: string, addr: string) {
    ca.mu.lock()
    defer ca.mu.unlock()
    ca.domain_addr[domain] = addr
}

// ResolveGetCertificate redirects TLS connections for domain to f when
// validating challenges for the domain authorization.
export function (mutable ca: &CAServer).resolve_get_certificate(domain: string, f: GetCertificateFunc) {
    ca.mu.lock()
    defer ca.mu.unlock()
    ca.domain_get_cert[domain] = f
}

// ResolveHandler redirects HTTP requests for domain to f when
// validating challenges for the domain authorization.
export function (mutable ca: &CAServer).resolve_handler(domain: string, h: http::Handler) {
    ca.mu.lock()
    defer ca.mu.unlock()
    ca.domain_handler[domain] = h
}

struct Discovery {
    export new_nonce: string `json:"newNonce" xml:"NewNonce,xdefault"`,
    export new_account: string `json:"newAccount" xml:"NewAccount,xdefault"`,
    export new_order: string `json:"newOrder" xml:"NewOrder,xdefault"`,
    export new_authz: string `json:"newAuthz" xml:"NewAuthz,xdefault"`,
    export meta: DiscoveryMeta `json:"meta,omitempty" xml:"Meta,xdefault"`,
}

struct DiscoveryMeta {
    export terms: string `json:"termsOfService,omitempty" xml:"Terms,xdefault"`,
    export external_account_required: boolean `json:"externalAccountRequired,omitempty" xml:"ExternalAccountRequired,xdefault"`,
}

struct Challenge {
    export uri: string `json:"uri" xml:"URI,xdefault"`,
    export type: string `json:"type" xml:"Type,xdefault"`,
    export token: string `json:"token" xml:"Token,xdefault"`,
}

struct Authorization {
    export status: string `json:"status" xml:"Status,xdefault"`,
    export challenges: [Challenge] `json:"challenges" xml:"Challenges,xdefault"`,
    domain: string,
    id: integer,
}

struct Order {
    export status: string `json:"status" xml:"Status,xdefault"`,
    export authz_ur_ls: [string] `json:"authorizations" xml:"AuthzURLs,xdefault"`,
    export finalize_url: string `json:"finalize" xml:"FinalizeURL,xdefault"`,
    export cert_url: string `json:"certificate" xml:"CertURL,xdefault"`,
    leaf: [byte],
}

function (mutable ca: &CAServer).handle(w: http::ResponseWriter, r: &http::Request) {
    ca.t.logf("%s %s", r.method, r.url)
    w.header().set("Replay-Nonce", "nonce")
    when {
        _ => {
            ca.http_errorf(w, http::STATUS_BAD_REQUEST, "unrecognized r.URL.Path: %s", r.url.path)
        }
        (r.url.path == "/") => {
            let resp = &Discovery { new_nonce: ca.server_url("/new-nonce"), new_account: ca.server_url("/new-account"), new_order: ca.server_url("/new-order"), meta: DiscoveryMeta { terms: ca.server_url("/terms"), external_account_required: ca.eab_required } }
            {
                let mutable err = json::new_encoder(w).encode(resp)
                if err != nil {
                    panic(fmt::sprintf("discovery response: %v", err))
                }
            }
        }
        (r.url.path == "/new-nonce") => {
            return
        }
        (r.url.path == "/new-account") => {
            ca.mu.lock()
            defer ca.mu.unlock()
            if ca.acct_registered {
                ca.http_errorf(w, http::STATUS_SERVICE_UNAVAILABLE, "multiple accounts are not implemented")
                return
            }
            ca.acct_registered = true
            let req: struct { export external_account_binding: json::RawMessage `json:"ExternalAccountBinding" xml:"ExternalAccountBinding,xdefault"` } = struct { export external_account_binding: json::RawMessage `json:"ExternalAccountBinding" xml:"ExternalAccountBinding,xdefault"` } {}
            {
                let mutable err_1 = decode_payload(&req, r.body)
                if err_1 != nil {
                    ca.http_errorf(w, http::STATUS_BAD_REQUEST, "%v", err_1)
                    return
                }
            }
            if ca.eab_required and (req.external_account_binding.length() == 0) {
                ca.http_errorf(w, http::STATUS_BAD_REQUEST, "registration failed: no JWS for EAB")
                return
            }
            w.header().set("Location", ca.server_url("/accounts/1"))
            w.write_header(http::STATUS_CREATED)
            w.write(("{}" as [byte]))
        }
        (r.url.path == "/new-order") => {
            let req_1: struct { export identifiers: [struct { export value: string `json:"Value" xml:"Value,xdefault"` }] `json:"Identifiers" xml:"Identifiers,xdefault"` } = struct { export identifiers: [struct { export value: string `json:"Value" xml:"Value,xdefault"` }] `json:"Identifiers" xml:"Identifiers,xdefault"` } {}
            {
                let mutable err_2 = decode_payload(&req_1, r.body)
                if err_2 != nil {
                    ca.http_errorf(w, http::STATUS_BAD_REQUEST, "%v", err_2)
                    return
                }
            }
            ca.mu.lock()
            defer ca.mu.unlock()
            let mutable o = &Order { status: acme::STATUS_PENDING }
            for id in req_1.identifiers {
                let z = ca.authz(id.value)
                o.authz_ur_ls = o.authz_ur_ls.appending(ca.server_url("/authz/%d", z.id))
            }
            let order_id = ca.orders.length()
            ca.orders = ca.orders.appending(o)
            w.header().set("Location", ca.server_url("/orders/%d", order_id))
            w.write_header(http::STATUS_CREATED)
            {
                let mutable err_3 = json::new_encoder(w).encode(o)
                if err_3 != nil {
                    panic(err_3)
                }
            }
        }
        strings::has_prefix(r.url.path, "/orders/") => {
            ca.mu.lock()
            defer ca.mu.unlock()
            let (mutable o_1, mutable err_4) = ca.stored_order(strings::trim_prefix(r.url.path, "/orders/"))
            if err_4 != nil {
                ca.http_errorf(w, http::STATUS_BAD_REQUEST, "%v", err_4)
                return
            }
            {
                let mutable err_5 = json::new_encoder(w).encode(o_1)
                if err_5 != nil {
                    panic(err_5)
                }
            }
        }
        strings::has_prefix(r.url.path, "/challenge/") => {
            let parts = strings::split(r.url.path, "/")
            let (typ, id_1) = (parts[parts.length() - 2], parts[parts.length() - 1])
            ca.mu.lock()
            let mutable supported = false
            for supp_typ in ca.challenge_types_field {
                if supp_typ == typ {
                    supported = true
                }
            }
            let (a, mutable err_6) = ca.stored_authz(id_1)
            ca.mu.unlock()
            if not supported {
                ca.http_errorf(w, http::STATUS_BAD_REQUEST, "unsupported challenge: %v", typ)
                return
            }
            if err_6 != nil {
                ca.http_errorf(w, http::STATUS_BAD_REQUEST, "challenge accept: %v", err_6)
                return
            }
            ca.validate_challenge(a, typ)
            w.write(("{}" as [byte]))
        }
        strings::has_prefix(r.url.path, "/authz/") => {
            let req_2: struct { export status: string `json:"Status" xml:"Status,xdefault"` } = struct { export status: string `json:"Status" xml:"Status,xdefault"` } {}
            decode_payload(&req_2, r.body)
            let deactivate = req_2.status == "deactivated"
            ca.mu.lock()
            defer ca.mu.unlock()
            let (mutable authz, mutable err_7) = ca.stored_authz(strings::trim_prefix(r.url.path, "/authz/"))
            if err_7 != nil {
                ca.http_errorf(w, http::STATUS_NOT_FOUND, "%v", err_7)
                return
            }
            if deactivate {
                authz.status = "deactivated"
                ca.t.logf("authz %d is now %s", authz.id, authz.status)
                ca.update_pending_orders()
            }
            {
                let mutable err_8 = json::new_encoder(w).encode(authz)
                if err_8 != nil {
                    panic(fmt::sprintf("encoding authz %d: %v", authz.id, err_8))
                }
            }
        }
        strings::has_prefix(r.url.path, "/new-cert/") => {
            ca.mu.lock()
            defer ca.mu.unlock()
            let order_id_1 = strings::trim_prefix(r.url.path, "/new-cert/")
            let (mutable o_2, mutable err_9) = ca.stored_order(order_id_1)
            if err_9 != nil {
                ca.http_errorf(w, http::STATUS_BAD_REQUEST, "%v", err_9)
                return
            }
            if o_2.status != acme::STATUS_READY {
                ca.http_errorf(w, http::STATUS_FORBIDDEN, "order status: %s", o_2.status)
                return
            }
            let req_3: struct { export csr: string `json:"csr" xml:"CSR,xdefault"` } = struct { export csr: string `json:"csr" xml:"CSR,xdefault"` } {}
            decode_payload(&req_3, r.body)
            let (b, _) = base64::raw_url_encoding.decode_string(req_3.csr)
            let (csr, _tmp) = x509::parse_certificate_request(b)
            err_9 = _tmp
            if err_9 != nil {
                ca.http_errorf(w, http::STATUS_BAD_REQUEST, "%v", err_9)
                return
            }
            let (der, _tmp_1) = ca.leaf_cert_1(csr)
            err_9 = _tmp_1
            if err_9 != nil {
                ca.http_errorf(w, http::STATUS_BAD_REQUEST, "new-cert response: ca.leafCert: %v", err_9)
                return
            }
            o_2.leaf = der
            o_2.cert_url = ca.server_url("/issued-cert/%s", order_id_1)
            o_2.status = acme::STATUS_VALID
            {
                let mutable err_10 = json::new_encoder(w).encode(o_2)
                if err_10 != nil {
                    panic(err_10)
                }
            }
        }
        strings::has_prefix(r.url.path, "/issued-cert/") => {
            ca.mu.lock()
            defer ca.mu.unlock()
            let (mutable o_3, mutable err_11) = ca.stored_order(strings::trim_prefix(r.url.path, "/issued-cert/"))
            if err_11 != nil {
                ca.http_errorf(w, http::STATUS_BAD_REQUEST, "%v", err_11)
                return
            }
            if o_3.status != acme::STATUS_VALID {
                ca.http_errorf(w, http::STATUS_FORBIDDEN, "order status: %s", o_3.status)
                return
            }
            w.header().set("Content-Type", "application/pem-certificate-chain")
            pem::encode(w, &pem::Block { type: "CERTIFICATE", bytes: o_3.leaf })
            pem::encode(w, &pem::Block { type: "CERTIFICATE", bytes: ca.root_cert })
        }
    }
}

// storedOrder retrieves a previously created order at index i.
// It requires ca.mu to be locked.
function (ca: &CAServer).stored_order(i: string) -> (&Order, Error) {
    let (idx, err) = strconv::atoi(i)
    if err != nil {
        return (nil, fmt::errorf("storedOrder: %v", err))
    }
    if idx < 0 {
        return (nil, fmt::errorf("storedOrder: invalid order index %d", idx))
    }
    if idx > (ca.orders.length() - 1) {
        return (nil, fmt::errorf("storedOrder: no such order %d", idx))
    }
    ca.update_pending_orders()
    return (ca.orders[idx], nil)
}

// storedAuthz retrieves a previously created authz at index i.
// It requires ca.mu to be locked.
function (ca: &CAServer).stored_authz(i: string) -> (&Authorization, Error) {
    let (idx, err) = strconv::atoi(i)
    if err != nil {
        return (nil, fmt::errorf("storedAuthz: %v", err))
    }
    if idx < 0 {
        return (nil, fmt::errorf("storedAuthz: invalid authz index %d", idx))
    }
    if idx > (ca.authorizations.length() - 1) {
        return (nil, fmt::errorf("storedAuthz: no such authz %d", idx))
    }
    return (ca.authorizations[idx], nil)
}

// authz returns an existing valid authorization for the identifier or creates a
// new one. It requires ca.mu to be locked.
function (mutable ca: &CAServer).authz(identifier: string) -> &Authorization {
    let (mutable authz, ok) = ca.valid_authz[identifier]
    if not ok {
        let authz_id = ca.authorizations.length()
        authz = &Authorization { id: authz_id, domain: identifier, status: acme::STATUS_PENDING }
        for typ in ca.challenge_types_field {
            authz.challenges = authz.challenges.appending(Challenge { type: typ, uri: ca.server_url("/challenge/%s/%d", typ, authz_id), token: challenge_token(authz.domain, typ, authz_id) })
        }
        ca.authorizations = ca.authorizations.appending(authz)
    }
    return authz
}

// leafCert issues a new certificate.
// It requires ca.mu to be locked.
function (mutable ca: &CAServer).leaf_cert_1(csr: &x509::CertificateRequest) -> ([byte], Error) {
    ca.cert_count += 1
    let mutable leaf = &x509::Certificate { serial_number: big::new_int((ca.cert_count as int64)), subject: pkix::Name { organization: ([string]) { "Test Acme Co" } }, not_before: time::now(), not_after: time::now().add(90 * 24 * time::HOUR), key_usage: x509::KEY_USAGE_DIGITAL_SIGNATURE | x509::KEY_USAGE_KEY_ENCIPHERMENT, ext_key_usage: ([x509::ExtKeyUsage]) { x509::EXT_KEY_USAGE_SERVER_AUTH }, dns_names: csr.dns_names, basic_constraints_valid: true }
    if csr.dns_names.length() == 0 {
        leaf.dns_names = ([string]) { csr.subject.common_name }
    }
    return x509::create_certificate(rand::reader, leaf, ca.root_template, csr.public_key, ca.root_key)
}

// LeafCert issues a leaf certificate.
export function (mutable ca: &CAServer).leaf_cert(name: string, key_type: string, not_before: time::Time, not_after: time::Time) -> &tls::Certificate {
    if ca.url_field == "" {
        panic("LeafCert called before Start")
    }
    ca.mu.lock()
    defer ca.mu.unlock()
    let mutable pk: crypto::Signer = nil
    when key_type is {
        "RSA" => {
            let mutable err: Error = nil
            (pk, err) = rsa::generate_key(rand::reader, 1024)
            if err != nil {
                ca.t.fatal(err)
            }
        }
        "ECDSA" => {
            let mutable err_1: Error = nil
            (pk, err_1) = ecdsa::generate_key(elliptic::p256(), rand::reader)
            if err_1 != nil {
                ca.t.fatal(err_1)
            }
        }
        _ => {
            panic("LeafCert: unknown key type")
        }
    }
    ca.cert_count += 1
    let leaf = &x509::Certificate { serial_number: big::new_int((ca.cert_count as int64)), subject: pkix::Name { organization: ([string]) { "Test Acme Co" } }, not_before: not_before, not_after: not_after, key_usage: x509::KEY_USAGE_DIGITAL_SIGNATURE | x509::KEY_USAGE_KEY_ENCIPHERMENT, ext_key_usage: ([x509::ExtKeyUsage]) { x509::EXT_KEY_USAGE_SERVER_AUTH }, dns_names: ([string]) { name }, basic_constraints_valid: true }
    let (der, mutable err_2) = x509::create_certificate(rand::reader, leaf, ca.root_template, pk.public(), ca.root_key)
    if err_2 != nil {
        ca.t.fatal(err_2)
    }
    return &tls::Certificate { certificate: ([[byte]]) { der }, private_key: pk }
}

function (mutable ca: &CAServer).validate_challenge(mutable authz: &Authorization, typ: string) {
    let mutable err: Error = nil
    when typ is {
        "tls-alpn-01" => {
            err = ca.verify_alpn_challenge(authz)
        }
        "http-01" => {
            err = ca.verify_http_challenge(authz)
        }
        _ => {
            panic(fmt::sprintf("validation of %q is not implemented", typ))
        }
    }
    ca.mu.lock()
    defer ca.mu.unlock()
    if err != nil {
        authz.status = "invalid"
    } else {
        authz.status = "valid"
        ca.valid_authz[authz.domain] = authz
    }
    ca.t.logf("validated %q for %q, err: %v", typ, authz.domain, err)
    ca.t.logf("authz %d is now %s", authz.id, authz.status)
    ca.update_pending_orders()
}

function (ca: &CAServer).update_pending_orders() {
    for (i, o) in ca.orders {
        if o.status != acme::STATUS_PENDING {
            continue
        }
        let (count_valid, count_invalid) = ca.validate_authz_ur_ls(o.authz_ur_ls, i)
        if count_invalid > 0 {
            o.status = acme::STATUS_INVALID
            ca.t.logf("order %d is now invalid", i)
            continue
        }
        if count_valid == o.authz_ur_ls.length() {
            o.status = acme::STATUS_READY
            o.finalize_url = ca.server_url("/new-cert/%d", i)
            ca.t.logf("order %d is now ready", i)
        }
    }
}

function (ca: &CAServer).validate_authz_ur_ls(urls: [string], order_num: integer) -> (integer, integer) {
    let mutable count_valid: integer = 0
    _ = count_valid
    let mutable count_invalid: integer = 0
    _ = count_invalid
    for zurl in urls {
        let (z, err) = ca.stored_authz(path::base(zurl))
        if err != nil {
            ca.t.logf("no authz %q for order %d", zurl, order_num)
            continue
        }
        if z.status == acme::STATUS_INVALID {
            count_invalid += 1
        }
        if z.status == acme::STATUS_VALID {
            count_valid += 1
        }
    }
    return (count_valid, count_invalid)
}

function (ca: &CAServer).verify_alpn_challenge(a: &Authorization) -> Error {
    const ACME_ALPN_PROTO = "acme-tls/1"
    let (addr, have_addr) = ca.addr(a.domain)
    let (get_cert, have_get_cert) = ca.get_cert(a.domain)
    if not have_addr and not have_get_cert {
        return fmt::errorf("no resolution information for %q", a.domain)
    }
    if have_addr and have_get_cert {
        return fmt::errorf("overlapping resolution information for %q", a.domain)
    }
    let mutable crt: &x509::Certificate = nil
    when {
        have_addr => {
            let (conn, mutable err) = tls::dial("tcp", addr, &tls::Config { server_name: a.domain, insecure_skip_verify: true, next_protos: ([string]) { ACME_ALPN_PROTO }, min_version: tls::VERSION_TLS12 })
            if err != nil {
                return err
            }
            {
                let v = conn.connection_state().negotiated_protocol
                if v != ACME_ALPN_PROTO {
                    return fmt::errorf("CAServer: verifyALPNChallenge: negotiated proto is %q; want %q", v, ACME_ALPN_PROTO)
                }
            }
            {
                let n = conn.connection_state().peer_certificates.length()
                if n != 1 {
                    return fmt::errorf("len(PeerCertificates) = %d; want 1", n)
                }
            }
            crt = conn.connection_state().peer_certificates[0]
        }
        have_get_cert => {
            let hello = &tls::ClientHelloInfo { server_name: a.domain, cipher_suites: ([uint16]) { tls::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305 }, supported_protos: ([string]) { acme::ALPN_PROTO }, supported_versions: ([uint16]) { tls::VERSION_TLS12 } }
            let (c, mutable err_1) = get_cert(hello)
            if err_1 != nil {
                return err_1
            }
            (crt, err_1) = x509::parse_certificate(c.certificate[0])
            if err_1 != nil {
                return err_1
            }
        }
    }
    {
        let mutable err_2 = crt.verify_hostname(a.domain)
        if err_2 != nil {
            return fmt::errorf("verifyALPNChallenge: VerifyHostname: %v", err_2)
        }
    }
    let oid = asn1::ObjectIdentifier { 1, 3, 6, 1, 5, 5, 7, 1, 31 }
    for x in crt.extensions {
        if x.id.equal(oid) {
            return nil
        }
    }
    return fmt::errorf("verifyTokenCert: no id-pe-acmeIdentifier extension found")
}

function (ca: &CAServer).verify_http_challenge(a: &Authorization) -> Error {
    let (addr, have_addr) = ca.addr(a.domain)
    let (handler, have_handler) = ca.get_handler(a.domain)
    if not have_addr and not have_handler {
        return fmt::errorf("no resolution information for %q", a.domain)
    }
    if have_addr and have_handler {
        return fmt::errorf("overlapping resolution information for %q", a.domain)
    }
    let token = challenge_token(a.domain, "http-01", a.id)
    let path_1 = "/.well-known/acme-challenge/" + token
    let mutable body: string = ""
    when {
        have_addr => {
            let t = &http::Transport { dial_context: function(ctx: context::Context, network: string, _: string) -> (net::Conn, Error) {
                return (&net::Dialer {}).dial_context(ctx, network, addr)
            } }
            let (req, mutable err) = http::new_request("GET", "http://" + a.domain + path_1, nil)
            if err != nil {
                return err
            }
            let (res, _tmp) = t.round_trip(req)
            err = _tmp
            if err != nil {
                return err
            }
            if res.status_code != http::STATUS_OK {
                return fmt::errorf("http token: w.Code = %d; want %d", res.status_code, http::STATUS_OK)
            }
            let (b, _tmp_1) = io::read_all(res.body)
            err = _tmp_1
            if err != nil {
                return err
            }
            body = (b as string)
        }
        have_handler => {
            let mutable r = httptest::new_request("GET", path_1, nil)
            r.host = a.domain
            let w = httptest::new_recorder()
            handler.serve_http(w, r)
            if w.code != http::STATUS_OK {
                return fmt::errorf("http token: w.Code = %d; want %d", w.code, http::STATUS_OK)
            }
            body = w.body.string()
        }
    }
    if not strings::has_prefix(body, token) {
        return fmt::errorf("http token value = %q; want 'token-http-01.' prefix", body)
    }
    return nil
}

function decode_payload(v: any, r: io::Reader) -> Error {
    let req: struct { export payload: string `json:"Payload" xml:"Payload,xdefault"` } = struct { export payload: string `json:"Payload" xml:"Payload,xdefault"` } {}
    {
        let err = json::new_decoder(r).decode(&req)
        if err != nil {
            return err
        }
    }
    let (payload, err_1) = base64::raw_url_encoding.decode_string(req.payload)
    if err_1 != nil {
        return err_1
    }
    return json::unmarshal(payload, v)
}

function challenge_token(domain: string, chall_type: string, authz_id: integer) -> string {
    return fmt::sprintf("token-%s-%s-%d", domain, chall_type, authz_id)
}
