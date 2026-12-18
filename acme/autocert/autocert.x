// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package autocert provides automatic access to certificates from Let's Encrypt
// and any other ACME-based CA.
//
// This package is a work in progress and makes no API stability promises.

module autocert

import bytes
import context
import crypto
import crypto.ecdsa
import crypto.elliptic
import crypto.rand
import crypto.rsa
import crypto.tls
import crypto.x509
import crypto.x509.pkix
import encoding.pem
import errors
import fmt
import io
import math.rand as mathrand
import net
import net.http
import path
import strings
import sync
import time
import "golang.org/x/crypto/acme"
import "golang.org/x/net/idna"

// DefaultACMEDirectory is the default ACME Directory URL used when the Manager's Client is nil.
export const DEFAULT_ACME_DIRECTORY = "https://acme-v02.api.letsencrypt.org/directory"

// createCertRetryAfter is how much time to wait before removing a failed state
// entry due to an unsuccessful createCert call.
// This is a variable instead of a const for testing.
// TODO: Consider making it configurable or an exp backoff?
let mutable create_cert_retry_after = time::MINUTE

// pseudoRand is safe for concurrent use.
let mutable pseudo_rand: &LockedMathRand

let err_pre_rfc = errors::new("autocert: ACME server doesn't support RFC 8555")

function init() {
    let src = mathrand::new_source(time::now().unix_nano())
    pseudo_rand = &LockedMathRand { rnd: mathrand::new(src) }
}

// AcceptTOS is a Manager.Prompt function that always returns true to
// indicate acceptance of the CA's Terms of Service during account
// registration.
export function accept_tos(tos_url: string) -> boolean {
    return true
}

// HostPolicy specifies which host names the Manager is allowed to respond to.
// It returns a non-nil error if the host should be rejected.
// The returned error is accessible via tls.Conn.Handshake and its callers.
// See Manager's HostPolicy field and GetCertificate method docs for more details.
export type HostPolicy = (ctx: context::Context, host: string) -> Error

// HostWhitelist returns a policy where only the specified host names are allowed.
// Only exact matches are currently supported. Subdomains, regexp or wildcard
// will not match.
//
// Note that all hosts will be converted to Punycode via idna.Lookup.ToASCII so that
// Manager.GetCertificate can handle the Unicode IDN and mixedcase hosts correctly.
// Invalid hosts will be silently ignored.
export function host_whitelist(hosts: [string]...) -> HostPolicy {
    let mutable whitelist = ({string: boolean})::with_capacity(hosts.length())
    for h in hosts {
        {
            let (h_1, err) = idna::lookup.to_ascii(h)
            if err == nil {
                whitelist[h_1] = true
            }
        }
    }
    return function(_: context::Context, host: string) -> Error {
        if not whitelist[host] {
            return fmt::errorf("acme/autocert: host %q not configured in HostWhitelist", host)
        }
        return nil
    }
}

// defaultHostPolicy is used when Manager.HostPolicy is not set.
function default_host_policy(_: context::Context, _: string) -> Error {
    return nil
}

// Manager is a stateful certificate manager built on top of acme.Client.
// It obtains and refreshes certificates automatically using "tls-alpn-01"
// or "http-01" challenge types, as well as providing them to a TLS server
// via tls.Config.
//
// You must specify a cache implementation, such as DirCache,
// to reuse obtained certificates across program restarts.
// Otherwise your server is very likely to exceed the certificate
// issuer's request rate limits.
export struct Manager {
    export prompt: (tos_url: string) -> boolean `json:"Prompt" xml:"Prompt,xdefault"`,
    export cache: Cache `json:"Cache" xml:"Cache,xdefault"`,
    export host_policy_field: HostPolicy `json:"HostPolicy" xml:"HostPolicy,xdefault"`,
    export renew_before: time::Duration `json:"RenewBefore" xml:"RenewBefore,xdefault"`,
    export client: &acme::Client `json:"Client" xml:"Client,xdefault"`,
    export email: string `json:"Email" xml:"Email,xdefault"`,
    export force_rsa: boolean `json:"ForceRSA" xml:"ForceRSA,xdefault"`,
    export extra_extensions: [pkix::Extension] `json:"ExtraExtensions" xml:"ExtraExtensions,xdefault"`,
    export external_account_binding: &acme::ExternalAccountBinding `json:"ExternalAccountBinding" xml:"ExternalAccountBinding,xdefault"`,
    client_mu: sync::Mutex,
    client_1: &acme::Client,
    state_mu: sync::Mutex,
    state: {CertKey: &CertState},
    renewal_mu: sync::Mutex,
    renewal: {CertKey: &DomainRenewal},
    challenge_mu: sync::RWMutex,
    try_http01: boolean,
    http_tokens: {string: [byte]},
    cert_tokens: {string: &tls::Certificate},
    now_func: () -> time::Time,
}

// certKey is the key by which certificates are tracked in state, renewal and cache.
struct CertKey {
    domain: string,
    is_rsa: boolean,
    is_token: boolean,
}

export function (c: CertKey).string() -> string {
    if c.is_token {
        return c.domain + "+token"
    }
    if c.is_rsa {
        return c.domain + "+rsa"
    }
    return c.domain
}

// TLSConfig creates a new TLS config suitable for net/http.Server servers,
// supporting HTTP/2 and the tls-alpn-01 ACME challenge type.
export function (m: &Manager).tls_config() -> &tls::Config {
    return &tls::Config { get_certificate: m.get_certificate, next_protos: ([string]) { "h2", "http/1.1", acme::ALPN_PROTO } }
}

// GetCertificate implements the tls.Config.GetCertificate hook.
// It provides a TLS certificate for hello.ServerName host, including answering
// tls-alpn-01 challenges.
// All other fields of hello are ignored.
//
// If m.HostPolicy is non-nil, GetCertificate calls the policy before requesting
// a new cert. A non-nil error returned from m.HostPolicy halts TLS negotiation.
// The error is propagated back to the caller of GetCertificate and is user-visible.
// This does not affect cached certs. See HostPolicy field description for more details.
//
// If GetCertificate is used directly, instead of via Manager.TLSConfig, package users will
// also have to add acme.ALPNProto to NextProtos for tls-alpn-01, or use HTTPHandler for http-01.
export function (m: &Manager).get_certificate(hello: &tls::ClientHelloInfo) -> (&tls::Certificate, Error) {
    let mutable name = hello.server_name
    if name == "" {
        return (nil, errors::new("acme/autocert: missing server name"))
    }
    if not strings::contains(strings::trim(name, "."), ".") {
        return (nil, errors::new("acme/autocert: server name component count invalid"))
    }
    let (_tmp, mutable err) = idna::lookup.to_ascii(name)
    name = _tmp
    if err != nil {
        return (nil, errors::new("acme/autocert: server name contains invalid character"))
    }
    let (ctx, cancel) = context::with_timeout(context::background(), 5 * time::MINUTE)
    defer cancel()
    if wants_token_cert(hello) {
        m.challenge_mu.r_lock()
        defer m.challenge_mu.r_unlock()
        {
            let mutable cert = m.cert_tokens[name]
            if cert != nil {
                return (cert, nil)
            }
        }
        {
            let (mutable cert_1, mutable err_1) = m.cache_get(ctx, CertKey { domain: name, is_token: true })
            if err_1 == nil {
                return (cert_1, nil)
            }
        }
        return (nil, fmt::errorf("acme/autocert: no token cert for %q", name))
    }
    {
        let mutable err_2 = m.host_policy()(ctx, name)
        if err_2 != nil {
            return (nil, err_2)
        }
    }
    let ck = CertKey { domain: strings::trim_suffix(name, "."), is_rsa: not supports_ecdsa(hello) }
    let (mutable cert_2, _tmp_1) = m.cert(ctx, ck)
    err = _tmp_1
    if err == nil {
        return (cert_2, nil)
    }
    if err != err_cache_miss {
        return (nil, err)
    }
    (cert_2, err) = m.create_cert(ctx, ck)
    if err != nil {
        return (nil, err)
    }
    m.cache_put(ctx, ck, cert_2)
    return (cert_2, nil)
}

// wantsTokenCert reports whether a TLS request with SNI is made by a CA server
// for a challenge verification.
function wants_token_cert(hello: &tls::ClientHelloInfo) -> boolean {
    if (hello.supported_protos.length() == 1) and (hello.supported_protos[0] == acme::ALPN_PROTO) {
        return true
    }
    return false
}

function supports_ecdsa(hello: &tls::ClientHelloInfo) -> boolean {
    if hello.signature_schemes != nil {
        let mutable ecdsa_ok = false
        label 'scheme_loop:
        for scheme in hello.signature_schemes {
            const TLS_ECDSA_WITH_SHA1: tls::SignatureScheme = 0x0203
            when scheme is {
                TLS_ECDSA_WITH_SHA1 | tls::ECDSA_WITH_P256_AND_SHA256 | tls::ECDSA_WITH_P384_AND_SHA384 | tls::ECDSA_WITH_P521_AND_SHA512 => {
                    ecdsa_ok = true
                    break 'scheme_loop
                }
            }
        }
        if not ecdsa_ok {
            return false
        }
    }
    if hello.supported_curves != nil {
        let mutable ecdsa_ok_1 = false
        for curve in hello.supported_curves {
            if curve == tls::CURVE_P256 {
                ecdsa_ok_1 = true
                break
            }
        }
        if not ecdsa_ok_1 {
            return false
        }
    }
    for suite in hello.cipher_suites {
        when suite is {
            tls::TLS_ECDHE_ECDSA_WITH_RC4_128_SHA | tls::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA | tls::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA | tls::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 | tls::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 | tls::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 | tls::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305 => {
                return true
            }
        }
    }
    return false
}

// HTTPHandler configures the Manager to provision ACME "http-01" challenge responses.
// It returns an http.Handler that responds to the challenges and must be
// running on port 80. If it receives a request that is not an ACME challenge,
// it delegates the request to the optional fallback handler.
//
// If fallback is nil, the returned handler redirects all GET and HEAD requests
// to the default TLS port 443 with 302 Found status code, preserving the original
// request path and query. It responds with 400 Bad Request to all other HTTP methods.
// The fallback is not protected by the optional HostPolicy.
//
// Because the fallback handler is run with unencrypted port 80 requests,
// the fallback should not serve TLS-only requests.
//
// If HTTPHandler is never called, the Manager will only use the "tls-alpn-01"
// challenge for domain verification.
export function (mutable m: &Manager).http_handler(mutable fallback: http::Handler) -> http::Handler {
    m.challenge_mu.lock()
    defer m.challenge_mu.unlock()
    m.try_http01 = true
    if fallback == nil {
        fallback = (handle_http_redirect as http::HandlerFunc)
    }
    return (function(w: http::ResponseWriter, r: &http::Request) {
        if not strings::has_prefix(r.url.path, "/.well-known/acme-challenge/") {
            fallback.serve_http(w, r)
            return
        }
        let (ctx, cancel) = context::with_timeout(r.context(), time::MINUTE)
        defer cancel()
        {
            let err = m.host_policy()(ctx, r.host)
            if err != nil {
                http::error_val(w, err.error(), http::STATUS_FORBIDDEN)
                return
            }
        }
        let (data, err_1) = m.http_token(ctx, r.url.path)
        if err_1 != nil {
            http::error_val(w, err_1.error(), http::STATUS_NOT_FOUND)
            return
        }
        w.write(data)
    } as http::HandlerFunc)
}

function handle_http_redirect(w: http::ResponseWriter, r: &http::Request) {
    if (r.method != "GET") and (r.method != "HEAD") {
        http::error_val(w, "Use HTTPS", http::STATUS_BAD_REQUEST)
        return
    }
    let target = "https://" + strip_port(r.host) + r.url.request_uri()
    http::redirect(w, r, target, http::STATUS_FOUND)
}

function strip_port(hostport: string) -> string {
    let (host, _, err) = net::split_host_port(hostport)
    if err != nil {
        return hostport
    }
    return net::join_host_port(host, "443")
}

// cert returns an existing certificate either from m.state or cache.
// If a certificate is found in cache but not in m.state, the latter will be filled
// with the cached value.
function (mutable m: &Manager).cert(ctx: context::Context, ck: CertKey) -> (&tls::Certificate, Error) {
    m.state_mu.lock()
    {
        let (s, ok) = m.state[ck]
        if ok {
            m.state_mu.unlock()
            s.r_lock()
            defer s.r_unlock()
            return s.tlscert()
        }
    }
    defer m.state_mu.unlock()
    let (cert, err) = m.cache_get(ctx, ck)
    if err != nil {
        return (nil, err)
    }
    let (signer, ok_1) = try_as<crypto::Signer>(cert.private_key)
    if not ok_1 {
        return (nil, errors::new("acme/autocert: private key cannot sign"))
    }
    if m.state == nil {
        m.state = ({CertKey: &CertState})::new()
    }
    let s_1 = &CertState { key: signer, cert: cert.certificate, leaf: cert.leaf }
    m.state[ck] = s_1
    m.start_renew(ck, s_1.key, s_1.leaf.not_before, s_1.leaf.not_after)
    return (cert, nil)
}

// cacheGet always returns a valid certificate, or an error otherwise.
// If a cached certificate exists but is not valid, ErrCacheMiss is returned.
function (m: &Manager).cache_get(ctx: context::Context, ck: CertKey) -> (&tls::Certificate, Error) {
    if m.cache == nil {
        return (nil, err_cache_miss)
    }
    let (data, mutable err) = m.cache.get(ctx, ck.string())
    if err != nil {
        return (nil, err)
    }
    let (priv, mutable pub) = pem::decode(data)
    if (priv == nil) or not strings::contains(priv.type, "PRIVATE") {
        return (nil, err_cache_miss)
    }
    let (priv_key, _tmp) = parse_private_key(priv.bytes)
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    let mutable pub_der: [[byte]] = nil
    while pub.length() > 0 {
        let mutable b: &pem::Block = nil
        (b, pub) = pem::decode(pub)
        if b == nil {
            break
        }
        pub_der = pub_der.appending(b.bytes)
    }
    if pub.length() > 0 {
        return (nil, err_cache_miss)
    }
    let (leaf, _tmp_1) = valid_cert(ck, pub_der, priv_key, m.now())
    err = _tmp_1
    if err != nil {
        return (nil, err_cache_miss)
    }
    let tlscert = &tls::Certificate { certificate: pub_der, private_key: priv_key, leaf: leaf }
    return (tlscert, nil)
}

function (m: &Manager).cache_put(ctx: context::Context, ck: CertKey, tlscert: &tls::Certificate) -> Error {
    if m.cache == nil {
        return nil
    }
    let buf: bytes::Buffer = bytes::Buffer {}
    when tlscert.private_key is {
        &ecdsa::PrivateKey as key => {
            {
                let err = encode_ecdsa_key(&buf, key)
                if err != nil {
                    return err
                }
            }
        }
        &rsa::PrivateKey as key => {
            let b = x509::marshal_pkcs1_private_key(key)
            let pb = &pem::Block { type: "RSA PRIVATE KEY", bytes: b }
            {
                let err_1 = pem::encode(&buf, pb)
                if err_1 != nil {
                    return err_1
                }
            }
        }
        _ => {
            return errors::new("acme/autocert: unknown private key type")
        }
    }
    for b_1 in tlscert.certificate {
        let pb_1 = &pem::Block { type: "CERTIFICATE", bytes: b_1 }
        {
            let err_2 = pem::encode(&buf, pb_1)
            if err_2 != nil {
                return err_2
            }
        }
    }
    return m.cache.put(ctx, ck.string(), buf.bytes())
}

function encode_ecdsa_key(w: io::Writer, key: &ecdsa::PrivateKey) -> Error {
    let (b, err) = x509::marshal_ec_private_key(key)
    if err != nil {
        return err
    }
    let pb = &pem::Block { type: "EC PRIVATE KEY", bytes: b }
    return pem::encode(w, pb)
}

// createCert starts the domain ownership verification and returns a certificate
// for that domain upon success.
//
// If the domain is already being verified, it waits for the existing verification to complete.
// Either way, createCert blocks for the duration of the whole process.
function (m: &Manager).create_cert(ctx: context::Context, ck: CertKey) -> (&tls::Certificate, Error) {
    let (mutable state, owner, mutable err) = m.cert_state(ck)
    if err != nil {
        return (nil, err)
    }
    if not owner {
        state.r_lock()
        defer state.r_unlock()
        return state.tlscert()
    }
    defer state.unlock()
    let (der, leaf, _tmp) = m.authorized_cert(ctx, state.key, ck)
    err = _tmp
    if err != nil {
        let did_remove = test_did_remove_state
        time::after_func(create_cert_retry_after, function() {
            defer did_remove(ck)
            m.state_mu.lock()
            defer m.state_mu.unlock()
            let (s, ok) = m.state[ck]
            if not ok {
                return
            }
            {
                let (_, err_1) = valid_cert(ck, s.cert, s.key, m.now())
                if err_1 == nil {
                    return
                }
            }
            m.state.remove(ck)
        })
        return (nil, err)
    }
    state.cert = der
    state.leaf = leaf
    m.start_renew(ck, state.key, state.leaf.not_before, state.leaf.not_after)
    return state.tlscert()
}

// certState returns a new or existing certState along with a boolean
// indicating whether the caller is the owner of the state.
//
// The owner of the state is responsible for performing the ACME work and
// must unlock the state's write lock when done. Non-owner callers should
// wait on the state's read lock for the owner to finish.
//
// The returned error is non-nil only in the case where a new state could not be created.
function (mutable m: &Manager).cert_state(ck: CertKey) -> (&CertState, boolean, Error) {
    m.state_mu.lock()
    defer m.state_mu.unlock()
    if m.state == nil {
        m.state = ({CertKey: &CertState})::new()
    }
    {
        let (state, ok) = m.state[ck]
        if ok {
            return (state, false, nil)
        }
    }
    let mutable err: Error = nil
    let mutable key: crypto::Signer = nil
    if ck.is_rsa {
        (key, err) = rsa::generate_key(rand::reader, 2048)
    } else {
        (key, err) = ecdsa::generate_key(elliptic::p256(), rand::reader)
    }
    if err != nil {
        return (nil, false, err)
    }
    let state_1 = &CertState { key: key }
    state_1.lock()
    m.state[ck] = state_1
    return (state_1, true, nil)
}

// authorizedCert starts the domain ownership verification process and requests a new cert upon success.
// The key argument is the certificate private key.
function (m: &Manager).authorized_cert(ctx: context::Context, key: crypto::Signer, ck: CertKey) -> ([[byte]], &x509::Certificate, Error) {
    let mutable leaf: &x509::Certificate = nil
    _ = leaf
    let mutable err: Error = nil
    _ = err
    let (csr, _tmp) = cert_request(key, ck.domain, m.extra_extensions)
    err = _tmp
    if err != nil {
        return (nil, nil, err)
    }
    let (client, _tmp_1) = m.acme_client(ctx)
    err = _tmp_1
    if err != nil {
        return (nil, nil, err)
    }
    let (dir, _tmp_2) = client.discover(ctx)
    err = _tmp_2
    if err != nil {
        return (nil, nil, err)
    }
    if dir.order_url == "" {
        return (nil, nil, err_pre_rfc)
    }
    let (o, _tmp_3) = m.verify_rfc(ctx, client, ck.domain)
    err = _tmp_3
    if err != nil {
        return (nil, nil, err)
    }
    let (chain, _, _tmp_4) = client.create_cert_from_order(ctx, o, csr, true)
    err = _tmp_4
    if err != nil {
        return (nil, nil, err)
    }
    (leaf, err) = valid_cert(ck, chain, key, m.now())
    if err != nil {
        return (nil, nil, err)
    }
    return (chain, leaf, nil)
}

// verifyRFC runs the identifier (domain) order-based authorization flow for RFC compliant CAs
// using each applicable ACME challenge type.
function (m: &Manager).verify_rfc(ctx: context::Context, client: &acme::Client, domain: string) -> (&acme::Order, Error) {
    let challenge_types = m.supported_challenge_types()
    let mutable next_typ = 0
    label 'authorize_order_loop:
    loop {
        let (mutable o, mutable err) = client.authorize_order(ctx, acme::domain_i_ds(domain))
        if err != nil {
            return (nil, err)
        }
        defer function(urls: [string]) {
            concurrently { m.deactivate_pending_authz(urls) }
        }(o.authz_ur_ls)
        when o.status is {
            acme::STATUS_READY => {
                return (o, nil)
            }
            acme::STATUS_PENDING => {
            }
            _ => {
                return (nil, fmt::errorf("acme/autocert: invalid new order status %q; order URL: %q", o.status, o.uri))
            }
        }
        for zurl in o.authz_ur_ls {
            let (z, mutable err_1) = client.get_authorization(ctx, zurl)
            if err_1 != nil {
                return (nil, err_1)
            }
            if z.status != acme::STATUS_PENDING {
                continue
            }
            let mutable chal: &acme::Challenge = nil
            while (chal == nil) and (next_typ < challenge_types.length()) {
                chal = pick_challenge(challenge_types[next_typ], z.challenges)
                next_typ += 1
            }
            if chal == nil {
                return (nil, fmt::errorf("acme/autocert: unable to satisfy %q for domain %q: no viable challenge type found", z.uri, domain))
            }
            let (cleanup, _tmp) = m.fulfill(ctx, client, chal, domain)
            err_1 = _tmp
            if err_1 != nil {
                continue 'authorize_order_loop
            }
            defer cleanup()
            {
                let (_, mutable err_2) = client.accept(ctx, chal)
                if err_2 != nil {
                    continue 'authorize_order_loop
                }
            }
            {
                let (_, mutable err_3) = client.wait_authorization(ctx, z.uri)
                if err_3 != nil {
                    continue 'authorize_order_loop
                }
            }
        }
        (o, err) = client.wait_order(ctx, o.uri)
        if err != nil {
            continue 'authorize_order_loop
        }
        return (o, nil)
    }
}

function pick_challenge(typ: string, chal: [&acme::Challenge]) -> &acme::Challenge {
    for c in chal {
        if c.type == typ {
            return c
        }
    }
    return nil
}

function (m: &Manager).supported_challenge_types() -> [string] {
    m.challenge_mu.r_lock()
    defer m.challenge_mu.r_unlock()
    let mutable typ = ([string]) { "tls-alpn-01" }
    if m.try_http01 {
        typ = typ.appending("http-01")
    }
    return typ
}

// deactivatePendingAuthz relinquishes all authorizations identified by the elements
// of the provided uri slice which are in "pending" state.
// It ignores revocation errors.
//
// deactivatePendingAuthz takes no context argument and instead runs with its own
// "detached" context because deactivations are done in a goroutine separate from
// that of the main issuance or renewal flow.
function (m: &Manager).deactivate_pending_authz(uri: [string]) {
    let (ctx, cancel) = context::with_timeout(context::background(), 5 * time::MINUTE)
    defer cancel()
    let (client, err) = m.acme_client(ctx)
    if err != nil {
        return
    }
    for u in uri {
        let (z, err_1) = client.get_authorization(ctx, u)
        if (err_1 == nil) and (z.status == acme::STATUS_PENDING) {
            client.revoke_authorization(ctx, u)
        }
    }
}

// fulfill provisions a response to the challenge chal.
// The cleanup is non-nil only if provisioning succeeded.
function (m: &Manager).fulfill(ctx: context::Context, client: &acme::Client, chal: &acme::Challenge, domain: string) -> (() -> unit, Error) {
    when chal.type is {
        "tls-alpn-01" => {
            let (cert, err_1) = client.tlsalpn01_challenge_cert(chal.token, domain)
            if err_1 != nil {
                return (nil, err_1)
            }
            m.put_cert_token(ctx, domain, &cert)
            return (function() {
                concurrently { m.delete_cert_token(domain) }
            }, nil)
        }
        "http-01" => {
            let (resp, err_2) = client.http01_challenge_response(chal.token)
            if err_2 != nil {
                return (nil, err_2)
            }
            let p = client.http01_challenge_path(chal.token)
            m.put_http_token(ctx, p, resp)
            return (function() {
                concurrently { m.delete_http_token(p) }
            }, nil)
        }
    }
    return (nil, fmt::errorf("acme/autocert: unknown challenge type %q", chal.type))
}

// putCertToken stores the token certificate with the specified name
// in both m.certTokens map and m.Cache.
function (mutable m: &Manager).put_cert_token(ctx: context::Context, name: string, cert: &tls::Certificate) {
    m.challenge_mu.lock()
    defer m.challenge_mu.unlock()
    if m.cert_tokens == nil {
        m.cert_tokens = ({string: &tls::Certificate})::new()
    }
    m.cert_tokens[name] = cert
    m.cache_put(ctx, CertKey { domain: name, is_token: true }, cert)
}

// deleteCertToken removes the token certificate with the specified name
// from both m.certTokens map and m.Cache.
function (m: &Manager).delete_cert_token(name: string) {
    m.challenge_mu.lock()
    defer m.challenge_mu.unlock()
    m.cert_tokens.remove(name)
    if m.cache != nil {
        let ck = CertKey { domain: name, is_token: true }
        m.cache.delete(context::background(), ck.string())
    }
}

// httpToken retrieves an existing http-01 token value from an in-memory map
// or the optional cache.
function (m: &Manager).http_token(ctx: context::Context, token_path: string) -> ([byte], Error) {
    m.challenge_mu.r_lock()
    defer m.challenge_mu.r_unlock()
    {
        let (v, ok) = m.http_tokens[token_path]
        if ok {
            return (v, nil)
        }
    }
    if m.cache == nil {
        return (nil, fmt::errorf("acme/autocert: no token at %q", token_path))
    }
    return m.cache.get(ctx, http_token_cache_key(token_path))
}

// putHTTPToken stores an http-01 token value using tokenPath as key
// in both in-memory map and the optional Cache.
//
// It ignores any error returned from Cache.Put.
function (mutable m: &Manager).put_http_token(ctx: context::Context, token_path: string, val: string) {
    m.challenge_mu.lock()
    defer m.challenge_mu.unlock()
    if m.http_tokens == nil {
        m.http_tokens = ({string: [byte]})::new()
    }
    let b = (val as [byte])
    m.http_tokens[token_path] = b
    if m.cache != nil {
        m.cache.put(ctx, http_token_cache_key(token_path), b)
    }
}

// deleteHTTPToken removes an http-01 token value from both in-memory map
// and the optional Cache, ignoring any error returned from the latter.
//
// If m.Cache is non-nil, it blocks until Cache.Delete returns without a timeout.
function (m: &Manager).delete_http_token(token_path: string) {
    m.challenge_mu.lock()
    defer m.challenge_mu.unlock()
    m.http_tokens.remove(token_path)
    if m.cache != nil {
        m.cache.delete(context::background(), http_token_cache_key(token_path))
    }
}

// httpTokenCacheKey returns a key at which an http-01 token value may be stored
// in the Manager's optional Cache.
function http_token_cache_key(token_path: string) -> string {
    return path::base(token_path) + "+http-01"
}

// startRenew starts a cert renewal timer loop, one per domain.
//
// The loop is scheduled in two cases:
// - a cert was fetched from cache for the first time (wasn't in m.state)
// - a new cert was created by m.createCert
//
// The key argument is a certificate private key.
// The exp argument is the cert expiration time (NotAfter).
function (mutable m: &Manager).start_renew(ck: CertKey, key: crypto::Signer, not_before: time::Time, not_after: time::Time) {
    m.renewal_mu.lock()
    defer m.renewal_mu.unlock()
    if m.renewal[ck] != nil {
        return
    }
    if m.renewal == nil {
        m.renewal = ({CertKey: &DomainRenewal})::new()
    }
    let dr = &DomainRenewal { m: m, ck: ck, key: key }
    m.renewal[ck] = dr
    dr.start(not_before, not_after)
}

// stopRenew stops all currently running cert renewal timers.
// The timers are not restarted during the lifetime of the Manager.
function (m: &Manager).stop_renew() {
    m.renewal_mu.lock()
    defer m.renewal_mu.unlock()
    for (name, dr) in m.renewal {
        m.renewal.remove(name)
        dr.stop()
    }
}

function (m: &Manager).account_key(ctx: context::Context) -> (crypto::Signer, Error) {
    const KEY_NAME = "acme_account+key"
    const LEGACY_KEY_NAME = "acme_account.key"
    let gen_key = function() -> (&ecdsa::PrivateKey, Error) {
        return ecdsa::generate_key(elliptic::p256(), rand::reader)
    }
    if m.cache == nil {
        return gen_key()
    }
    let (mutable data, mutable err) = m.cache.get(ctx, KEY_NAME)
    if err == err_cache_miss {
        (data, err) = m.cache.get(ctx, LEGACY_KEY_NAME)
    }
    if err == err_cache_miss {
        let (key, mutable err_1) = gen_key()
        if err_1 != nil {
            return (nil, err_1)
        }
        let buf: bytes::Buffer = bytes::Buffer {}
        {
            let mutable err_2 = encode_ecdsa_key(&buf, key)
            if err_2 != nil {
                return (nil, err_2)
            }
        }
        {
            let mutable err_3 = m.cache.put(ctx, KEY_NAME, buf.bytes())
            if err_3 != nil {
                return (nil, err_3)
            }
        }
        return (key, nil)
    }
    if err != nil {
        return (nil, err)
    }
    let (priv, _) = pem::decode(data)
    if (priv == nil) or not strings::contains(priv.type, "PRIVATE") {
        return (nil, errors::new("acme/autocert: invalid account key found in cache"))
    }
    return parse_private_key(priv.bytes)
}

function (mutable m: &Manager).acme_client(ctx: context::Context) -> (&acme::Client, Error) {
    m.client_mu.lock()
    defer m.client_mu.unlock()
    if m.client_1 != nil {
        return (m.client_1, nil)
    }
    let mutable client = m.client
    if client == nil {
        client = &acme::Client { directory_url_field: DEFAULT_ACME_DIRECTORY }
    }
    if client.key == nil {
        let mutable err: Error = nil
        (client.key, err) = m.account_key(ctx)
        if err != nil {
            return (nil, err)
        }
    }
    if client.user_agent_field == "" {
        client.user_agent_field = "autocert"
    }
    let mutable contact: [string] = nil
    if m.email != "" {
        contact = ([string]) { "mailto:" + m.email }
    }
    let a = &acme::Account { contact: contact, external_account_binding: m.external_account_binding }
    let (_, mutable err_1) = client.register(ctx, a, m.prompt)
    if (err_1 == nil) or is_account_already_exist(err_1) {
        m.client_1 = client
        err_1 = nil
    }
    return (m.client_1, err_1)
}

// isAccountAlreadyExist reports whether the err, as returned from acme.Client.Register,
// indicates the account has already been registered.
function is_account_already_exist(err: Error) -> boolean {
    if err == acme::err_account_already_exists {
        return true
    }
    let (ae, ok) = try_as<&acme::ErrorValue>(err)
    return ok and (ae.status_code == http::STATUS_CONFLICT)
}

function (m: &Manager).host_policy() -> HostPolicy {
    if m.host_policy_field != nil {
        return m.host_policy_field
    }
    return default_host_policy
}

function (m: &Manager).now() -> time::Time {
    if m.now_func != nil {
        return m.now_func()
    }
    return time::now()
}

// certState is ready when its mutex is unlocked for reading.
struct CertState {
    export sync::RWMutex,
    key: crypto::Signer,
    cert: [[byte]],
    leaf: &x509::Certificate,
}

// tlscert creates a tls.Certificate from s.key and s.cert.
// Callers should wrap it in s.RLock() and s.RUnlock().
function (s: &CertState).tlscert() -> (&tls::Certificate, Error) {
    if s.key == nil {
        return (nil, errors::new("acme/autocert: missing signer"))
    }
    if s.cert.length() == 0 {
        return (nil, errors::new("acme/autocert: missing certificate"))
    }
    return (&tls::Certificate { private_key: s.key, certificate: s.cert, leaf: s.leaf }, nil)
}

// certRequest generates a CSR for the given common name.
function cert_request(key: crypto::Signer, name: string, ext: [pkix::Extension]) -> ([byte], Error) {
    let req = &x509::CertificateRequest { subject: pkix::Name { common_name: name }, dns_names: ([string]) { name }, extra_extensions: ext }
    return x509::create_certificate_request(rand::reader, req, key)
}

// Attempt to parse the given private key DER block. OpenSSL 0.9.8 generates
// PKCS#1 private keys by default, while OpenSSL 1.0.0 generates PKCS#8 keys.
// OpenSSL ecparam generates SEC1 EC private keys for ECDSA. We try all three.
//
// Inspired by parsePrivateKey in crypto/tls/tls.go.
function parse_private_key(der: [byte]) -> (crypto::Signer, Error) {
    {
        let (key, err) = x509::parse_pkcs1_private_key(der)
        if err == nil {
            return (key, nil)
        }
    }
    {
        let (key_1, err_1) = x509::parse_pkcs8_private_key(der)
        if err_1 == nil {
            when key_1 is {
                &rsa::PrivateKey as key_2 => {
                    return (key_2, nil)
                }
                &ecdsa::PrivateKey as key_2 => {
                    return (key_2, nil)
                }
                _ => {
                    return (nil, errors::new("acme/autocert: unknown private key type in PKCS#8 wrapping"))
                }
            }
        }
    }
    {
        let (key_3, err_2) = x509::parse_ec_private_key(der)
        if err_2 == nil {
            return (key_3, nil)
        }
    }
    return (nil, errors::new("acme/autocert: failed to parse private key"))
}

// validCert parses a cert chain provided as der argument and verifies the leaf and der[0]
// correspond to the private key, the domain and key type match, and expiration dates
// are valid. It doesn't do any revocation checking.
//
// The returned value is the verified leaf cert.
function valid_cert(ck: CertKey, der: [[byte]], key: crypto::Signer, now: time::Time) -> (&x509::Certificate, Error) {
    let mutable leaf: &x509::Certificate = nil
    _ = leaf
    let mutable err: Error = nil
    _ = err
    let mutable n: integer = 0
    for b in der {
        n += b.length()
    }
    let pub = ([byte])::with_length(n)
    n = 0
    for b_1 in der {
        n += pub[n..].copy_from(b_1)
    }
    let (x509_cert, _tmp) = x509::parse_certificates(pub)
    err = _tmp
    if (err != nil) or (x509_cert.length() == 0) {
        return (nil, errors::new("acme/autocert: no public key found"))
    }
    leaf = x509_cert[0]
    if now.before(leaf.not_before) {
        return (nil, errors::new("acme/autocert: certificate is not valid yet"))
    }
    if now.after(leaf.not_after) {
        return (nil, errors::new("acme/autocert: expired certificate"))
    }
    {
        let mutable err_1 = leaf.verify_hostname(ck.domain)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    if is_revoked_lets_encrypt(leaf) {
        return (nil, errors::new("acme/autocert: certificate was probably revoked by Let's Encrypt"))
    }
    when leaf.public_key is {
        &rsa::PublicKey as pub_1 => {
            let (prv, ok) = try_as<&rsa::PrivateKey>(key)
            if not ok {
                return (nil, errors::new("acme/autocert: private key type does not match public key type"))
            }
            if pub_1.n.cmp(prv.public_key.n) != 0 {
                return (nil, errors::new("acme/autocert: private key does not match public key"))
            }
            if not ck.is_rsa and not ck.is_token {
                return (nil, errors::new("acme/autocert: key type does not match expected value"))
            }
        }
        &ecdsa::PublicKey as pub_1 => {
            let (prv_1, ok_1) = try_as<&ecdsa::PrivateKey>(key)
            if not ok_1 {
                return (nil, errors::new("acme/autocert: private key type does not match public key type"))
            }
            if (pub_1.x.cmp(prv_1.public_key.x) != 0) or (pub_1.y.cmp(prv_1.public_key.y) != 0) {
                return (nil, errors::new("acme/autocert: private key does not match public key"))
            }
            if ck.is_rsa and not ck.is_token {
                return (nil, errors::new("acme/autocert: key type does not match expected value"))
            }
        }
        _ => {
            return (nil, errors::new("acme/autocert: unknown public key algorithm"))
        }
    }
    return (leaf, nil)
}

// https://community.letsencrypt.org/t/2022-01-25-issue-with-tls-alpn-01-validation-method/170450
let lets_encrypt_fix_deploy_time = time::date(2022, time::JANUARY, 26, 00, 48, 0, 0, time::utc)

// isRevokedLetsEncrypt returns whether the certificate is likely to be part of
// a batch of certificates revoked by Let's Encrypt in January 2022. This check
// can be safely removed from May 2022.
function is_revoked_lets_encrypt(cert: &x509::Certificate) -> boolean {
    let o = cert.issuer.organization
    return (o.length() == 1) and (o[0] == "Let's Encrypt") and cert.not_before.before(lets_encrypt_fix_deploy_time)
}

struct LockedMathRand {
    export sync::Mutex,
    rnd: &mathrand::Rand,
}

function (r: &LockedMathRand).int63n(max_1: int64) -> int64 {
    r.lock()
    let n = r.rnd.int63n(max_1)
    r.unlock()
    return n
}

// For easier testing.
// Called when a state is removed.
let mutable test_did_remove_state = function(_: CertKey) {
}
