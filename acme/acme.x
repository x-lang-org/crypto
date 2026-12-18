// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package acme provides an implementation of the
// Automatic Certificate Management Environment (ACME) spec,
// most famously used by Let's Encrypt.
//
// The initial implementation of this package was based on an early version
// of the spec. The current implementation supports only the modern
// RFC 8555 but some of the old API surface remains for compatibility.
// While code using the old API will still compile, it will return an error.
// Note the deprecation comments to update your code.
//
// See https://tools.ietf.org/html/rfc8555 for the spec.
//
// Most common scenarios will want to use autocert subdirectory instead,
// which provides automatic access to certificates from Let's Encrypt
// and any other ACME-based CA.

module acme

import context
import crypto
import crypto.ecdsa
import crypto.elliptic
import crypto.rand
import crypto.sha256
import crypto.tls
import crypto.x509
import crypto.x509.pkix
import encoding.asn1
import encoding.base64
import encoding.json
import errors
import fmt
import math.big
import net
import net.http
import strings
import sync
import time

// LetsEncryptURL is the Directory endpoint of Let's Encrypt CA.
export const LETS_ENCRYPT_URL = "https://acme-v02.api.letsencrypt.org/directory"
// ALPNProto is the ALPN protocol name used by a CA server when validating
// tls-alpn-01 challenges.
//
// Package users must ensure their servers can negotiate the ACME ALPN in
// order for tls-alpn-01 challenge verifications to succeed.
// See the crypto/tls package's Config.NextProtos field.
export const ALPN_PROTO = "acme-tls/1"

// idPeACMEIdentifier is the OID for the ACME extension for the TLS-ALPN challenge.
// https://tools.ietf.org/html/draft-ietf-acme-tls-alpn-05#section-5.1
let id_pe_acme_identifier = asn1::ObjectIdentifier { 1, 3, 6, 1, 5, 5, 7, 1, 31 }

const MAX_CHAIN_LEN = 5
const MAX_CERT_SIZE = 1 << 20
// Used for decoding certs from application/pem-certificate-chain response,
// the default when in RFC mode.
const MAX_CERT_CHAIN_SIZE = MAX_CERT_SIZE * MAX_CHAIN_LEN
// Max number of collected nonces kept in memory.
// Expect usual peak of 1 or 2.
const MAX_NONCES = 100

// Client is an ACME client.
//
// The only required field is Key. An example of creating a client with a new key
// is as follows:
//
//	key, err := rsa.GenerateKey(rand.Reader, 2048)
//	if err != nil {
//		log.Fatal(err)
//	}
//	client := &Client{Key: key}
export struct Client {
    export key: crypto::Signer `json:"Key" xml:"Key,xdefault"`,
    export http_client_field: &http::Client `json:"HTTPClient" xml:"HTTPClient,xdefault"`,
    export directory_url_field: string `json:"DirectoryURL" xml:"DirectoryURL,xdefault"`,
    export retry_backoff: (n: integer, r: &http::Request, resp: &http::Response) -> time::Duration `json:"RetryBackoff" xml:"RetryBackoff,xdefault"`,
    export user_agent_field: string `json:"UserAgent" xml:"UserAgent,xdefault"`,
    cache_mu: sync::Mutex,
    dir: &Directory,
    export kid: KeyID `json:"KID" xml:"KID,xdefault"`,
    nonces_mu: sync::Mutex,
    nonces: {string: struct {}},
}

// accountKID returns a key ID associated with c.Key, the account identity
// provided by the CA during RFC based registration.
// It assumes c.Discover has already been called.
//
// accountKID requires at most one network roundtrip.
// It caches only successful result.
//
// When in pre-RFC mode or when c.getRegRFC responds with an error, accountKID
// returns noKeyID.
function (mutable c: &Client).account_kid(ctx: context::Context) -> KeyID {
    c.cache_mu.lock()
    defer c.cache_mu.unlock()
    if c.kid != NO_KEY_ID {
        return c.kid
    }
    let (a, err) = c.get_reg_rfc(ctx)
    if err != nil {
        return NO_KEY_ID
    }
    c.kid = (a.uri as KeyID)
    return c.kid
}

let err_pre_rfc = errors::new("acme: server does not support the RFC 8555 version of ACME")

// Discover performs ACME server discovery using c.DirectoryURL.
//
// It caches successful result. So, subsequent calls will not result in
// a network round-trip. This also means mutating c.DirectoryURL after successful call
// of this method will have no effect.
export function (mutable c: &Client).discover(ctx: context::Context) -> (Directory, Error) {
    c.cache_mu.lock()
    defer c.cache_mu.unlock()
    if c.dir != nil {
        return (*c.dir, nil)
    }
    let (res, err) = c.get(ctx, c.directory_url(), want_status(http::STATUS_OK))
    if err != nil {
        return (Directory {}, err)
    }
    defer res.body.close()
    c.add_nonce(res.header)
    let v: struct { export reg: string `json:"newAccount" xml:"Reg,xdefault"`, export authz: string `json:"newAuthz" xml:"Authz,xdefault"`, export order: string `json:"newOrder" xml:"Order,xdefault"`, export revoke: string `json:"revokeCert" xml:"Revoke,xdefault"`, export nonce: string `json:"newNonce" xml:"Nonce,xdefault"`, export key_change: string `json:"keyChange" xml:"KeyChange,xdefault"`, export meta: struct { export terms: string `json:"termsOfService" xml:"Terms,xdefault"`, export website: string `json:"website" xml:"Website,xdefault"`, export caa: [string] `json:"caaIdentities" xml:"CAA,xdefault"`, export external_acct: boolean `json:"externalAccountRequired" xml:"ExternalAcct,xdefault"`, export profiles: {ProfileName: string} `json:"profiles" xml:"Profiles,xdefault"` } `json:"Meta" xml:"Meta,xdefault"` } = struct { export reg: string `json:"newAccount" xml:"Reg,xdefault"`, export authz: string `json:"newAuthz" xml:"Authz,xdefault"`, export order: string `json:"newOrder" xml:"Order,xdefault"`, export revoke: string `json:"revokeCert" xml:"Revoke,xdefault"`, export nonce: string `json:"newNonce" xml:"Nonce,xdefault"`, export key_change: string `json:"keyChange" xml:"KeyChange,xdefault"`, export meta: struct { export terms: string `json:"termsOfService" xml:"Terms,xdefault"`, export website: string `json:"website" xml:"Website,xdefault"`, export caa: [string] `json:"caaIdentities" xml:"CAA,xdefault"`, export external_acct: boolean `json:"externalAccountRequired" xml:"ExternalAcct,xdefault"`, export profiles: {ProfileName: string} `json:"profiles" xml:"Profiles,xdefault"` } `json:"Meta" xml:"Meta,xdefault"` } {}
    {
        let err_1 = json::new_decoder(res.body).decode(&v)
        if err_1 != nil {
            return (Directory {}, err_1)
        }
    }
    if v.order == "" {
        return (Directory {}, err_pre_rfc)
    }
    c.dir = &Directory { reg_url: v.reg, authz_url: v.authz, order_url: v.order, revoke_url: v.revoke, nonce_url: v.nonce, key_change_url: v.key_change, terms: v.meta.terms, website: v.meta.website, caa: v.meta.caa, external_account_required: v.meta.external_acct, profiles: v.meta.profiles }
    return (*c.dir, nil)
}

function (c: &Client).directory_url() -> string {
    if c.directory_url_field != "" {
        return c.directory_url_field
    }
    return LETS_ENCRYPT_URL
}

// CreateCert was part of the old version of ACME. It is incompatible with RFC 8555.
//
// Deprecated: this was for the pre-RFC 8555 version of ACME. Callers should use CreateCertFromOrder.
export function (c: &Client).create_cert(ctx: context::Context, csr: [byte], exp: time::Duration, bundle: boolean) -> ([[byte]], string, Error) {
    return (nil, "", err_pre_rfc)
}

// FetchCert retrieves already issued certificate from the given url, in DER format.
// It retries the request until the certificate is successfully retrieved,
// context is cancelled by the caller or an error response is received.
//
// If the bundle argument is true, the returned value also contains the CA (issuer)
// certificate chain.
//
// FetchCert returns an error if the CA's response or chain was unreasonably large.
// Callers are encouraged to parse the returned value to ensure the certificate is valid
// and has expected features.
export function (c: &Client).fetch_cert(ctx: context::Context, url: string, bundle: boolean) -> ([[byte]], Error) {
    {
        let (_, err) = c.discover(ctx)
        if err != nil {
            return (nil, err)
        }
    }
    return c.fetch_cert_rfc(ctx, url, bundle)
}

// RevokeCert revokes a previously issued certificate cert, provided in DER format.
//
// The key argument, used to sign the request, must be authorized
// to revoke the certificate. It's up to the CA to decide which keys are authorized.
// For instance, the key pair of the certificate may be authorized.
// If the key is nil, c.Key is used instead.
export function (c: &Client).revoke_cert(ctx: context::Context, key: crypto::Signer, cert: [byte], reason: CRLReasonCode) -> Error {
    {
        let (_, err) = c.discover(ctx)
        if err != nil {
            return err
        }
    }
    return c.revoke_cert_rfc(ctx, key, cert, reason)
}

// AcceptTOS always returns true to indicate the acceptance of a CA's Terms of Service
// during account registration. See Register method of Client for more details.
export function accept_tos(tos_url: string) -> boolean {
    return true
}

// Register creates a new account with the CA using c.Key.
// It returns the registered account. The account acct is not modified.
//
// The registration may require the caller to agree to the CA's Terms of Service (TOS).
// If so, and the account has not indicated the acceptance of the terms (see Account for details),
// Register calls prompt with a TOS URL provided by the CA. Prompt should report
// whether the caller agrees to the terms. To always accept the terms, the caller can use AcceptTOS.
//
// When interfacing with an RFC-compliant CA, non-RFC 8555 fields of acct are ignored
// and prompt is called if Directory's Terms field is non-zero.
// Also see Error's Instance field for when a CA requires already registered accounts to agree
// to an updated Terms of Service.
export function (c: &Client).register(ctx: context::Context, acct: &Account, prompt: (tos_url: string) -> boolean) -> (&Account, Error) {
    if c.key == nil {
        return (nil, errors::new("acme: client.Key must be set to Register"))
    }
    {
        let (_, err) = c.discover(ctx)
        if err != nil {
            return (nil, err)
        }
    }
    return c.register_rfc(ctx, acct, prompt)
}

// GetReg retrieves an existing account associated with c.Key.
//
// The url argument is a legacy artifact of the pre-RFC 8555 API
// and is ignored.
export function (c: &Client).get_reg(ctx: context::Context, url: string) -> (&Account, Error) {
    {
        let (_, err) = c.discover(ctx)
        if err != nil {
            return (nil, err)
        }
    }
    return c.get_reg_rfc(ctx)
}

// UpdateReg updates an existing registration.
// It returns an updated account copy. The provided account is not modified.
//
// The account's URI is ignored and the account URL associated with
// c.Key is used instead.
export function (c: &Client).update_reg(ctx: context::Context, acct: &Account) -> (&Account, Error) {
    {
        let (_, err) = c.discover(ctx)
        if err != nil {
            return (nil, err)
        }
    }
    return c.update_reg_rfc(ctx, acct)
}

// AccountKeyRollover attempts to transition a client's account key to a new key.
// On success client's Key is updated which is not concurrency safe.
// On failure an error will be returned.
// The new key is already registered with the ACME provider if the following is true:
//   - error is of type acme.Error
//   - StatusCode should be 409 (Conflict)
//   - Location header will have the KID of the associated account
//
// More about account key rollover can be found at
// https://tools.ietf.org/html/rfc8555#section-7.3.5.
export function (c: &Client).account_key_rollover(ctx: context::Context, new_key: crypto::Signer) -> Error {
    return c.account_key_rollover_1(ctx, new_key)
}

// Authorize performs the initial step in the pre-authorization flow,
// as opposed to order-based flow.
// The caller will then need to choose from and perform a set of returned
// challenges using c.Accept in order to successfully complete authorization.
//
// Once complete, the caller can use AuthorizeOrder which the CA
// should provision with the already satisfied authorization.
// For pre-RFC CAs, the caller can proceed directly to requesting a certificate
// using CreateCert method.
//
// If an authorization has been previously granted, the CA may return
// a valid authorization which has its Status field set to StatusValid.
//
// More about pre-authorization can be found at
// https://tools.ietf.org/html/rfc8555#section-7.4.1.
export function (c: &Client).authorize(ctx: context::Context, domain: string) -> (&Authorization, Error) {
    return c.authorize_1(ctx, "dns", domain)
}

// AuthorizeIP is the same as Authorize but requests IP address authorization.
// Clients which successfully obtain such authorization may request to issue
// a certificate for IP addresses.
//
// See the ACME spec extension for more details about IP address identifiers:
// https://tools.ietf.org/html/draft-ietf-acme-ip.
export function (c: &Client).authorize_ip(ctx: context::Context, ipaddr: string) -> (&Authorization, Error) {
    return c.authorize_1(ctx, "ip", ipaddr)
}

function (c: &Client).authorize_1(ctx: context::Context, typ: string, val: string) -> (&Authorization, Error) {
    {
        let (_, err) = c.discover(ctx)
        if err != nil {
            return (nil, err)
        }
    }
    if c.dir.authz_url == "" {
        return (nil, err_pre_authorization_not_supported)
    }
    struct AuthzID_1 {
        export type: string `json:"type" xml:"Type,xdefault"`,
        export value: string `json:"value" xml:"Value,xdefault"`,
    }
    let req = struct { export resource: string `json:"resource" xml:"Resource,xdefault"`, export identifier: AuthzID_1 `json:"identifier" xml:"Identifier,xdefault"` } { resource: "new-authz", identifier: AuthzID_1 { type: typ, value: val } }
    let (res, err_1) = c.post(ctx, nil, c.dir.authz_url, req, want_status(http::STATUS_CREATED))
    if err_1 != nil {
        return (nil, err_1)
    }
    defer res.body.close()
    let v: WireAuthz = WireAuthz {}
    {
        let err_2 = json::new_decoder(res.body).decode(&v)
        if err_2 != nil {
            return (nil, fmt::errorf("acme: invalid response: %v", err_2))
        }
    }
    if (v.status != STATUS_PENDING) and (v.status != STATUS_VALID) {
        return (nil, fmt::errorf("acme: unexpected status: %s", v.status))
    }
    return (v.authorization(res.header.get("Location")), nil)
}

// GetAuthorization retrieves an authorization identified by the given URL.
//
// If a caller needs to poll an authorization until its status is final,
// see the WaitAuthorization method.
export function (c: &Client).get_authorization(ctx: context::Context, url: string) -> (&Authorization, Error) {
    {
        let (_, err) = c.discover(ctx)
        if err != nil {
            return (nil, err)
        }
    }
    let (res, err_1) = c.post_as_get(ctx, url, want_status(http::STATUS_OK))
    if err_1 != nil {
        return (nil, err_1)
    }
    defer res.body.close()
    let v: WireAuthz = WireAuthz {}
    {
        let err_2 = json::new_decoder(res.body).decode(&v)
        if err_2 != nil {
            return (nil, fmt::errorf("acme: invalid response: %v", err_2))
        }
    }
    return (v.authorization(url), nil)
}

// RevokeAuthorization relinquishes an existing authorization identified
// by the given URL.
// The url argument is an Authorization.URI value.
//
// If successful, the caller will be required to obtain a new authorization
// using the Authorize or AuthorizeOrder methods before being able to request
// a new certificate for the domain associated with the authorization.
//
// It does not revoke existing certificates.
export function (c: &Client).revoke_authorization(ctx: context::Context, url: string) -> Error {
    {
        let (_, err) = c.discover(ctx)
        if err != nil {
            return err
        }
    }
    let req = struct { export resource: string `json:"resource" xml:"Resource,xdefault"`, export status: string `json:"status" xml:"Status,xdefault"`, export delete: boolean `json:"delete" xml:"Delete,xdefault"` } { resource: "authz", status: "deactivated", delete: true }
    let (res, err_1) = c.post(ctx, nil, url, req, want_status(http::STATUS_OK))
    if err_1 != nil {
        return err_1
    }
    defer res.body.close()
    return nil
}

// WaitAuthorization polls an authorization at the given URL
// until it is in one of the final states, StatusValid or StatusInvalid,
// the ACME CA responded with a 4xx error code, or the context is done.
//
// It returns a non-nil Authorization only if its Status is StatusValid.
// In all other cases WaitAuthorization returns an error.
// If the Status is StatusInvalid, the returned error is of type *AuthorizationError.
export function (c: &Client).wait_authorization(ctx: context::Context, url: string) -> (&Authorization, Error) {
    {
        let (_, mutable err) = c.discover(ctx)
        if err != nil {
            return (nil, err)
        }
    }
    loop {
        let (res, mutable err_1) = c.post_as_get(ctx, url, want_status(http::STATUS_OK, http::STATUS_ACCEPTED))
        if err_1 != nil {
            return (nil, err_1)
        }
        let raw: WireAuthz = WireAuthz {}
        err_1 = json::new_decoder(res.body).decode(&raw)
        res.body.close()
        when {
            (err_1 != nil) => {
            }
            (raw.status == STATUS_VALID) => {
                return (raw.authorization(url), nil)
            }
            (raw.status == STATUS_INVALID) => {
                return (nil, raw.error_1(url))
            }
        }
        let mutable d = retry_after(res.header.get("Retry-After"))
        if d == 0 {
            d = time::SECOND
        }
        let t = time::new_timer(d)
        wait race {
            ctx.done().receive() => {
                t.stop()
                return (nil, ctx.err())
            }
            t.c.receive() => {
            }
        }
    }
}

// GetChallenge retrieves the current status of an challenge.
//
// A client typically polls a challenge status using this method.
export function (c: &Client).get_challenge(ctx: context::Context, url: string) -> (&Challenge, Error) {
    {
        let (_, err) = c.discover(ctx)
        if err != nil {
            return (nil, err)
        }
    }
    let (res, err_1) = c.post_as_get(ctx, url, want_status(http::STATUS_OK, http::STATUS_ACCEPTED))
    if err_1 != nil {
        return (nil, err_1)
    }
    defer res.body.close()
    let v = WireChallenge { uri: url }
    {
        let err_2 = json::new_decoder(res.body).decode(&v)
        if err_2 != nil {
            return (nil, fmt::errorf("acme: invalid response: %v", err_2))
        }
    }
    return (v.challenge(), nil)
}

// Accept informs the server that the client accepts one of its challenges
// previously obtained with c.Authorize.
//
// The server will then perform the validation asynchronously.
export function (c: &Client).accept(ctx: context::Context, chal: &Challenge) -> (&Challenge, Error) {
    {
        let (_, err) = c.discover(ctx)
        if err != nil {
            return (nil, err)
        }
    }
    let mutable payload = ("{}" as json::RawMessage)
    if chal.payload.length() != 0 {
        payload = chal.payload
    }
    let (res, err_1) = c.post(ctx, nil, chal.uri, payload, want_status(http::STATUS_OK, http::STATUS_ACCEPTED))
    if err_1 != nil {
        return (nil, err_1)
    }
    defer res.body.close()
    let v: WireChallenge = WireChallenge {}
    {
        let err_2 = json::new_decoder(res.body).decode(&v)
        if err_2 != nil {
            return (nil, fmt::errorf("acme: invalid response: %v", err_2))
        }
    }
    return (v.challenge(), nil)
}

// DNS01ChallengeRecord returns a DNS record value for a dns-01 challenge response.
// A TXT record containing the returned value must be provisioned under
// "_acme-challenge" name of the domain being validated.
//
// The token argument is a Challenge.Token value.
export function (c: &Client).dns01_challenge_record(token: string) -> (string, Error) {
    let (ka, err) = key_auth(c.key.public(), token)
    if err != nil {
        return ("", err)
    }
    let b = sha256::sum256((ka as [byte]))
    return (base64::raw_url_encoding.encode_to_string(b[..]), nil)
}

// HTTP01ChallengeResponse returns the response for an http-01 challenge.
// Servers should respond with the value to HTTP requests at the URL path
// provided by HTTP01ChallengePath to validate the challenge and prove control
// over a domain name.
//
// The token argument is a Challenge.Token value.
export function (c: &Client).http01_challenge_response(token: string) -> (string, Error) {
    return key_auth(c.key.public(), token)
}

// HTTP01ChallengePath returns the URL path at which the response for an http-01 challenge
// should be provided by the servers.
// The response value can be obtained with HTTP01ChallengeResponse.
//
// The token argument is a Challenge.Token value.
export function (c: &Client).http01_challenge_path(token: string) -> string {
    return "/.well-known/acme-challenge/" + token
}

// TLSSNI01ChallengeCert creates a certificate for TLS-SNI-01 challenge response.
// Always returns an error.
//
// Deprecated: This challenge type was only present in pre-standardized ACME
// protocol drafts and is insecure for use in shared hosting environments.
export function (c: &Client).tlssni01_challenge_cert(token: string, opt: [CertOption]...) -> (tls::Certificate, string, Error) {
    return (tls::Certificate {}, "", err_pre_rfc)
}

// TLSSNI02ChallengeCert creates a certificate for TLS-SNI-02 challenge response.
// Always returns an error.
//
// Deprecated: This challenge type was only present in pre-standardized ACME
// protocol drafts and is insecure for use in shared hosting environments.
export function (c: &Client).tlssni02_challenge_cert(token: string, opt: [CertOption]...) -> (tls::Certificate, string, Error) {
    return (tls::Certificate {}, "", err_pre_rfc)
}

// TLSALPN01ChallengeCert creates a certificate for TLS-ALPN-01 challenge response.
// Servers can present the certificate to validate the challenge and prove control
// over an identifier (either a DNS name or the textual form of an IPv4 or IPv6
// address). For more details on TLS-ALPN-01 see
// https://www.rfc-editor.org/rfc/rfc8737 and https://www.rfc-editor.org/rfc/rfc8738
//
// The token argument is a Challenge.Token value.
// If a WithKey option is provided, its private part signs the returned cert,
// and the public part is used to specify the signee.
// If no WithKey option is provided, a new ECDSA key is generated using P-256 curve.
//
// The returned certificate is valid for the next 24 hours and must be presented only when
// the server name in the TLS ClientHello matches the identifier, and the special acme-tls/1 ALPN protocol
// has been specified.
//
// Validation requests for IP address identifiers will use the reverse DNS form in the server name
// in the TLS ClientHello since the SNI extension is not supported for IP addresses.
// See RFC 8738 Section 6 for more information.
export function (c: &Client).tlsalpn01_challenge_cert(token: string, identifier: string, opt: [CertOption]...) -> (tls::Certificate, Error) {
    let mutable err: Error = nil
    _ = err
    let (ka, _tmp) = key_auth(c.key.public(), token)
    err = _tmp
    if err != nil {
        return (tls::Certificate {}, err)
    }
    let shasum = sha256::sum256((ka as [byte]))
    let (ext_value, _tmp_1) = asn1::marshal(shasum[..])
    err = _tmp_1
    if err != nil {
        return (tls::Certificate {}, err)
    }
    let acme_extension = pkix::Extension { id: id_pe_acme_identifier, critical: true, value: ext_value }
    let mutable tmpl = default_tls_challenge_cert_template()
    let mutable new_opt: [CertOption] = nil
    for o in opt {
        when o is {
            &CertOptTemplate as o_1 => {
                let t = *(o_1 as (&x509::Certificate))
                tmpl = &t
            }
            _ => {
                let o_1 = o
                new_opt = new_opt.appending(o_1)
            }
        }
    }
    tmpl.extra_extensions = tmpl.extra_extensions.appending(acme_extension)
    new_opt = new_opt.appending(with_template(tmpl))
    return tls_challenge_cert(identifier, new_opt)
}

// popNonce returns a nonce value previously stored with c.addNonce
// or fetches a fresh one from c.dir.NonceURL.
// If NonceURL is empty, it first tries c.directoryURL() and, failing that,
// the provided url.
function (c: &Client).pop_nonce(ctx: context::Context, url: string) -> (string, Error) {
    c.nonces_mu.lock()
    defer c.nonces_mu.unlock()
    if c.nonces.length() == 0 {
        if (c.dir != nil) and (c.dir.nonce_url != "") {
            return c.fetch_nonce(ctx, c.dir.nonce_url)
        }
        let dir_url = c.directory_url()
        let (mutable v, mutable err) = c.fetch_nonce(ctx, dir_url)
        if (err != nil) and (url != dir_url) {
            (v, err) = c.fetch_nonce(ctx, url)
        }
        return (v, err)
    }
    let mutable nonce: string = ""
    for (nonce_1, _) in c.nonces {
        nonce = nonce_1
        c.nonces.remove(nonce)
        break
    }
    return (nonce, nil)
}

// clearNonces clears any stored nonces
function (mutable c: &Client).clear_nonces() {
    c.nonces_mu.lock()
    defer c.nonces_mu.unlock()
    c.nonces = ({string: struct {}})::new()
}

// addNonce stores a nonce value found in h (if any) for future use.
function (mutable c: &Client).add_nonce(h: http::Header) {
    let v = nonce_from_header(h)
    if v == "" {
        return
    }
    c.nonces_mu.lock()
    defer c.nonces_mu.unlock()
    if c.nonces.length() >= MAX_NONCES {
        return
    }
    if c.nonces == nil {
        c.nonces = ({string: struct {}})::new()
    }
    c.nonces[v] = struct {} {}
}

function (c: &Client).fetch_nonce(ctx: context::Context, url: string) -> (string, Error) {
    let (r, mutable err) = http::new_request_with_context(ctx, "HEAD", url, nil)
    if err != nil {
        return ("", err)
    }
    let (resp, _tmp) = c.do_no_retry(ctx, r)
    err = _tmp
    if err != nil {
        return ("", err)
    }
    defer resp.body.close()
    let nonce = nonce_from_header(resp.header)
    if nonce == "" {
        if resp.status_code > 299 {
            return ("", response_error(resp))
        }
        return ("", errors::new("acme: nonce not found"))
    }
    return (nonce, nil)
}

function nonce_from_header(h: http::Header) -> string {
    return h.get("Replay-Nonce")
}

// linkHeader returns URI-Reference values of all Link headers
// with relation-type rel.
// See https://tools.ietf.org/html/rfc5988#section-5 for details.
function link_header(h: http::Header, rel: string) -> [string] {
    let mutable links: [string] = nil
    for v in h["Link"] {
        let parts = strings::split(v, ";")
        for p in parts {
            p = strings::trim_space(p)
            if not strings::has_prefix(p, "rel=") {
                continue
            }
            {
                let v_1 = strings::trim(p[4..], "\"")
                if v_1 == rel {
                    links = links.appending(strings::trim(parts[0], "<>"))
                }
            }
        }
    }
    return links
}

// keyAuth generates a key authorization string for a given token.
function key_auth(pub: crypto::PublicKey, token: string) -> (string, Error) {
    let (th, err) = jwk_thumbprint(pub)
    if err != nil {
        return ("", err)
    }
    return (fmt::sprintf("%s.%s", token, th), nil)
}

// defaultTLSChallengeCertTemplate is a template used to create challenge certs for TLS challenges.
function default_tls_challenge_cert_template() -> &x509::Certificate {
    return &x509::Certificate { serial_number: big::new_int(1), not_before: time::now(), not_after: time::now().add(24 * time::HOUR), basic_constraints_valid: true, key_usage: x509::KEY_USAGE_KEY_ENCIPHERMENT | x509::KEY_USAGE_DIGITAL_SIGNATURE, ext_key_usage: ([x509::ExtKeyUsage]) { x509::EXT_KEY_USAGE_SERVER_AUTH } }
}

// tlsChallengeCert creates a temporary certificate for TLS-ALPN challenges
// for the given identifier, using an auto-generated public/private key pair.
//
// If the provided identifier is a domain name, it will be used as a DNS type SAN and for the
// subject common name. If the provided identifier is an IP address it will be used as an IP type
// SAN.
//
// To create a cert with a custom key pair, specify WithKey option.
function tls_challenge_cert(identifier: string, opt: [CertOption]) -> (tls::Certificate, Error) {
    let mutable key: crypto::Signer = nil
    let mutable tmpl = default_tls_challenge_cert_template()
    for o in opt {
        when o is {
            &CertOptKey as o_1 => {
                if key != nil {
                    return (tls::Certificate {}, errors::new("acme: duplicate key option"))
                }
                key = o_1.key
            }
            &CertOptTemplate as o_1 => {
                let t = *(o_1 as (&x509::Certificate))
                tmpl = &t
            }
            _ => {
                let o_1 = o
                panic(fmt::sprintf("unsupported option type %T", o_1))
            }
        }
    }
    if key == nil {
        let mutable err: Error = nil
        {
            (key, err) = ecdsa::generate_key(elliptic::p256(), rand::reader)
            if err != nil {
                return (tls::Certificate {}, err)
            }
        }
    }
    {
        let ip = net::parse_ip(identifier)
        if ip != nil {
            tmpl.ip_addresses = ([net::IP]) { ip }
        } else {
            tmpl.dns_names = ([string]) { identifier }
            tmpl.subject.common_name = identifier
        }
    }
    let (der, mutable err_1) = x509::create_certificate(rand::reader, tmpl, tmpl, key.public(), key)
    if err_1 != nil {
        return (tls::Certificate {}, err_1)
    }
    return (tls::Certificate { certificate: ([[byte]]) { der }, private_key: key }, nil)
}

// timeNow is time.Now, except in tests which can mess with it.
let mutable time_now = time::now
