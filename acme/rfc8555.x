// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module acme

import context
import crypto
import encoding.base64
import encoding.json
import encoding.pem
import errors
import fmt
import io
import net.http
import slices
import strings
import time

// DeactivateReg permanently disables an existing account associated with c.Key.
// A deactivated account can no longer request certificate issuance or access
// resources related to the account, such as orders or authorizations.
//
// It only works with CAs implementing RFC 8555.
export function (c: &Client).deactivate_reg(ctx: context::Context) -> Error {
    {
        let (_, err) = c.discover(ctx)
        if err != nil {
            return err
        }
    }
    let url = (c.account_kid(ctx) as string)
    if url == "" {
        return err_no_account
    }
    let req = ("{\"status\": \"deactivated\"}" as json::RawMessage)
    let (res, err_1) = c.post(ctx, nil, url, req, want_status(http::STATUS_OK))
    if err_1 != nil {
        return err_1
    }
    res.body.close()
    return nil
}

// registerRFC is equivalent to c.Register but for CAs implementing RFC 8555.
// It expects c.Discover to have already been called.
function (mutable c: &Client).register_rfc(ctx: context::Context, acct: &Account, prompt: (tos_url: string) -> boolean) -> (&Account, Error) {
    c.cache_mu.lock()
    defer c.cache_mu.unlock()
    let mutable req = struct { export terms_agreed: boolean `json:"termsOfServiceAgreed,omitempty" xml:"TermsAgreed,xdefault"`, export contact: [string] `json:"contact,omitempty" xml:"Contact,xdefault"`, export external_account_binding: &JsonWebSignature `json:"externalAccountBinding,omitempty" xml:"ExternalAccountBinding,xdefault"` } { contact: acct.contact }
    if c.dir.terms != "" {
        if prompt == nil {
            return (nil, errors::new("acme: missing Manager.Prompt to accept server's terms of service"))
        }
        req.terms_agreed = prompt(c.dir.terms)
    }
    if acct.external_account_binding != nil {
        let (eab_jws, mutable err) = c.encode_external_account_binding(acct.external_account_binding)
        if err != nil {
            return (nil, fmt::errorf("acme: failed to encode external account binding: %v", err))
        }
        req.external_account_binding = eab_jws
    }
    let (res, mutable err_1) = c.post(ctx, c.key, c.dir.reg_url, req, want_status(http::STATUS_OK, http::STATUS_CREATED))
    if err_1 != nil {
        return (nil, err_1)
    }
    defer res.body.close()
    let (a, _tmp) = response_account(res)
    err_1 = _tmp
    if err_1 != nil {
        return (nil, err_1)
    }
    c.kid = (a.uri as KeyID)
    if res.status_code == http::STATUS_OK {
        return (nil, err_account_already_exists)
    }
    return (a, nil)
}

// encodeExternalAccountBinding will encode an external account binding stanza
// as described in https://tools.ietf.org/html/rfc8555#section-7.3.4.
function (c: &Client).encode_external_account_binding(eab: &ExternalAccountBinding) -> (&JsonWebSignature, Error) {
    let (jwk, err) = jwk_encode(c.key.public())
    if err != nil {
        return (nil, err)
    }
    return jws_with_mac(eab.key, eab.kid, c.dir.reg_url, (jwk as [byte]))
}

// updateRegRFC is equivalent to c.UpdateReg but for CAs implementing RFC 8555.
// It expects c.Discover to have already been called.
function (c: &Client).update_reg_rfc(ctx: context::Context, a: &Account) -> (&Account, Error) {
    let url = (c.account_kid(ctx) as string)
    if url == "" {
        return (nil, err_no_account)
    }
    let req = struct { export contact: [string] `json:"contact,omitempty" xml:"Contact,xdefault"` } { contact: a.contact }
    let (res, err) = c.post(ctx, nil, url, req, want_status(http::STATUS_OK))
    if err != nil {
        return (nil, err)
    }
    defer res.body.close()
    return response_account(res)
}

// getRegRFC is equivalent to c.GetReg but for CAs implementing RFC 8555.
// It expects c.Discover to have already been called.
function (c: &Client).get_reg_rfc(ctx: context::Context) -> (&Account, Error) {
    let req = ("{\"onlyReturnExisting\": true}" as json::RawMessage)
    let (res, err) = c.post(ctx, c.key, c.dir.reg_url, req, want_status(http::STATUS_OK))
    {
        let (e, ok) = try_as<&ErrorValue>(err)
        if ok and (e.problem_type == "urn:ietf:params:acme:error:accountDoesNotExist") {
            return (nil, err_no_account)
        }
    }
    if err != nil {
        return (nil, err)
    }
    defer res.body.close()
    return response_account(res)
}

function response_account(res: &http::Response) -> (&Account, Error) {
    let v: struct { export status: string `json:"Status" xml:"Status,xdefault"`, export contact: [string] `json:"Contact" xml:"Contact,xdefault"`, export orders: string `json:"Orders" xml:"Orders,xdefault"` } = struct { export status: string `json:"Status" xml:"Status,xdefault"`, export contact: [string] `json:"Contact" xml:"Contact,xdefault"`, export orders: string `json:"Orders" xml:"Orders,xdefault"` } {}
    {
        let err = json::new_decoder(res.body).decode(&v)
        if err != nil {
            return (nil, fmt::errorf("acme: invalid account response: %v", err))
        }
    }
    return (&Account { uri: res.header.get("Location"), status: v.status, contact: v.contact, orders_url: v.orders }, nil)
}

// accountKeyRollover attempts to perform account key rollover.
// On success it will change client.Key to the new key.
function (mutable c: &Client).account_key_rollover_1(ctx: context::Context, new_key: crypto::Signer) -> Error {
    let (dir, mutable err) = c.discover(ctx)
    if err != nil {
        return err
    }
    let kid = c.account_kid(ctx)
    if kid == NO_KEY_ID {
        return err_no_account
    }
    let (old_key, _tmp) = jwk_encode(c.key.public())
    err = _tmp
    if err != nil {
        return err
    }
    let payload = struct { export account: string `json:"account" xml:"Account,xdefault"`, export old_key: json::RawMessage `json:"oldKey" xml:"OldKey,xdefault"` } { account: (kid as string), old_key: (old_key as json::RawMessage) }
    let (inner, _tmp_1) = jws_encode_json(payload, new_key, NO_KEY_ID, NO_NONCE, dir.key_change_url)
    err = _tmp_1
    if err != nil {
        return err
    }
    let (res, _tmp_2) = c.post(ctx, nil, dir.key_change_url, base64::raw_url_encoding.encode_to_string(inner), want_status(http::STATUS_OK))
    err = _tmp_2
    if err != nil {
        return err
    }
    defer res.body.close()
    c.key = new_key
    return nil
}

// AuthorizeOrder initiates the order-based application for certificate issuance,
// as opposed to pre-authorization in Authorize.
// It is only supported by CAs implementing RFC 8555.
//
// The caller then needs to fetch each authorization with GetAuthorization,
// identify those with StatusPending status and fulfill a challenge using Accept.
// Once all authorizations are satisfied, the caller will typically want to poll
// order status using WaitOrder until it's in StatusReady state.
// To finalize the order and obtain a certificate, the caller submits a CSR with CreateCertFromOrder.
export function (c: &Client).authorize_order(ctx: context::Context, id: [AuthzID], opt: [OrderOption]...) -> (&Order, Error) {
    let (dir, mutable err) = c.discover(ctx)
    if err != nil {
        return (nil, err)
    }
    let mutable req = struct { export identifiers: [WireAuthzID] `json:"identifiers" xml:"Identifiers,xdefault"`, export not_before: string `json:"notBefore,omitempty" xml:"NotBefore,xdefault"`, export not_after: string `json:"notAfter,omitempty" xml:"NotAfter,xdefault"`, export profile: string `json:"profile,omitempty" xml:"Profile,xdefault"` } {}
    for v in id {
        req.identifiers = req.identifiers.appending(WireAuthzID { type: v.type, value: v.value })
    }
    for o in opt {
        when o is {
            OrderNotBeforeOpt as o_1 => {
                req.not_before = (o_1 as time::Time).format(time::RFC3339)
            }
            OrderNotAfterOpt as o_1 => {
                req.not_after = (o_1 as time::Time).format(time::RFC3339)
            }
            OrderProfileOpt as o_1 => {
                if dir.profiles.length() == 0 {
                    return (nil, err_ca_does_not_support_profiles)
                }
                let profile_name = o_1.profile_name()
                {
                    let (_, ok) = dir.profiles[profile_name]
                    if not ok {
                        return (nil, fmt::errorf("%w %s (supported profiles: %s)", err_profile_not_in_set_of_supported_profiles, profile_name, strings::join(profile_names(dir.profiles), ", ")))
                    }
                }
                req.profile = (profile_name as string)
            }
            _ => {
                let o_1 = o
                panic(fmt::sprintf("unsupported order option type %T", o_1))
            }
        }
    }
    let (res, _tmp) = c.post(ctx, nil, dir.order_url, req, want_status(http::STATUS_CREATED))
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    defer res.body.close()
    return response_order(res)
}

function profile_names(profiles: {ProfileName: string}) -> [string] {
    let mutable names = ([string])::with_capacity(profiles.length())
    for (name, _) in profiles {
        names = names.appending((name as string))
    }
    slices::sort(names)
    return names
}

// GetOrder retrieves an order identified by the given URL.
// For orders created with AuthorizeOrder, the url value is Order.URI.
//
// If a caller needs to poll an order until its status is final,
// see the WaitOrder method.
export function (c: &Client).get_order(ctx: context::Context, url: string) -> (&Order, Error) {
    {
        let (_, mutable err) = c.discover(ctx)
        if err != nil {
            return (nil, err)
        }
    }
    let (res, mutable err_1) = c.post_as_get(ctx, url, want_status(http::STATUS_OK))
    if err_1 != nil {
        return (nil, err_1)
    }
    defer res.body.close()
    let (mutable o, _tmp) = response_order(res)
    err_1 = _tmp
    if (err_1 == nil) and (o.uri == "") {
        o.uri = url
    }
    return (o, err_1)
}

// WaitOrder polls an order from the given URL until it is in one of the final states,
// StatusReady, StatusValid or StatusInvalid, the CA responded with a non-retryable error
// or the context is done.
//
// It returns a non-nil Order only if its Status is StatusReady or StatusValid.
// In all other cases WaitOrder returns an error.
// If the Status is StatusInvalid, the returned error is of type *OrderError.
export function (c: &Client).wait_order(ctx: context::Context, url: string) -> (&Order, Error) {
    {
        let (_, mutable err) = c.discover(ctx)
        if err != nil {
            return (nil, err)
        }
    }
    loop {
        let (res, mutable err_1) = c.post_as_get(ctx, url, want_status(http::STATUS_OK))
        if err_1 != nil {
            return (nil, err_1)
        }
        let (mutable o, _tmp) = response_order(res)
        err_1 = _tmp
        res.body.close()
        if (err_1 == nil) and (o.uri == "") {
            o.uri = url
        }
        when {
            (err_1 != nil) => {
            }
            (o.status == STATUS_INVALID) => {
                return (nil, &OrderError { order_url: o.uri, status: o.status, problem: o.error })
            }
            ((o.status == STATUS_READY) or (o.status == STATUS_VALID)) => {
                return (o, nil)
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

function response_order(res: &http::Response) -> (&Order, Error) {
    let v: struct { export status: string `json:"Status" xml:"Status,xdefault"`, export expires: time::Time `json:"Expires" xml:"Expires,xdefault"`, export identifiers: [WireAuthzID] `json:"Identifiers" xml:"Identifiers,xdefault"`, export not_before: time::Time `json:"NotBefore" xml:"NotBefore,xdefault"`, export not_after: time::Time `json:"NotAfter" xml:"NotAfter,xdefault"`, export error: &WireError `json:"Error" xml:"Error,xdefault"`, export authorizations: [string] `json:"Authorizations" xml:"Authorizations,xdefault"`, export finalize: string `json:"Finalize" xml:"Finalize,xdefault"`, export certificate: string `json:"Certificate" xml:"Certificate,xdefault"`, export profile: string `json:"Profile" xml:"Profile,xdefault"` } = struct { export status: string `json:"Status" xml:"Status,xdefault"`, export expires: time::Time `json:"Expires" xml:"Expires,xdefault"`, export identifiers: [WireAuthzID] `json:"Identifiers" xml:"Identifiers,xdefault"`, export not_before: time::Time `json:"NotBefore" xml:"NotBefore,xdefault"`, export not_after: time::Time `json:"NotAfter" xml:"NotAfter,xdefault"`, export error: &WireError `json:"Error" xml:"Error,xdefault"`, export authorizations: [string] `json:"Authorizations" xml:"Authorizations,xdefault"`, export finalize: string `json:"Finalize" xml:"Finalize,xdefault"`, export certificate: string `json:"Certificate" xml:"Certificate,xdefault"`, export profile: string `json:"Profile" xml:"Profile,xdefault"` } {}
    {
        let err = json::new_decoder(res.body).decode(&v)
        if err != nil {
            return (nil, fmt::errorf("acme: error reading order: %v", err))
        }
    }
    let mutable o = &Order { uri: res.header.get("Location"), status: v.status, expires: v.expires, not_before: v.not_before, not_after: v.not_after, authz_ur_ls: v.authorizations, finalize_url: v.finalize, cert_url: v.certificate, profile: (v.profile as ProfileName) }
    for id in v.identifiers {
        o.identifiers = o.identifiers.appending(AuthzID { type: id.type, value: id.value })
    }
    if v.error != nil {
        o.error = v.error.error_1(nil)
    }
    return (o, nil)
}

// CreateOrderCert submits the CSR (Certificate Signing Request) to a CA at the specified URL.
// The URL is the FinalizeURL field of an Order created with AuthorizeOrder.
//
// If the bundle argument is true, the returned value also contain the CA (issuer)
// certificate chain. Otherwise, only a leaf certificate is returned.
// The returned URL can be used to re-fetch the certificate using FetchCert.
//
// This method is only supported by CAs implementing RFC 8555 that return a
// Location header for order finalization responses. Most users should prefer
// CreateCertFromOrder, an alternative that has better interoperation with RFC 8555
// compliant CAs. See CreateCert for pre-RFC CAs.
//
// CreateOrderCert returns an error if the CA's response is unreasonably large.
// Callers are encouraged to parse the returned value to ensure the certificate is valid and has the expected features.
export function (c: &Client).create_order_cert(ctx: context::Context, url: string, csr: [byte], bundle: boolean) -> ([[byte]], string, Error) {
    return c.create_order_cert_1(ctx, url, "", csr, bundle)
}

// CreateCertFromOrder submits the CSR (Certificate Signing Request) to a CA for
// the specified Order created with AuthorizeOrder.
//
// If the bundle argument is true, the returned value also contain the CA (issuer)
// certificate chain. Otherwise, only a leaf certificate is returned.
// The returned URL can be used to re-fetch the certificate using FetchCert.
//
// This method is only supported by CAs implementing RFC 8555.
// See CreateCert for pre-RFC CAs.
//
// CreateCertFromOrder returns an error if the CA's response is unreasonably large.
// Callers are encouraged to parse the returned value to ensure the certificate is valid and has the expected features.
export function (c: &Client).create_cert_from_order(ctx: context::Context, order: &Order, csr: [byte], bundle: boolean) -> ([[byte]], string, Error) {
    if order == nil {
        return (nil, "", errors::new("acme: nil order"))
    }
    if order.uri == "" {
        return (nil, "", errors::new("acme: order URI is empty"))
    }
    if order.finalize_url == "" {
        return (nil, "", errors::new("acme: order finalize URL is empty"))
    }
    return c.create_order_cert_1(ctx, order.finalize_url, order.uri, csr, bundle)
}

function (c: &Client).create_order_cert_1(ctx: context::Context, finalize_url: string, mutable order_url: string, csr: [byte], bundle: boolean) -> ([[byte]], string, Error) {
    let mutable der: [[byte]] = nil
    let mutable cert_url: string = ""
    let mutable err: Error = nil
    function() {
        {
            let (_, mutable err_1) = c.discover(ctx)
            if err_1 != nil {
                (der, cert_url, err) = (nil, "", err_1)
                return
            }
        }
        let req = struct { export csr: string `json:"csr" xml:"CSR,xdefault"` } { csr: base64::raw_url_encoding.encode_to_string(csr) }
        let (res, _tmp) = c.post(ctx, nil, finalize_url, req, want_status(http::STATUS_OK))
        err = _tmp
        if err != nil {
            (der, cert_url, err) = (nil, "", err)
            return
        }
        defer res.body.close()
        let (mutable o, _tmp_1) = response_order(res)
        err = _tmp_1
        if err != nil {
            (der, cert_url, err) = (nil, "", err)
            return
        }
        if o.status != STATUS_VALID {
            if order_url == "" {
                order_url = o.uri
            }
            (o, err) = c.wait_order(ctx, order_url)
        }
        if err != nil {
            (der, cert_url, err) = (nil, "", err)
            return
        }
        if o.status != STATUS_VALID {
            (der, cert_url, err) = (nil, "", &OrderError { order_url: o.uri, status: o.status, problem: o.error })
            return
        }
        let (crt, _tmp_2) = c.fetch_cert_rfc(ctx, o.cert_url, bundle)
        err = _tmp_2
        (der, cert_url, err) = (crt, o.cert_url, err)
        return
    }()
    return (der, cert_url, err)
}

// fetchCertRFC downloads issued certificate from the given URL.
// It expects the CA to respond with PEM-encoded certificate chain.
//
// The URL argument is the CertURL field of Order.
function (c: &Client).fetch_cert_rfc(ctx: context::Context, url: string, bundle: boolean) -> ([[byte]], Error) {
    let (res, mutable err) = c.post_as_get(ctx, url, want_status(http::STATUS_OK))
    if err != nil {
        return (nil, err)
    }
    defer res.body.close()
    const MAX = MAX_CERT_CHAIN_SIZE + (MAX_CERT_CHAIN_SIZE / 33)
    let (mutable b, _tmp) = io::read_all(io::limit_reader(res.body, MAX + 1))
    err = _tmp
    if err != nil {
        return (nil, fmt::errorf("acme: fetch cert response stream: %v", err))
    }
    if b.length() > MAX {
        return (nil, errors::new("acme: certificate chain is too big"))
    }
    let mutable chain: [[byte]] = nil
    loop {
        let mutable p: &pem::Block = nil
        (p, b) = pem::decode(b)
        if p == nil {
            break
        }
        if p.type != "CERTIFICATE" {
            return (nil, fmt::errorf("acme: invalid PEM cert type %q", p.type))
        }
        chain = chain.appending(p.bytes)
        if not bundle {
            return (chain, nil)
        }
        if chain.length() > MAX_CHAIN_LEN {
            return (nil, errors::new("acme: certificate chain is too long"))
        }
    }
    if chain.length() == 0 {
        return (nil, errors::new("acme: certificate chain is empty"))
    }
    return (chain, nil)
}

// sends a cert revocation request in either JWK form when key is non-nil or KID form otherwise.
function (c: &Client).revoke_cert_rfc(ctx: context::Context, key: crypto::Signer, cert: [byte], reason: CRLReasonCode) -> Error {
    let req = &struct { export cert: string `json:"certificate" xml:"Cert,xdefault"`, export reason: integer `json:"reason" xml:"Reason,xdefault"` } { cert: base64::raw_url_encoding.encode_to_string(cert), reason: (reason as integer) }
    let (res, err) = c.post(ctx, key, c.dir.revoke_url, req, want_status(http::STATUS_OK))
    if err != nil {
        if is_already_revoked(err) {
            return nil
        }
        return err
    }
    defer res.body.close()
    return nil
}

function is_already_revoked(err: Error) -> boolean {
    let (e, ok) = try_as<&ErrorValue>(err)
    return ok and (e.problem_type == "urn:ietf:params:acme:error:alreadyRevoked")
}

// ListCertAlternates retrieves any alternate certificate chain URLs for the
// given certificate chain URL. These alternate URLs can be passed to FetchCert
// in order to retrieve the alternate certificate chains.
//
// If there are no alternate issuer certificate chains, a nil slice will be
// returned.
export function (c: &Client).list_cert_alternates(ctx: context::Context, url: string) -> ([string], Error) {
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
    {
        let (_, err_2) = io::copy(io::discard, res.body)
        if err_2 != nil {
            return (nil, fmt::errorf("acme: cert alternates response stream: %v", err_2))
        }
    }
    let alts = link_header(res.header, "alternate")
    return (alts, nil)
}
