// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module acme

import crypto
import crypto.x509
import encoding.json
import errors
import fmt
import net.http
import strings
import time

// ACME status values of Account, Order, Authorization and Challenge objects.
// See https://tools.ietf.org/html/rfc8555#section-7.1.6 for details.
export const STATUS_DEACTIVATED = "deactivated"
export const STATUS_EXPIRED = "expired"
export const STATUS_INVALID = "invalid"
export const STATUS_PENDING = "pending"
export const STATUS_PROCESSING = "processing"
export const STATUS_READY = "ready"
export const STATUS_REVOKED = "revoked"
export const STATUS_UNKNOWN = "unknown"
export const STATUS_VALID = "valid"

// CRLReasonCode identifies the reason for a certificate revocation.
export type CRLReasonCode = integer

// CRL reason codes as defined in RFC 5280.
export const CRL_REASON_UNSPECIFIED: CRLReasonCode = 0
export const CRL_REASON_KEY_COMPROMISE: CRLReasonCode = 1
export const CRL_REASON_CA_COMPROMISE: CRLReasonCode = 2
export const CRL_REASON_AFFILIATION_CHANGED: CRLReasonCode = 3
export const CRL_REASON_SUPERSEDED: CRLReasonCode = 4
export const CRL_REASON_CESSATION_OF_OPERATION: CRLReasonCode = 5
export const CRL_REASON_CERTIFICATE_HOLD: CRLReasonCode = 6
export const CRL_REASON_REMOVE_FROM_CRL: CRLReasonCode = 8
export const CRL_REASON_PRIVILEGE_WITHDRAWN: CRLReasonCode = 9
export const CRL_REASON_AA_COMPROMISE: CRLReasonCode = 10

// ErrUnsupportedKey is returned when an unsupported key type is encountered.
export let err_unsupported_key = errors::new("acme: unknown key type; only RSA and ECDSA are supported")
// ErrAccountAlreadyExists indicates that the Client's key has already been registered
// with the CA. It is returned by Register method.
export let err_account_already_exists = errors::new("acme: account already exists")
// ErrNoAccount indicates that the Client's key has not been registered with the CA.
export let err_no_account = errors::new("acme: account does not exist")
// errPreAuthorizationNotSupported indicates that the server does not
// support pre-authorization of identifiers.
let err_pre_authorization_not_supported = errors::new("acme: pre-authorization is not supported")
// errCADoesNotSupportProfiles indicates that [WithOrderIssuanceProfile] was
// included with a CA that does not advertise support for profiles in
// their directory.
let err_ca_does_not_support_profiles = errors::new("acme: certificate authority does not support profiles")
// errProfileNotInSetOfSupportedProfiles indicates that the profile
// specified with [WithOrderIssuanceProfile] is not one supported by the CA
let err_profile_not_in_set_of_supported_profiles = errors::new("acme: certificate authority does not advertise a profile with name")

// A Subproblem describes an ACME subproblem as reported in an Error.
export struct Subproblem {
    export type: string `json:"Type" xml:"Type,xdefault"`,
    export detail: string `json:"Detail" xml:"Detail,xdefault"`,
    export instance: string `json:"Instance" xml:"Instance,xdefault"`,
    export identifier: &AuthzID `json:"Identifier" xml:"Identifier,xdefault"`,
}

export function (sp: Subproblem).string() -> string {
    let mutable str = fmt::sprintf("%s: ", sp.type)
    if sp.identifier != nil {
        str += fmt::sprintf("[%s: %s] ", sp.identifier.type, sp.identifier.value)
    }
    str += sp.detail
    return str
}

// Error is an ACME error, defined in Problem Details for HTTP APIs doc
// http://tools.ietf.org/html/draft-ietf-appsawg-http-problem.
export struct ErrorValue {
    export status_code: integer `json:"StatusCode" xml:"StatusCode,xdefault"`,
    export problem_type: string `json:"ProblemType" xml:"ProblemType,xdefault"`,
    export detail: string `json:"Detail" xml:"Detail,xdefault"`,
    export instance: string `json:"Instance" xml:"Instance,xdefault"`,
    export header: http::Header `json:"Header" xml:"Header,xdefault"`,
    export subproblems: [Subproblem] `json:"Subproblems" xml:"Subproblems,xdefault"`,
}

export function (e: &ErrorValue).error() -> string {
    let sb: strings::Builder = strings::Builder {}
    fmt::fprintf(&sb, "%d %s: %s", e.status_code, e.problem_type, e.detail)
    if e.subproblems.length() > 0 {
        sb.write_string("; subproblems:")
        for sp in e.subproblems {
            fmt::fprintf(&sb, "\n\t%s", sp)
        }
    }
    return sb.string()
}

// AuthorizationError indicates that an authorization for an identifier
// did not succeed.
// It contains all errors from Challenge items of the failed Authorization.
export struct AuthorizationError {
    export uri: string `json:"URI" xml:"URI,xdefault"`,
    export identifier: string `json:"Identifier" xml:"Identifier,xdefault"`,
    export errors: [Error] `json:"Errors" xml:"Errors,xdefault"`,
}

export function (a: &AuthorizationError).error() -> string {
    let mutable e = ([string])::with_length(a.errors.length())
    for (i, err) in a.errors {
        e[i] = err.error()
    }
    if a.identifier != "" {
        return fmt::sprintf("acme: authorization error for %s: %s", a.identifier, strings::join(e, "; "))
    }
    return fmt::sprintf("acme: authorization error: %s", strings::join(e, "; "))
}

// OrderError is returned from Client's order related methods.
// It indicates the order is unusable and the clients should start over with
// AuthorizeOrder. A Problem description may be provided with details on
// what caused the order to become unusable.
//
// The clients can still fetch the order object from CA using GetOrder
// to inspect its state.
export struct OrderError {
    export order_url: string `json:"OrderURL" xml:"OrderURL,xdefault"`,
    export status: string `json:"Status" xml:"Status,xdefault"`,
    export problem: &ErrorValue `json:"Problem" xml:"Problem,xdefault"`,
}

export function (oe: &OrderError).error() -> string {
    let mutable str = fmt::sprintf("acme: order %s status: %s", oe.order_url, oe.status)
    if oe.problem != nil {
        str += fmt::sprintf("; problem: %s", oe.problem)
    }
    return str
}

// RateLimit reports whether err represents a rate limit error and
// any Retry-After duration returned by the server.
//
// See the following for more details on rate limiting:
// https://tools.ietf.org/html/draft-ietf-acme-acme-05#section-5.6
export function rate_limit(err: Error) -> (time::Duration, boolean) {
    let (e, ok) = try_as<&ErrorValue>(err)
    if not ok {
        return (0, false)
    }
    if not strings::has_suffix(strings::to_lower(e.problem_type), ":ratelimited") {
        return (0, false)
    }
    if e.header == nil {
        return (0, true)
    }
    return (retry_after(e.header.get("Retry-After")), true)
}

// Account is a user account. It is associated with a private key.
// Non-RFC 8555 fields are empty when interfacing with a compliant CA.
export struct Account {
    export uri: string `json:"URI" xml:"URI,xdefault"`,
    export contact: [string] `json:"Contact" xml:"Contact,xdefault"`,
    export status: string `json:"Status" xml:"Status,xdefault"`,
    export orders_url: string `json:"OrdersURL" xml:"OrdersURL,xdefault"`,
    export agreed_terms: string `json:"AgreedTerms" xml:"AgreedTerms,xdefault"`,
    export current_terms: string `json:"CurrentTerms" xml:"CurrentTerms,xdefault"`,
    export authz: string `json:"Authz" xml:"Authz,xdefault"`,
    export authorizations: string `json:"Authorizations" xml:"Authorizations,xdefault"`,
    export certificates: string `json:"Certificates" xml:"Certificates,xdefault"`,
    export external_account_binding: &ExternalAccountBinding `json:"ExternalAccountBinding" xml:"ExternalAccountBinding,xdefault"`,
}

// ExternalAccountBinding contains the data needed to form a request with
// an external account binding.
// See https://tools.ietf.org/html/rfc8555#section-7.3.4 for more details.
export struct ExternalAccountBinding {
    export kid: string `json:"KID" xml:"KID,xdefault"`,
    export key: [byte] `json:"Key" xml:"Key,xdefault"`,
}

export function (e: &ExternalAccountBinding).string() -> string {
    return fmt::sprintf("&{KID: %q, Key: redacted}", e.kid)
}

// Directory is ACME server discovery data.
// See https://tools.ietf.org/html/rfc8555#section-7.1.1 for more details.
export struct Directory {
    export nonce_url: string `json:"NonceURL" xml:"NonceURL,xdefault"`,
    export reg_url: string `json:"RegURL" xml:"RegURL,xdefault"`,
    export order_url: string `json:"OrderURL" xml:"OrderURL,xdefault"`,
    export authz_url: string `json:"AuthzURL" xml:"AuthzURL,xdefault"`,
    export cert_url: string `json:"CertURL" xml:"CertURL,xdefault"`,
    export revoke_url: string `json:"RevokeURL" xml:"RevokeURL,xdefault"`,
    export key_change_url: string `json:"KeyChangeURL" xml:"KeyChangeURL,xdefault"`,
    export terms: string `json:"Terms" xml:"Terms,xdefault"`,
    export website: string `json:"Website" xml:"Website,xdefault"`,
    export caa: [string] `json:"CAA" xml:"CAA,xdefault"`,
    export external_account_required: boolean `json:"ExternalAccountRequired" xml:"ExternalAccountRequired,xdefault"`,
    export profiles: {ProfileName: string} `json:"Profiles" xml:"Profiles,xdefault"`,
}

// Order represents a client's request for a certificate.
// It tracks the request flow progress through to issuance.
export struct Order {
    export uri: string `json:"URI" xml:"URI,xdefault"`,
    export status: string `json:"Status" xml:"Status,xdefault"`,
    export expires: time::Time `json:"Expires" xml:"Expires,xdefault"`,
    export identifiers: [AuthzID] `json:"Identifiers" xml:"Identifiers,xdefault"`,
    export not_before: time::Time `json:"NotBefore" xml:"NotBefore,xdefault"`,
    export not_after: time::Time `json:"NotAfter" xml:"NotAfter,xdefault"`,
    export authz_ur_ls: [string] `json:"AuthzURLs" xml:"AuthzURLs,xdefault"`,
    export finalize_url: string `json:"FinalizeURL" xml:"FinalizeURL,xdefault"`,
    export cert_url: string `json:"CertURL" xml:"CertURL,xdefault"`,
    export error: &ErrorValue `json:"Error" xml:"Error,xdefault"`,
    export profile: ProfileName `json:"Profile" xml:"Profile,xdefault"`,
}

// OrderOption allows customizing Client.AuthorizeOrder call.
export interface OrderOption {
    private function private_order_opt()
}

// WithOrderNotBefore sets order's NotBefore field.
export function with_order_not_before(t: time::Time) -> OrderOption {
    return (t as OrderNotBeforeOpt)
}

// WithOrderNotAfter sets order's NotAfter field.
export function with_order_not_after(t: time::Time) -> OrderOption {
    return (t as OrderNotAfterOpt)
}

// WithOrderIssuanceProfile sets the order's profile field. It should be used
// with a profile present in the CA's [Directory.Profiles]. Specifying
// the profile name here will add it to the order request. If specified when a
// CA doesn't advertise support for profiles, an error will be returned prior
// to sending the request. If a name is not in the directory, an error will be
// returned prior to sending the request.
// See also:
// * https://datatracker.ietf.org/doc/draft-ietf-acme-profiles/
export function with_order_issuance_profile(name: ProfileName) -> OrderOption {
    return (name as OrderProfileOpt)
}

type OrderNotBeforeOpt = time::Time

function (self_recv: OrderNotBeforeOpt).private_order_opt() {
}

type OrderNotAfterOpt = time::Time

function (self_recv: OrderNotAfterOpt).private_order_opt() {
}

type OrderProfileOpt = string

function (self_recv: OrderProfileOpt).private_order_opt() {
}

function (o: OrderProfileOpt).profile_name() -> ProfileName {
    return (o as ProfileName)
}

// Authorization encodes an authorization response.
export struct Authorization {
    export uri: string `json:"URI" xml:"URI,xdefault"`,
    export status: string `json:"Status" xml:"Status,xdefault"`,
    export identifier: AuthzID `json:"Identifier" xml:"Identifier,xdefault"`,
    export expires: time::Time `json:"Expires" xml:"Expires,xdefault"`,
    export wildcard: boolean `json:"Wildcard" xml:"Wildcard,xdefault"`,
    export challenges: [&Challenge] `json:"Challenges" xml:"Challenges,xdefault"`,
    export combinations: [[integer]] `json:"Combinations" xml:"Combinations,xdefault"`,
}

// AuthzID is an identifier that an account is authorized to represent.
export struct AuthzID {
    export type: string `json:"Type" xml:"Type,xdefault"`,
    export value: string `json:"Value" xml:"Value,xdefault"`,
}

// DomainIDs creates a slice of AuthzID with "dns" identifier type.
export function domain_i_ds(names: [string]...) -> [AuthzID] {
    let mutable a = ([AuthzID])::with_length(names.length())
    for (i, v) in names {
        a[i] = AuthzID { type: "dns", value: v }
    }
    return a
}

// IPIDs creates a slice of AuthzID with "ip" identifier type.
// Each element of addr is textual form of an address as defined
// in RFC 1123 Section 2.1 for IPv4 and in RFC 5952 Section 4 for IPv6.
export function ipi_ds(addr: [string]...) -> [AuthzID] {
    let mutable a = ([AuthzID])::with_length(addr.length())
    for (i, v) in addr {
        a[i] = AuthzID { type: "ip", value: v }
    }
    return a
}

// wireAuthzID is ACME JSON representation of authorization identifier objects.
struct WireAuthzID {
    export type: string `json:"type" xml:"Type,xdefault"`,
    export value: string `json:"value" xml:"Value,xdefault"`,
}

// wireAuthz is ACME JSON representation of Authorization objects.
struct WireAuthz {
    export identifier: WireAuthzID `json:"Identifier" xml:"Identifier,xdefault"`,
    export status: string `json:"Status" xml:"Status,xdefault"`,
    export expires: time::Time `json:"Expires" xml:"Expires,xdefault"`,
    export wildcard: boolean `json:"Wildcard" xml:"Wildcard,xdefault"`,
    export challenges: [WireChallenge] `json:"Challenges" xml:"Challenges,xdefault"`,
    export combinations: [[integer]] `json:"Combinations" xml:"Combinations,xdefault"`,
    export error: &WireError `json:"Error" xml:"Error,xdefault"`,
}

function (z: &WireAuthz).authorization(uri: string) -> &Authorization {
    let mutable a = &Authorization { uri: uri, status: z.status, identifier: AuthzID { type: z.identifier.type, value: z.identifier.value }, expires: z.expires, wildcard: z.wildcard, challenges: ([&Challenge])::with_length(z.challenges.length()), combinations: z.combinations }
    for (i, v) in z.challenges {
        a.challenges[i] = v.challenge()
    }
    return a
}

function (z: &WireAuthz).error_1(uri: string) -> &AuthorizationError {
    let mutable err = &AuthorizationError { uri: uri, identifier: z.identifier.value }
    if z.error != nil {
        err.errors = err.errors.appending(z.error.error_1(nil))
    }
    for raw in z.challenges {
        if raw.error != nil {
            err.errors = err.errors.appending(raw.error.error_1(nil))
        }
    }
    return err
}

// Challenge encodes a returned CA challenge.
// Its Error field may be non-nil if the challenge is part of an Authorization
// with StatusInvalid.
export struct Challenge {
    export type: string `json:"Type" xml:"Type,xdefault"`,
    export uri: string `json:"URI" xml:"URI,xdefault"`,
    export token: string `json:"Token" xml:"Token,xdefault"`,
    export status: string `json:"Status" xml:"Status,xdefault"`,
    export validated: time::Time `json:"Validated" xml:"Validated,xdefault"`,
    export error: Error `json:"Error" xml:"Error,xdefault"`,
    export payload: json::RawMessage `json:"Payload" xml:"Payload,xdefault"`,
}

// wireChallenge is ACME JSON challenge representation.
struct WireChallenge {
    export url: string `json:"url" xml:"URL,xdefault"`,
    export uri: string `json:"uri" xml:"URI,xdefault"`,
    export type: string `json:"Type" xml:"Type,xdefault"`,
    export token: string `json:"Token" xml:"Token,xdefault"`,
    export status: string `json:"Status" xml:"Status,xdefault"`,
    export validated: time::Time `json:"Validated" xml:"Validated,xdefault"`,
    export error: &WireError `json:"Error" xml:"Error,xdefault"`,
}

function (c: &WireChallenge).challenge() -> &Challenge {
    let mutable v = &Challenge { uri: c.url, type: c.type, token: c.token, status: c.status }
    if v.uri == "" {
        v.uri = c.uri
    }
    if v.status == "" {
        v.status = STATUS_PENDING
    }
    if c.error != nil {
        v.error = c.error.error_1(nil)
    }
    return v
}

// wireError is a subset of fields of the Problem Details object
// as described in https://tools.ietf.org/html/rfc7807#section-3.1.
struct WireError {
    export status: integer `json:"Status" xml:"Status,xdefault"`,
    export type: string `json:"Type" xml:"Type,xdefault"`,
    export detail: string `json:"Detail" xml:"Detail,xdefault"`,
    export instance: string `json:"Instance" xml:"Instance,xdefault"`,
    export subproblems: [Subproblem] `json:"Subproblems" xml:"Subproblems,xdefault"`,
}

function (e: &WireError).error_1(h: http::Header) -> &ErrorValue {
    let err = &ErrorValue { status_code: e.status, problem_type: e.type, detail: e.detail, instance: e.instance, header: h, subproblems: e.subproblems }
    return err
}

// CertOption is an optional argument type for the TLS ChallengeCert methods for
// customizing a temporary certificate for TLS-based challenges.
export interface CertOption {
    private function private_cert_opt()
}

// WithKey creates an option holding a private/public key pair.
// The private part signs a certificate, and the public part represents the signee.
export function with_key(key: crypto::Signer) -> CertOption {
    return &CertOptKey { key: key }
}

struct CertOptKey {
    key: crypto::Signer,
}

function (self_recv: &CertOptKey).private_cert_opt() {
}

// WithTemplate creates an option for specifying a certificate template.
// See x509.CreateCertificate for template usage details.
//
// In TLS ChallengeCert methods, the template is also used as parent,
// resulting in a self-signed certificate.
// The DNSNames or IPAddresses fields of t are always overwritten for tls-alpn challenge certs.
export function with_template(t: &x509::Certificate) -> CertOption {
    return (t as (&CertOptTemplate))
}

type CertOptTemplate = x509::Certificate

function (self_recv: &CertOptTemplate).private_cert_opt() {
}

export type ProfileName = string
