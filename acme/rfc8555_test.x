// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module acme

import bytes
import context
import crypto.hmac
import crypto.rand
import crypto.sha256
import crypto.x509
import crypto.x509.pkix
import encoding.base64
import encoding.json
import encoding.pem
import errors
import fmt
import io
import math.big
import net.http
import net.http.httptest
import reflect
import strings
import sync
import testing
import time

export function test_rfc_discover(t: &testing::T) {
    const NONCE = "https://example.com/acme/new-nonce"
    const REG = "https://example.com/acme/new-acct"
    const ORDER = "https://example.com/acme/new-order"
    const AUTHZ = "https://example.com/acme/new-authz"
    const REVOKE = "https://example.com/acme/revoke-cert"
    const KEYCHANGE = "https://example.com/acme/key-change"
    const META_TERMS = "https://example.com/acme/terms/2017-5-30"
    const META_WEBSITE = "https://www.example.com/"
    const META_CAA = "example.com"
    let ts = httptest::new_server((function(w: http::ResponseWriter, r: &http::Request) {
        w.header().set("Content-Type", "application/json")
        fmt::fprintf(w, "{\n\t\t\t\"newNonce\": %q,\n\t\t\t\"newAccount\": %q,\n\t\t\t\"newOrder\": %q,\n\t\t\t\"newAuthz\": %q,\n\t\t\t\"revokeCert\": %q,\n\t\t\t\"keyChange\": %q,\n\t\t\t\"meta\": {\n\t\t\t\t\"termsOfService\": %q,\n\t\t\t\t\"website\": %q,\n\t\t\t\t\"caaIdentities\": [%q],\n\t\t\t\t\"externalAccountRequired\": true\n\t\t\t}\n\t\t}", NONCE, REG, ORDER, AUTHZ, REVOKE, KEYCHANGE, META_TERMS, META_WEBSITE, META_CAA)
    } as http::HandlerFunc))
    defer ts.close()
    let c = &Client { directory_url_field: ts.url }
    let (dir, err) = c.discover(context::background())
    if err != nil {
        t.fatal(err)
    }
    if dir.nonce_url != NONCE {
        t.errorf("dir.NonceURL = %q; want %q", dir.nonce_url, NONCE)
    }
    if dir.reg_url != REG {
        t.errorf("dir.RegURL = %q; want %q", dir.reg_url, REG)
    }
    if dir.order_url != ORDER {
        t.errorf("dir.OrderURL = %q; want %q", dir.order_url, ORDER)
    }
    if dir.authz_url != AUTHZ {
        t.errorf("dir.AuthzURL = %q; want %q", dir.authz_url, AUTHZ)
    }
    if dir.revoke_url != REVOKE {
        t.errorf("dir.RevokeURL = %q; want %q", dir.revoke_url, REVOKE)
    }
    if dir.key_change_url != KEYCHANGE {
        t.errorf("dir.KeyChangeURL = %q; want %q", dir.key_change_url, KEYCHANGE)
    }
    if dir.terms != META_TERMS {
        t.errorf("dir.Terms = %q; want %q", dir.terms, META_TERMS)
    }
    if dir.website != META_WEBSITE {
        t.errorf("dir.Website = %q; want %q", dir.website, META_WEBSITE)
    }
    if (dir.caa.length() == 0) or (dir.caa[0] != META_CAA) {
        t.errorf("dir.CAA = %q; want [%q]", dir.caa, META_CAA)
    }
    if not dir.external_account_required {
        t.error("dir.Meta.ExternalAccountRequired is false")
    }
    if dir.profiles != nil {
        t.errorf("dir.Profiles is expected to be nil, got %+v", dir.profiles)
    }
}

export function test_discover_with_profiles(t: &testing::T) {
    const NONCE = "https://example.com/acme/new-nonce"
    const REG = "https://example.com/acme/new-acct"
    const ORDER = "https://example.com/acme/new-order"
    const AUTHZ = "https://example.com/acme/new-authz"
    const REVOKE = "https://example.com/acme/revoke-cert"
    const KEYCHANGE = "https://example.com/acme/key-change"
    const META_TERMS = "https://example.com/acme/terms/2017-5-30"
    const META_WEBSITE = "https://www.example.com/"
    const META_CAA = "example.com"
    let expected = ({ProfileName: string}) { "default": "Your favorite default profile", "tlsserver": "New and improved", "client": "For all your mutual TLS needs" }
    let (profiles_bytes, mutable err) = json::marshal(expected)
    if err != nil {
        t.fatalf("cannot marshal %+v: %+v", expected, err)
    }
    let ts = httptest::new_server((function(w: http::ResponseWriter, r: &http::Request) {
        w.header().set("Content-Type", "application/json")
        fmt::fprintf(w, "{\n\t\t\t\"newNonce\": %q,\n\t\t\t\"newAccount\": %q,\n\t\t\t\"newOrder\": %q,\n\t\t\t\"newAuthz\": %q,\n\t\t\t\"revokeCert\": %q,\n\t\t\t\"keyChange\": %q,\n\t\t\t\"meta\": {\n\t\t\t\t\"termsOfService\": %q,\n\t\t\t\t\"website\": %q,\n\t\t\t\t\"caaIdentities\": [%q],\n\t\t\t\t\"externalAccountRequired\": true,\n\t\t\t\t\"profiles\": %s\n\t\t\t}\n\t\t}", NONCE, REG, ORDER, AUTHZ, REVOKE, KEYCHANGE, META_TERMS, META_WEBSITE, META_CAA, profiles_bytes)
    } as http::HandlerFunc))
    defer ts.close()
    let c = &Client { directory_url_field: ts.url }
    let (dir, _tmp) = c.discover(context::background())
    err = _tmp
    if err != nil {
        t.fatal(err)
    }
    if not reflect::deep_equal(dir.profiles, expected) {
        t.errorf("got profiles = %+v; want %+v", dir.profiles, expected)
    }
}

export function test_rfc_pop_nonce(t: &testing::T) {
    let mutable count: integer = 0
    let ts = httptest::new_server((function(w: http::ResponseWriter, r: &http::Request) {
        if r.url.path != "/new-nonce" {
            t.errorf("r.URL.Path = %q; want /new-nonce", r.url.path)
        }
        if count > 0 {
            w.write_header(http::STATUS_TOO_MANY_REQUESTS)
            return
        }
        count += 1
        w.header().set("Replay-Nonce", "second")
    } as http::HandlerFunc))
    let cl = &Client { directory_url_field: ts.url, dir: &Directory { nonce_url: ts.url + "/new-nonce" } }
    cl.add_nonce(http::Header { "Replay-Nonce": ([string]) { "first" } })
    for (i, nonce) in ([string]) { "first", "second" } {
        let (v, err) = cl.pop_nonce(context::background(), "")
        if err != nil {
            t.errorf("%d: cl.popNonce: %v", i, err)
        }
        if v != nonce {
            t.errorf("%d: cl.popNonce = %q; want %q", i, v, nonce)
        }
    }
    {
        let (_, err_1) = cl.pop_nonce(context::background(), "")
        if err_1 == nil {
            t.error("last cl.popNonce returned nil error")
        }
    }
}

export function test_rfc_post_kid(t: &testing::T) {
    let mutable ts: &httptest::Server = nil
    ts = httptest::new_server((function(w: http::ResponseWriter, r: &http::Request) {
        when r.url.path is {
            "/new-nonce" => {
                w.header().set("Replay-Nonce", "nonce")
            }
            "/new-account" => {
                w.header().set("Location", "/account-1")
                w.write(("{\"status\":\"valid\"}" as [byte]))
            }
            "/post" => {
                let (b, _) = io::read_all(r.body)
                let (head, err) = decode_jws_head(bytes::new_reader(b))
                if err != nil {
                    t.errorf("decodeJWSHead: %v", err)
                    return
                }
                if head.kid != "/account-1" {
                    t.errorf("head.KID = %q; want /account-1", head.kid)
                }
                if head.jwk.length() != 0 {
                    t.errorf("head.JWK = %q; want zero map", head.jwk)
                }
                {
                    let v = ts.url + "/post"
                    if head.url != v {
                        t.errorf("head.URL = %q; want %q", head.url, v)
                    }
                }
                let payload: struct { export msg: string `json:"Msg" xml:"Msg,xdefault"` } = struct { export msg: string `json:"Msg" xml:"Msg,xdefault"` } {}
                decode_jws_request(t, &payload, bytes::new_reader(b))
                if payload.msg != "ping" {
                    t.errorf("payload.Msg = %q; want ping", payload.msg)
                }
                w.write(("pong" as [byte]))
            }
            _ => {
                t.errorf("unhandled %s %s", r.method, r.url)
                w.write_header(http::STATUS_BAD_REQUEST)
            }
        }
    } as http::HandlerFunc))
    defer ts.close()
    let ctx = context::background()
    let cl = &Client { key: test_key, directory_url_field: ts.url, dir: &Directory { nonce_url: ts.url + "/new-nonce", reg_url: ts.url + "/new-account", order_url: "/force-rfc-mode" } }
    let req = ("{\"msg\":\"ping\"}" as json::RawMessage)
    let (res, err_1) = cl.post(ctx, nil, ts.url + "/post", req, want_status(http::STATUS_OK))
    if err_1 != nil {
        t.fatal(err_1)
    }
    defer res.body.close()
    let (b_1, _) = io::read_all(res.body)
    if (b_1 as string) != "pong" {
        t.errorf("res.Body = %q; want pong", b_1)
    }
}

// acmeServer simulates a subset of RFC 8555 compliant CA.
//
// TODO: We also have x/crypto/acme/autocert/acmetest and startACMEServerStub in autocert_test.go.
// It feels like this acmeServer is a sweet spot between usefulness and added complexity.
// Also, acmetest and startACMEServerStub were both written for draft-02, no RFC support.
// The goal is to consolidate all into one ACME test server.
struct AcmeServer {
    ts: &httptest::Server,
    handler: {string: http::HandlerFunc},
    mu: sync::Mutex,
    nnonce: integer,
}

function new_acme_server() -> &AcmeServer {
    return &AcmeServer { handler: ({string: http::HandlerFunc})::new() }
}

function (mutable s: &AcmeServer).handle(path: string, f: (http::ResponseWriter, &http::Request) -> unit) {
    s.handler[path] = (f as http::HandlerFunc)
}

function (mutable s: &AcmeServer).start() {
    s.ts = httptest::new_server((function(w: http::ResponseWriter, r: &http::Request) {
        w.header().set("Content-Type", "application/json")
        if r.url.path == "/" {
            fmt::fprintf(w, "{\n\t\t\t\t\"newNonce\": %q,\n\t\t\t\t\"newAccount\": %q,\n\t\t\t\t\"newOrder\": %q,\n\t\t\t\t\"newAuthz\": %q,\n\t\t\t\t\"revokeCert\": %q,\n\t\t\t\t\"keyChange\": %q,\n\t\t\t\t\"meta\": {\"termsOfService\": %q}\n\t\t\t\t}", s.url("/acme/new-nonce"), s.url("/acme/new-account"), s.url("/acme/new-order"), s.url("/acme/new-authz"), s.url("/acme/revoke-cert"), s.url("/acme/key-change"), s.url("/terms"))
            return
        }
        if r.url.path == "/directory-with-profiles" {
            fmt::fprintf(w, "{\n\t\t\t\t\"newNonce\": %q,\n\t\t\t\t\"newAccount\": %q,\n\t\t\t\t\"newOrder\": %q,\n\t\t\t\t\"newAuthz\": %q,\n\t\t\t\t\"revokeCert\": %q,\n\t\t\t\t\"keyChange\": %q,\n                \"meta\": {\"termsOfService\": %q, \"profiles\": {\"default\": \"Default\", \"server\": \"Server\", \"client\": \"Client\"}}\n\t\t\t\t}", s.url("/acme/new-nonce"), s.url("/acme/new-account"), s.url("/acme/new-order"), s.url("/acme/new-authz"), s.url("/acme/revoke-cert"), s.url("/acme/key-change"), s.url("/terms"))
            return
        }
        w.header().set("Replay-Nonce", s.nonce())
        if r.url.path == "/acme/new-nonce" {
            return
        }
        let h = s.handler[r.url.path]
        if h == nil {
            w.write_header(http::STATUS_BAD_REQUEST)
            fmt::fprintf(w, "Unhandled %s", r.url.path)
            return
        }
        h.serve_http(w, r)
    } as http::HandlerFunc))
}

function (s: &AcmeServer).close() {
    s.ts.close()
}

function (s: &AcmeServer).url(path: string) -> string {
    return s.ts.url + path
}

function (mutable s: &AcmeServer).nonce() -> string {
    s.mu.lock()
    defer s.mu.unlock()
    s.nnonce += 1
    return fmt::sprintf("nonce%d", s.nnonce)
}

function (s: &AcmeServer).error_1(w: http::ResponseWriter, e: &WireError) {
    w.write_header(e.status)
    json::new_encoder(w).encode(e)
}

export function test_rfc_register(t: &testing::T) {
    const EMAIL = "mailto:user@example.org"
    let s = new_acme_server()
    s.handle("/acme/new-account", function(w: http::ResponseWriter, r: &http::Request) {
        w.header().set("Location", s.url("/accounts/1"))
        w.write_header(http::STATUS_CREATED)
        fmt::fprintf(w, "{\n\t\t\t\"status\": \"valid\",\n\t\t\t\"contact\": [%q],\n\t\t\t\"orders\": %q\n\t\t}", EMAIL, s.url("/accounts/1/orders"))
        let (b, _) = io::read_all(r.body)
        let (head, err) = decode_jws_head(bytes::new_reader(b))
        if err != nil {
            t.errorf("decodeJWSHead: %v", err)
            return
        }
        if head.jwk.length() == 0 {
            t.error("head.JWK is empty")
        }
        let req: struct { export contact: [string] `json:"Contact" xml:"Contact,xdefault"` } = struct { export contact: [string] `json:"Contact" xml:"Contact,xdefault"` } {}
        decode_jws_request(t, &req, bytes::new_reader(b))
        if (req.contact.length() != 1) or (req.contact[0] != EMAIL) {
            t.errorf("req.Contact = %q; want [%q]", req.contact, EMAIL)
        }
    })
    s.start()
    defer s.close()
    let ctx = context::background()
    let cl = &Client { key: test_key_ec, directory_url_field: s.url("/") }
    let mutable did_prompt: boolean = false
    let a = &Account { contact: ([string]) { EMAIL } }
    let (acct, err_1) = cl.register(ctx, a, function(tos: string) -> boolean {
        did_prompt = true
        let terms = s.url("/terms")
        if tos != terms {
            t.errorf("tos = %q; want %q", tos, terms)
        }
        return true
    })
    if err_1 != nil {
        t.fatal(err_1)
    }
    let ok_account = &Account { uri: s.url("/accounts/1"), status: STATUS_VALID, contact: ([string]) { EMAIL }, orders_url: s.url("/accounts/1/orders") }
    if not reflect::deep_equal(acct, ok_account) {
        t.errorf("acct = %+v; want %+v", acct, ok_account)
    }
    if not did_prompt {
        t.error("tos prompt wasn't called")
    }
    {
        let v = cl.account_kid(ctx)
        if v != (ok_account.uri as KeyID) {
            t.errorf("account kid = %q; want %q", v, ok_account.uri)
        }
    }
}

export function test_rfc_register_external_account_binding(t: &testing::T) {
    let eab = &ExternalAccountBinding { kid: "kid-1", key: ("secret" as [byte]) }
    struct Protected {
        export algorithm: string `json:"alg" xml:"Algorithm,xdefault"`,
        export kid: string `json:"kid" xml:"KID,xdefault"`,
        export url: string `json:"url" xml:"URL,xdefault"`,
    }
    const EMAIL = "mailto:user@example.org"
    let s = new_acme_server()
    s.handle("/acme/new-account", function(w: http::ResponseWriter, r: &http::Request) {
        w.header().set("Location", s.url("/accounts/1"))
        if r.method != "POST" {
            t.errorf("r.Method = %q; want POST", r.method)
        }
        let j: struct { export protected: string `json:"Protected" xml:"Protected,xdefault"`, export contact: [string] `json:"Contact" xml:"Contact,xdefault"`, export terms_of_service_agreed: boolean `json:"TermsOfServiceAgreed" xml:"TermsOfServiceAgreed,xdefault"`, export externalaccount_binding: struct { export protected: string `json:"Protected" xml:"Protected,xdefault"`, export payload: string `json:"Payload" xml:"Payload,xdefault"`, export signature: string `json:"Signature" xml:"Signature,xdefault"` } `json:"ExternalaccountBinding" xml:"ExternalaccountBinding,xdefault"` } = struct { export protected: string `json:"Protected" xml:"Protected,xdefault"`, export contact: [string] `json:"Contact" xml:"Contact,xdefault"`, export terms_of_service_agreed: boolean `json:"TermsOfServiceAgreed" xml:"TermsOfServiceAgreed,xdefault"`, export externalaccount_binding: struct { export protected: string `json:"Protected" xml:"Protected,xdefault"`, export payload: string `json:"Payload" xml:"Payload,xdefault"`, export signature: string `json:"Signature" xml:"Signature,xdefault"` } `json:"ExternalaccountBinding" xml:"ExternalaccountBinding,xdefault"` } {}
        decode_jws_request(t, &j, r.body)
        let (prot_data, mutable err) = base64::raw_url_encoding.decode_string(j.externalaccount_binding.protected)
        if err != nil {
            t.fatal(err)
        }
        let prot: Protected = Protected {}
        err = json::unmarshal(prot_data, &prot)
        if err != nil {
            t.fatal(err)
        }
        if not reflect::deep_equal(j.contact, ([string]) { EMAIL }) {
            t.errorf("j.Contact = %v; want %v", j.contact, ([string]) { EMAIL })
        }
        if not j.terms_of_service_agreed {
            t.error("j.TermsOfServiceAgreed = false; want true")
        }
        if prot.kid != eab.kid {
            t.errorf("j.ExternalAccountBinding.KID = %s; want %s", prot.kid, eab.kid)
        }
        if prot.algorithm != "HS256" {
            t.errorf("j.ExternalAccountBinding.Alg = %s; want %s", prot.algorithm, "HS256")
        }
        let url = fmt::sprintf("http://%s/acme/new-account", r.host)
        if prot.url != url {
            t.errorf("j.ExternalAccountBinding.URL = %s; want %s", prot.url, url)
        }
        let (jwk, _tmp) = jwk_encode(test_key_ec.public())
        err = _tmp
        if err != nil {
            t.fatal(err)
        }
        let (decoded_payload, _tmp_1) = base64::raw_url_encoding.decode_string(j.externalaccount_binding.payload)
        err = _tmp_1
        if err != nil {
            t.fatal(err)
        }
        if jwk != (decoded_payload as string) {
            t.errorf("j.ExternalAccountBinding.Payload = %s; want %s", decoded_payload, jwk)
        }
        let hmac_1 = hmac::new(sha256::new, ("secret" as [byte]))
        (_, err) = hmac_1.write(((j.externalaccount_binding.protected + "." + j.externalaccount_binding.payload) as [byte]))
        if err != nil {
            t.fatal(err)
        }
        let mac = hmac_1.sum(nil)
        let encoded_mac = base64::raw_url_encoding.encode_to_string(mac)
        if not bytes::equal((encoded_mac as [byte]), (j.externalaccount_binding.signature as [byte])) {
            t.errorf("j.ExternalAccountBinding.Signature = %v; want %v", (j.externalaccount_binding.signature as [byte]), encoded_mac)
        }
        w.header().set("Location", s.url("/accounts/1"))
        w.write_header(http::STATUS_CREATED)
        let (b, _) = json::marshal(([string]) { EMAIL })
        fmt::fprintf(w, "{\"status\":\"valid\",\"orders\":\"%s\",\"contact\":%s}", s.url("/accounts/1/orders"), b)
    })
    s.start()
    defer s.close()
    let ctx = context::background()
    let cl = &Client { key: test_key_ec, directory_url_field: s.url("/") }
    let mutable did_prompt: boolean = false
    let a = &Account { contact: ([string]) { EMAIL }, external_account_binding: eab }
    let (acct, mutable err_1) = cl.register(ctx, a, function(tos: string) -> boolean {
        did_prompt = true
        let terms = s.url("/terms")
        if tos != terms {
            t.errorf("tos = %q; want %q", tos, terms)
        }
        return true
    })
    if err_1 != nil {
        t.fatal(err_1)
    }
    let ok_account = &Account { uri: s.url("/accounts/1"), status: STATUS_VALID, contact: ([string]) { EMAIL }, orders_url: s.url("/accounts/1/orders") }
    if not reflect::deep_equal(acct, ok_account) {
        t.errorf("acct = %+v; want %+v", acct, ok_account)
    }
    if not did_prompt {
        t.error("tos prompt wasn't called")
    }
    {
        let v = cl.account_kid(ctx)
        if v != (ok_account.uri as KeyID) {
            t.errorf("account kid = %q; want %q", v, ok_account.uri)
        }
    }
}

export function test_rfc_register_existing(t: &testing::T) {
    let s = new_acme_server()
    s.handle("/acme/new-account", function(w: http::ResponseWriter, r: &http::Request) {
        w.header().set("Location", s.url("/accounts/1"))
        w.write_header(http::STATUS_OK)
        w.write(("{\"status\": \"valid\"}" as [byte]))
    })
    s.start()
    defer s.close()
    let cl = &Client { key: test_key_ec, directory_url_field: s.url("/") }
    let (_, err) = cl.register(context::background(), &Account {}, accept_tos)
    if err != err_account_already_exists {
        t.errorf("err = %v; want %v", err, err_account_already_exists)
    }
    let kid = (s.url("/accounts/1") as KeyID)
    {
        let v = cl.account_kid(context::background())
        if v != kid {
            t.errorf("account kid = %q; want %q", v, kid)
        }
    }
}

export function test_rfc_update_reg(t: &testing::T) {
    const EMAIL = "mailto:user@example.org"
    let s = new_acme_server()
    s.handle("/acme/new-account", function(w: http::ResponseWriter, r: &http::Request) {
        w.header().set("Location", s.url("/accounts/1"))
        w.write_header(http::STATUS_OK)
        w.write(("{\"status\": \"valid\"}" as [byte]))
    })
    let mutable did_update: boolean = false
    s.handle("/accounts/1", function(w_1: http::ResponseWriter, r_1: &http::Request) {
        did_update = true
        w_1.header().set("Location", s.url("/accounts/1"))
        w_1.write_header(http::STATUS_OK)
        w_1.write(("{\"status\": \"valid\"}" as [byte]))
        let (b, _) = io::read_all(r_1.body)
        let (head, err) = decode_jws_head(bytes::new_reader(b))
        if err != nil {
            t.errorf("decodeJWSHead: %v", err)
            return
        }
        if head.jwk.length() != 0 {
            t.error("head.JWK is non-zero")
        }
        let kid = s.url("/accounts/1")
        if head.kid != kid {
            t.errorf("head.KID = %q; want %q", head.kid, kid)
        }
        let req: struct { export contact: [string] `json:"Contact" xml:"Contact,xdefault"` } = struct { export contact: [string] `json:"Contact" xml:"Contact,xdefault"` } {}
        decode_jws_request(t, &req, bytes::new_reader(b))
        if (req.contact.length() != 1) or (req.contact[0] != EMAIL) {
            t.errorf("req.Contact = %q; want [%q]", req.contact, EMAIL)
        }
    })
    s.start()
    defer s.close()
    let cl = &Client { key: test_key_ec, directory_url_field: s.url("/") }
    let (_, err_1) = cl.update_reg(context::background(), &Account { contact: ([string]) { EMAIL } })
    if err_1 != nil {
        t.error(err_1)
    }
    if not did_update {
        t.error("UpdateReg didn't update the account")
    }
}

export function test_rfc_get_reg(t: &testing::T) {
    let s = new_acme_server()
    s.handle("/acme/new-account", function(w: http::ResponseWriter, r: &http::Request) {
        w.header().set("Location", s.url("/accounts/1"))
        w.write_header(http::STATUS_OK)
        w.write(("{\"status\": \"valid\"}" as [byte]))
        let (head, err) = decode_jws_head(r.body)
        if err != nil {
            t.errorf("decodeJWSHead: %v", err)
            return
        }
        if head.jwk.length() == 0 {
            t.error("head.JWK is empty")
        }
    })
    s.start()
    defer s.close()
    let cl = &Client { key: test_key_ec, directory_url_field: s.url("/") }
    let (acct, err_1) = cl.get_reg(context::background(), "")
    if err_1 != nil {
        t.fatal(err_1)
    }
    let ok_account = &Account { uri: s.url("/accounts/1"), status: STATUS_VALID }
    if not reflect::deep_equal(acct, ok_account) {
        t.errorf("acct = %+v; want %+v", acct, ok_account)
    }
}

export function test_rfc_get_reg_no_account(t: &testing::T) {
    let s = new_acme_server()
    s.handle("/acme/new-account", function(w: http::ResponseWriter, r: &http::Request) {
        s.error_1(w, &WireError { status: http::STATUS_BAD_REQUEST, type: "urn:ietf:params:acme:error:accountDoesNotExist" })
    })
    s.start()
    defer s.close()
    let cl = &Client { key: test_key_ec, directory_url_field: s.url("/") }
    {
        let (_, err) = cl.get_reg(context::background(), "")
        if err != err_no_account {
            t.errorf("err = %v; want %v", err, err_no_account)
        }
    }
}

export function test_rfc_get_reg_other_error(t: &testing::T) {
    let s = new_acme_server()
    s.handle("/acme/new-account", function(w: http::ResponseWriter, r: &http::Request) {
        w.write_header(http::STATUS_BAD_REQUEST)
    })
    s.start()
    defer s.close()
    let cl = &Client { key: test_key_ec, directory_url_field: s.url("/") }
    {
        let (_, err) = cl.get_reg(context::background(), "")
        if (err == nil) or (err == err_no_account) {
            t.errorf("GetReg: %v; want any other non-nil err", err)
        }
    }
}

export function test_rfc_account_key_rollover(t: &testing::T) {
    let s = new_acme_server()
    s.handle("/acme/new-account", function(w: http::ResponseWriter, r: &http::Request) {
        w.header().set("Location", s.url("/accounts/1"))
        w.write_header(http::STATUS_OK)
        w.write(("{\"status\": \"valid\"}" as [byte]))
    })
    s.handle("/acme/key-change", function(w_1: http::ResponseWriter, r_1: &http::Request) {
        w_1.write_header(http::STATUS_OK)
    })
    s.start()
    defer s.close()
    let cl = &Client { key: test_key_ec, directory_url_field: s.url("/") }
    {
        let err = cl.account_key_rollover(context::background(), test_key_ec384)
        if err != nil {
            t.errorf("AccountKeyRollover: %v, wanted no error", err)
        } else if cl.key != test_key_ec384 {
            t.error("AccountKeyRollover did not rotate the client key")
        }
    }
}

export function test_rfc_deactivate_reg(t: &testing::T) {
    const EMAIL = "mailto:user@example.org"
    let mutable cur_status = STATUS_VALID
    struct Account_1 {
        export status: string `json:"status" xml:"Status,xdefault"`,
        export contact: [string] `json:"contact" xml:"Contact,xdefault"`,
        export accept_tos: boolean `json:"termsOfServiceAgreed" xml:"AcceptTOS,xdefault"`,
        export orders: string `json:"orders" xml:"Orders,xdefault"`,
    }
    let s = new_acme_server()
    s.handle("/acme/new-account", function(w: http::ResponseWriter, r: &http::Request) {
        w.header().set("Location", s.url("/accounts/1"))
        w.write_header(http::STATUS_OK)
        json::new_encoder(w).encode(Account_1 { status: cur_status, contact: ([string]) { EMAIL }, accept_tos: true, orders: s.url("/accounts/1/orders") })
        let (b, _) = io::read_all(r.body)
        let (head, err) = decode_jws_head(bytes::new_reader(b))
        if err != nil {
            t.errorf("decodeJWSHead: %v", err)
            return
        }
        if head.jwk.length() == 0 {
            t.error("head.JWK is empty")
        }
        let req: struct { export status: string `json:"status" xml:"Status,xdefault"`, export contact: [string] `json:"contact" xml:"Contact,xdefault"`, export accept_tos: boolean `json:"termsOfServiceAgreed" xml:"AcceptTOS,xdefault"`, export only_existing: boolean `json:"onlyReturnExisting" xml:"OnlyExisting,xdefault"` } = struct { export status: string `json:"status" xml:"Status,xdefault"`, export contact: [string] `json:"contact" xml:"Contact,xdefault"`, export accept_tos: boolean `json:"termsOfServiceAgreed" xml:"AcceptTOS,xdefault"`, export only_existing: boolean `json:"onlyReturnExisting" xml:"OnlyExisting,xdefault"` } {}
        decode_jws_request(t, &req, bytes::new_reader(b))
        if not req.only_existing {
            t.errorf("req.OnlyReturnExisting = %t; want = %t", req.only_existing, true)
        }
    })
    s.handle("/accounts/1", function(w_1: http::ResponseWriter, r_1: &http::Request) {
        if cur_status == STATUS_VALID {
            cur_status = STATUS_DEACTIVATED
            w_1.write_header(http::STATUS_OK)
        } else {
            s.error_1(w_1, &WireError { status: http::STATUS_UNAUTHORIZED, type: "urn:ietf:params:acme:error:unauthorized" })
        }
        let req_1: Account_1 = Account_1 {}
        let (b_1, _) = io::read_all(r_1.body)
        let (head_1, err_1) = decode_jws_head(bytes::new_reader(b_1))
        if err_1 != nil {
            t.errorf("decodeJWSHead: %v", err_1)
            return
        }
        if head_1.jwk.length() != 0 {
            t.error("head.JWK is not empty")
        }
        if not strings::has_suffix(head_1.kid, "/accounts/1") {
            t.errorf("head.KID = %q; want suffix /accounts/1", head_1.kid)
        }
        decode_jws_request(t, &req_1, bytes::new_reader(b_1))
        if req_1.status != STATUS_DEACTIVATED {
            t.errorf("req.Status = %q; want = %q", req_1.status, STATUS_DEACTIVATED)
        }
    })
    s.start()
    defer s.close()
    let cl = &Client { key: test_key_ec, directory_url_field: s.url("/") }
    {
        let err_2 = cl.deactivate_reg(context::background())
        if err_2 != nil {
            t.errorf("DeactivateReg: %v, wanted no error", err_2)
        }
    }
    {
        let err_3 = cl.deactivate_reg(context::background())
        if err_3 == nil {
            t.errorf("DeactivateReg: %v, wanted error for unauthorized", err_3)
        }
    }
}

export function test_rf_deactivate_reg_no_account(t: &testing::T) {
    let s = new_acme_server()
    s.handle("/acme/new-account", function(w: http::ResponseWriter, r: &http::Request) {
        s.error_1(w, &WireError { status: http::STATUS_BAD_REQUEST, type: "urn:ietf:params:acme:error:accountDoesNotExist" })
    })
    s.start()
    defer s.close()
    let cl = &Client { key: test_key_ec, directory_url_field: s.url("/") }
    {
        let err = cl.deactivate_reg(context::background())
        if not errors::is(err, err_no_account) {
            t.errorf("DeactivateReg: %v, wanted ErrNoAccount", err)
        }
    }
}

export function test_rfc_authorize_order(t: &testing::T) {
    let s = new_acme_server()
    s.handle("/acme/new-account", function(w: http::ResponseWriter, r: &http::Request) {
        w.header().set("Location", s.url("/accounts/1"))
        w.write_header(http::STATUS_OK)
        w.write(("{\"status\": \"valid\"}" as [byte]))
    })
    s.handle("/acme/new-order", function(w_1: http::ResponseWriter, r_1: &http::Request) {
        w_1.header().set("Location", s.url("/orders/1"))
        w_1.write_header(http::STATUS_CREATED)
        fmt::fprintf(w_1, "{\n\t\t\t\"status\": \"pending\",\n\t\t\t\"expires\": \"2019-09-01T00:00:00Z\",\n\t\t\t\"notBefore\": \"2019-08-31T00:00:00Z\",\n\t\t\t\"notAfter\": \"2019-09-02T00:00:00Z\",\n\t\t\t\"identifiers\": [{\"type\":\"dns\", \"value\":\"example.org\"}],\n\t\t\t\"authorizations\": [%q]\n\t\t}", s.url("/authz/1"))
    })
    s.start()
    defer s.close()
    let cl = &Client { key: test_key_ec, directory_url_field: s.url("/") }
    let (o, err) = cl.authorize_order(context::background(), domain_i_ds("example.org"), with_order_not_before(time::date(2019, 8, 31, 0, 0, 0, 0, time::utc)), with_order_not_after(time::date(2019, 9, 2, 0, 0, 0, 0, time::utc)))
    if err != nil {
        t.fatal(err)
    }
    let ok_order = &Order { uri: s.url("/orders/1"), status: STATUS_PENDING, expires: time::date(2019, 9, 1, 0, 0, 0, 0, time::utc), not_before: time::date(2019, 8, 31, 0, 0, 0, 0, time::utc), not_after: time::date(2019, 9, 2, 0, 0, 0, 0, time::utc), identifiers: ([AuthzID]) { AuthzID { type: "dns", value: "example.org" } }, authz_ur_ls: ([string]) { s.url("/authz/1") } }
    if not reflect::deep_equal(o, ok_order) {
        t.errorf("AuthorizeOrder = %+v; want %+v", o, ok_order)
    }
}

export function test_rfc_authorize_order_with_order_issuance_profile(t: &testing::T) {
    let s = new_acme_server()
    s.handle("/acme/new-account", function(w: http::ResponseWriter, r: &http::Request) {
        w.header().set("Location", s.url("/accounts/1"))
        w.write_header(http::STATUS_OK)
        w.write(("{\"status\": \"valid\"}" as [byte]))
    })
    s.handle("/acme/new-order", function(w_1: http::ResponseWriter, r_1: &http::Request) {
        let req: struct { export profile: string `json:"profile" xml:"Profile,xdefault"` } = struct { export profile: string `json:"profile" xml:"Profile,xdefault"` } {}
        decode_jws_request(t, &req, r_1.body)
        if req.profile == "" {
            w_1.write_header(http::STATUS_BAD_REQUEST)
            let returned_err = WireError { status: http::STATUS_BAD_REQUEST, type: "test:missing-issuance-profile", detail: "expected an order issuance profile but received none", instance: "", subproblems: ([Subproblem])::with_length(0) }
            let (bs, _) = json::marshal(&returned_err)
            w_1.write(bs)
            t.errorf("got profile = %q; want %q", req.profile, "server")
        }
        w_1.header().set("Location", s.url("/orders/1"))
        w_1.write_header(http::STATUS_CREATED)
        fmt::fprintf(w_1, "{\n\t\t\t\"status\": \"pending\",\n\t\t\t\"expires\": \"2019-09-01T00:00:00Z\",\n\t\t\t\"notBefore\": \"2019-08-31T00:00:00Z\",\n\t\t\t\"notAfter\": \"2019-09-02T00:00:00Z\",\n\t\t\t\"identifiers\": [{\"type\":\"dns\", \"value\":\"example.org\"}],\n\t\t\t\"authorizations\": [%q],\n\t\t\t\"profile\": %q\n\t\t}", s.url("/authz/1"), req.profile)
    })
    s.start()
    defer s.close()
    let cl = &Client { key: test_key_ec, directory_url_field: s.url("/directory-with-profiles") }
    let (o, err) = cl.authorize_order(context::background(), domain_i_ds("example.org"), with_order_not_before(time::date(2019, 8, 31, 0, 0, 0, 0, time::utc)), with_order_not_after(time::date(2019, 9, 2, 0, 0, 0, 0, time::utc)), with_order_issuance_profile("server"))
    if err != nil {
        t.fatalf("unexpected error: %+v", err)
    }
    let ok_order = &Order { uri: s.url("/orders/1"), status: STATUS_PENDING, expires: time::date(2019, 9, 1, 0, 0, 0, 0, time::utc), not_before: time::date(2019, 8, 31, 0, 0, 0, 0, time::utc), not_after: time::date(2019, 9, 2, 0, 0, 0, 0, time::utc), identifiers: ([AuthzID]) { AuthzID { type: "dns", value: "example.org" } }, authz_ur_ls: ([string]) { s.url("/authz/1") }, profile: ("server" as ProfileName) }
    if not reflect::deep_equal(o, ok_order) {
        t.errorf("AuthorizeOrder = %+v; want %+v", o, ok_order)
    }
}

export function test_rfc_get_order(t: &testing::T) {
    let s = new_acme_server()
    s.handle("/acme/new-account", function(w: http::ResponseWriter, r: &http::Request) {
        w.header().set("Location", s.url("/accounts/1"))
        w.write_header(http::STATUS_OK)
        w.write(("{\"status\": \"valid\"}" as [byte]))
    })
    s.handle("/orders/1", function(w_1: http::ResponseWriter, r_1: &http::Request) {
        w_1.header().set("Location", s.url("/orders/1"))
        w_1.write_header(http::STATUS_OK)
        w_1.write(("{\n\t\t\t\"status\": \"invalid\",\n\t\t\t\"expires\": \"2019-09-01T00:00:00Z\",\n\t\t\t\"notBefore\": \"2019-08-31T00:00:00Z\",\n\t\t\t\"notAfter\": \"2019-09-02T00:00:00Z\",\n\t\t\t\"identifiers\": [{\"type\":\"dns\", \"value\":\"example.org\"}],\n\t\t\t\"authorizations\": [\"/authz/1\"],\n\t\t\t\"finalize\": \"/orders/1/fin\",\n\t\t\t\"certificate\": \"/orders/1/cert\",\n\t\t\t\"error\": {\"type\": \"badRequest\"}\n\t\t}" as [byte]))
    })
    s.start()
    defer s.close()
    let cl = &Client { key: test_key_ec, directory_url_field: s.url("/") }
    let (o, err) = cl.get_order(context::background(), s.url("/orders/1"))
    if err != nil {
        t.fatal(err)
    }
    let ok_order = &Order { uri: s.url("/orders/1"), status: STATUS_INVALID, expires: time::date(2019, 9, 1, 0, 0, 0, 0, time::utc), not_before: time::date(2019, 8, 31, 0, 0, 0, 0, time::utc), not_after: time::date(2019, 9, 2, 0, 0, 0, 0, time::utc), identifiers: ([AuthzID]) { AuthzID { type: "dns", value: "example.org" } }, authz_ur_ls: ([string]) { "/authz/1" }, finalize_url: "/orders/1/fin", cert_url: "/orders/1/cert", error: &ErrorValue { problem_type: "badRequest" } }
    if not reflect::deep_equal(o, ok_order) {
        t.errorf("GetOrder = %+v\nwant %+v", o, ok_order)
    }
}

export function test_rfc_wait_order(t: &testing::T) {
    for st in ([string]) { STATUS_READY, STATUS_VALID } {
        t.run(st, function(t_1: &testing::T) {
            test_wait_order_status(t_1, st)
        })
    }
}

function test_wait_order_status(t: &testing::T, ok_status: string) {
    let mutable s = new_acme_server()
    s.handle("/acme/new-account", function(w: http::ResponseWriter, r: &http::Request) {
        w.header().set("Location", s.url("/accounts/1"))
        w.write_header(http::STATUS_OK)
        w.write(("{\"status\": \"valid\"}" as [byte]))
    })
    let mutable count: integer = 0
    s.handle("/orders/1", function(w_1: http::ResponseWriter, r_1: &http::Request) {
        w_1.header().set("Location", s.url("/orders/1"))
        w_1.write_header(http::STATUS_OK)
        let mutable s_1 = STATUS_PENDING
        if count > 0 {
            s_1 = ok_status
        }
        fmt::fprintf(w_1, "{\"status\": %q}", s_1)
        count += 1
    })
    s.start()
    defer s.close()
    let cl = &Client { key: test_key_ec, directory_url_field: s.url("/") }
    let (order, err) = cl.wait_order(context::background(), s.url("/orders/1"))
    if err != nil {
        t.fatalf("WaitOrder: %v", err)
    }
    if order.status != ok_status {
        t.errorf("order.Status = %q; want %q", order.status, ok_status)
    }
}

export function test_rfc_wait_order_error(t: &testing::T) {
    let s = new_acme_server()
    s.handle("/acme/new-account", function(w: http::ResponseWriter, r: &http::Request) {
        w.header().set("Location", s.url("/accounts/1"))
        w.write_header(http::STATUS_OK)
        w.write(("{\"status\": \"valid\"}" as [byte]))
    })
    let mutable count: integer = 0
    s.handle("/orders/1", function(w_1: http::ResponseWriter, r_1: &http::Request) {
        w_1.header().set("Location", s.url("/orders/1"))
        w_1.write_header(http::STATUS_OK)
        if count > 0 {
            let error_data = "{\n\t\t\t\t\"type\": \"urn:ietf:params:acme:error:userActionRequired\",\n\t\t\t\t\"detail\": \"Terms of service have changed\",\n\t\t\t\t\"instance\": \"https://example.com/acme/agreement/?token=W8Ih3PswD-8\"\n\t\t\t}"
            fmt::fprintf(w_1, "{\"status\": %q, \"error\": %s}", STATUS_INVALID, error_data)
        } else {
            fmt::fprintf(w_1, "{\"status\": %q}", STATUS_PENDING)
        }
        count += 1
    })
    s.start()
    defer s.close()
    let cl = &Client { key: test_key_ec, directory_url_field: s.url("/") }
    let (_, err) = cl.wait_order(context::background(), s.url("/orders/1"))
    if err == nil {
        t.fatal("WaitOrder returned nil error")
    }
    let (e, ok) = try_as<&OrderError>(err)
    if not ok {
        t.fatalf("err = %v (%T); want OrderError", err, err)
    }
    if e.order_url != s.url("/orders/1") {
        t.errorf("e.OrderURL = %q; want %q", e.order_url, s.url("/orders/1"))
    }
    if e.status != STATUS_INVALID {
        t.errorf("e.Status = %q; want %q", e.status, STATUS_INVALID)
    }
    if e.problem == nil {
        t.errorf("e.Problem = nil")
    }
    let expected_prob_type = "urn:ietf:params:acme:error:userActionRequired"
    if e.problem.problem_type != expected_prob_type {
        t.errorf("e.Problem.ProblemType = %q; want %q", e.problem.problem_type, expected_prob_type)
    }
}

export function test_rfc_create_order_cert(t: &testing::T) {
    let q = &x509::CertificateRequest { subject: pkix::Name { common_name: "example.org" } }
    let (csr, mutable err) = x509::create_certificate_request(rand::reader, q, test_key_ec)
    if err != nil {
        t.fatal(err)
    }
    let tmpl = &x509::Certificate { serial_number: big::new_int(1) }
    let (leaf, _tmp) = x509::create_certificate(rand::reader, tmpl, tmpl, &test_key_ec.public_key, test_key_ec)
    err = _tmp
    if err != nil {
        t.fatal(err)
    }
    let s = new_acme_server()
    s.handle("/acme/new-account", function(w: http::ResponseWriter, r: &http::Request) {
        w.header().set("Location", s.url("/accounts/1"))
        w.write(("{\"status\": \"valid\"}" as [byte]))
    })
    let mutable count: integer = 0
    s.handle("/pleaseissue", function(w_1: http::ResponseWriter, r_1: &http::Request) {
        w_1.header().set("Location", s.url("/pleaseissue"))
        let mutable st = STATUS_PROCESSING
        if count > 0 {
            st = STATUS_VALID
        }
        fmt::fprintf(w_1, "{\"status\":%q, \"certificate\":%q}", st, s.url("/crt"))
        count += 1
    })
    s.handle("/crt", function(w_2: http::ResponseWriter, r_2: &http::Request) {
        w_2.header().set("Content-Type", "application/pem-certificate-chain")
        pem::encode(w_2, &pem::Block { type: "CERTIFICATE", bytes: leaf })
    })
    s.start()
    defer s.close()
    let ctx = context::background()
    let cl = &Client { key: test_key_ec, directory_url_field: s.url("/") }
    let (cert, curl, _tmp_1) = cl.create_order_cert(ctx, s.url("/pleaseissue"), csr, true)
    err = _tmp_1
    if err != nil {
        t.fatalf("CreateOrderCert: %v", err)
    }
    {
        let (_, mutable err_1) = x509::parse_certificate(cert[0])
        if err_1 != nil {
            t.errorf("ParseCertificate: %v", err_1)
        }
    }
    if not reflect::deep_equal(cert[0], leaf) {
        t.errorf("cert and leaf bytes don't match")
    }
    {
        let u = s.url("/crt")
        if curl != u {
            t.errorf("curl = %q; want %q", curl, u)
        }
    }
}

// TestRFC_CreateCertFromOrder tests that finalization responses work even when
// they omit a Location header. Such a header isn't required by RFC 8555 in this
// context and we should be able to complete an order without needing it.
export function test_rfc_create_cert_from_order(t: &testing::T) {
    let q = &x509::CertificateRequest { subject: pkix::Name { common_name: "example.org" } }
    let (csr, mutable err) = x509::create_certificate_request(rand::reader, q, test_key_ec)
    if err != nil {
        t.fatal(err)
    }
    let tmpl = &x509::Certificate { serial_number: big::new_int(1) }
    let (leaf, _tmp) = x509::create_certificate(rand::reader, tmpl, tmpl, &test_key_ec.public_key, test_key_ec)
    err = _tmp
    if err != nil {
        t.fatal(err)
    }
    let s = new_acme_server()
    s.handle("/acme/new-account", function(w: http::ResponseWriter, r: &http::Request) {
        w.header().set("Location", s.url("/accounts/1"))
        w.write(("{\"status\": \"valid\"}" as [byte]))
    })
    s.handle("/finalize", function(w_1: http::ResponseWriter, r_1: &http::Request) {
        fmt::fprint(w_1, "{\"status\":\"processing\"}")
    })
    s.handle("/orders/1", function(w_2: http::ResponseWriter, r_2: &http::Request) {
        fmt::fprintf(w_2, "{\"status\":\"valid\", \"certificate\":%q}", s.url("/crt"))
    })
    s.handle("/crt", function(w_3: http::ResponseWriter, r_3: &http::Request) {
        w_3.header().set("Content-Type", "application/pem-certificate-chain")
        pem::encode(w_3, &pem::Block { type: "CERTIFICATE", bytes: leaf })
    })
    s.start()
    defer s.close()
    let cl = &Client { key: test_key_ec, directory_url_field: s.url("/") }
    let order = &Order { uri: s.url("/orders/1"), finalize_url: s.url("/finalize") }
    let (cert, curl, _tmp_1) = cl.create_cert_from_order(context::background(), order, csr, true)
    err = _tmp_1
    if err != nil {
        t.fatalf("CreateCertFromOrder: %v", err)
    }
    {
        let (_, mutable err_1) = x509::parse_certificate(cert[0])
        if err_1 != nil {
            t.errorf("ParseCertificate: %v", err_1)
        }
    }
    if not reflect::deep_equal(cert[0], leaf) {
        t.errorf("cert and leaf bytes don't match")
    }
    {
        let u = s.url("/crt")
        if curl != u {
            t.errorf("curl = %q; want %q", curl, u)
        }
    }
}

// TestRFC_CreateCertFromOrderInvalidOrder tests that invalid CreateCertFromOrder
// calls fail before making a request.
export function test_rfc_create_cert_from_order_invalid_order(t: &testing::T) {
    let cl = &Client {}
    let tests = ([struct { name: string, order: &Order }]) { struct { name: string, order: &Order } { name: "nil", order: nil }, struct { name: string, order: &Order } { name: "empty URI", order: &Order { finalize_url: "https://example.com/finalize" } }, struct { name: string, order: &Order } { name: "empty finalize URL", order: &Order { uri: "https://example.com/order/1" } } }
    for tt in tests {
        t.run(tt.name, function(t_1: &testing::T) {
            {
                let (_, _, err) = cl.create_cert_from_order(context::background(), tt.order, nil, false)
                if err == nil {
                    t_1.fatal("CreateCertFromOrder returned nil error")
                }
            }
        })
    }
}

export function test_rfc_already_revoked_cert(t: &testing::T) {
    let s = new_acme_server()
    s.handle("/acme/revoke-cert", function(w: http::ResponseWriter, r: &http::Request) {
        s.error_1(w, &WireError { status: http::STATUS_BAD_REQUEST, type: "urn:ietf:params:acme:error:alreadyRevoked" })
    })
    s.start()
    defer s.close()
    let cl = &Client { key: test_key_ec, directory_url_field: s.url("/") }
    let err = cl.revoke_cert(context::background(), test_key_ec, ([byte]) { 0 }, CRL_REASON_UNSPECIFIED)
    if err != nil {
        t.fatalf("RevokeCert: %v", err)
    }
}

export function test_rfc_list_cert_alternates(t: &testing::T) {
    let s = new_acme_server()
    s.handle("/crt", function(w: http::ResponseWriter, r: &http::Request) {
        w.header().set("Content-Type", "application/pem-certificate-chain")
        w.header().add("Link", "<https://example.com/crt/2>;rel=\"alternate\"")
        w.header().add("Link", "<https://example.com/crt/3>; rel=\"alternate\"")
        w.header().add("Link", "<https://example.com/acme>; rel=\"index\"")
    })
    s.handle("/crt2", function(w_1: http::ResponseWriter, r_1: &http::Request) {
        w_1.header().set("Content-Type", "application/pem-certificate-chain")
    })
    s.start()
    defer s.close()
    let cl = &Client { key: test_key_ec, directory_url_field: s.url("/") }
    let (mutable crts, mutable err) = cl.list_cert_alternates(context::background(), s.url("/crt"))
    if err != nil {
        t.fatalf("ListCertAlternates: %v", err)
    }
    let want = ([string]) { "https://example.com/crt/2", "https://example.com/crt/3" }
    if not reflect::deep_equal(crts, want) {
        t.errorf("ListCertAlternates(/crt): %v; want %v", crts, want)
    }
    (crts, err) = cl.list_cert_alternates(context::background(), s.url("/crt2"))
    if err != nil {
        t.fatalf("ListCertAlternates: %v", err)
    }
    if crts != nil {
        t.errorf("ListCertAlternates(/crt2): %v; want nil", crts)
    }
}
