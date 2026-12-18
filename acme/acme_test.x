// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module acme

import bytes
import context
import crypto.rand
import crypto.rsa
import crypto.x509
import crypto.x509.pkix
import encoding.base64
import encoding.hex
import encoding.json
import errors
import fmt
import io
import math.big
import net.http
import net.http.httptest
import reflect
import testing
import time

// newTestClient creates a client with a non-nil Directory so that it skips
// the discovery which is otherwise done on the first call of almost every
// exported method.
function new_test_client() -> &Client {
    return &Client { key: test_key_ec, dir: &Directory {} }
}

// Decodes a JWS-encoded request and unmarshals the decoded JSON into a provided
// interface.
function decode_jws_request(t: &testing::T, v: any, r: io::Reader) {
    let req: struct { export payload: string `json:"Payload" xml:"Payload,xdefault"` } = struct { export payload: string `json:"Payload" xml:"Payload,xdefault"` } {}
    {
        let mutable err = json::new_decoder(r).decode(&req)
        if err != nil {
            t.fatal(err)
        }
    }
    let (payload, mutable err_1) = base64::raw_url_encoding.decode_string(req.payload)
    if err_1 != nil {
        t.fatal(err_1)
    }
    err_1 = json::unmarshal(payload, v)
    if err_1 != nil {
        t.fatal(err_1)
    }
}

struct JwsHead {
    export alg: string `json:"Alg" xml:"Alg,xdefault"`,
    export nonce: string `json:"Nonce" xml:"Nonce,xdefault"`,
    export url: string `json:"url" xml:"URL,xdefault"`,
    export kid: string `json:"kid" xml:"KID,xdefault"`,
    export jwk: {string: string} `json:"jwk" xml:"JWK,xdefault"`,
}

function decode_jws_head(r: io::Reader) -> (&JwsHead, Error) {
    let req: struct { export protected: string `json:"Protected" xml:"Protected,xdefault"` } = struct { export protected: string `json:"Protected" xml:"Protected,xdefault"` } {}
    {
        let err = json::new_decoder(r).decode(&req)
        if err != nil {
            return (nil, err)
        }
    }
    let (b, err_1) = base64::raw_url_encoding.decode_string(req.protected)
    if err_1 != nil {
        return (nil, err_1)
    }
    let head: JwsHead = JwsHead {}
    {
        let err_2 = json::unmarshal(b, &head)
        if err_2 != nil {
            return (nil, err_2)
        }
    }
    return (&head, nil)
}

export function test_register_without_key(t: &testing::T) {
    let ts = httptest::new_server((function(w: http::ResponseWriter, r: &http::Request) {
        if r.method == "HEAD" {
            w.header().set("Replay-Nonce", "test-nonce")
            return
        }
        w.write_header(http::STATUS_CREATED)
        fmt::fprint(w, "{}")
    } as http::HandlerFunc))
    defer ts.close()
    let mutable c = Client { key: test_key_ec, directory_url_field: ts.url, dir: &Directory { reg_url: ts.url } }
    {
        let (_, err) = c.register(context::background(), &Account {}, accept_tos)
        if err != nil {
            t.fatalf("c.Register() = %v; want success with a complete test client", err)
        }
    }
    c.key = nil
    {
        let (_, err_1) = c.register(context::background(), &Account {}, accept_tos)
        if err_1 == nil {
            t.error("c.Register() from client without key succeeded, wanted error")
        }
    }
}

export function test_authorize(t: &testing::T) {
    let tt = ([struct { typ: string, value: string }]) { struct { typ: string, value: string } { typ: "dns", value: "example.com" }, struct { typ: string, value: string } { typ: "ip", value: "1.2.3.4" } }
    for test in tt {
        t.run(test.typ, function(t_1: &testing::T) {
            let ts = httptest::new_server((function(w: http::ResponseWriter, r: &http::Request) {
                if r.method == "HEAD" {
                    w.header().set("Replay-Nonce", "test-nonce")
                    return
                }
                if r.method != "POST" {
                    t_1.errorf("r.Method = %q; want POST", r.method)
                }
                let j: struct { export resource: string `json:"Resource" xml:"Resource,xdefault"`, export identifier: struct { export type: string `json:"Type" xml:"Type,xdefault"`, export value: string `json:"Value" xml:"Value,xdefault"` } `json:"Identifier" xml:"Identifier,xdefault"` } = struct { export resource: string `json:"Resource" xml:"Resource,xdefault"`, export identifier: struct { export type: string `json:"Type" xml:"Type,xdefault"`, export value: string `json:"Value" xml:"Value,xdefault"` } `json:"Identifier" xml:"Identifier,xdefault"` } {}
                decode_jws_request(t_1, &j, r.body)
                if j.resource != "new-authz" {
                    t_1.errorf("j.Resource = %q; want new-authz", j.resource)
                }
                if j.identifier.type != test.typ {
                    t_1.errorf("j.Identifier.Type = %q; want %q", j.identifier.type, test.typ)
                }
                if j.identifier.value != test.value {
                    t_1.errorf("j.Identifier.Value = %q; want %q", j.identifier.value, test.value)
                }
                w.header().set("Location", "https://ca.tld/acme/auth/1")
                w.write_header(http::STATUS_CREATED)
                fmt::fprintf(w, "{\n\t\t\t\t\t\"identifier\": {\"type\":%q,\"value\":%q},\n\t\t\t\t\t\"status\":\"pending\",\n\t\t\t\t\t\"challenges\":[\n\t\t\t\t\t\t{\n\t\t\t\t\t\t\t\"type\":\"http-01\",\n\t\t\t\t\t\t\t\"status\":\"pending\",\n\t\t\t\t\t\t\t\"uri\":\"https://ca.tld/acme/challenge/publickey/id1\",\n\t\t\t\t\t\t\t\"token\":\"token1\"\n\t\t\t\t\t\t},\n\t\t\t\t\t\t{\n\t\t\t\t\t\t\t\"type\":\"tls-sni-01\",\n\t\t\t\t\t\t\t\"status\":\"pending\",\n\t\t\t\t\t\t\t\"uri\":\"https://ca.tld/acme/challenge/publickey/id2\",\n\t\t\t\t\t\t\t\"token\":\"token2\"\n\t\t\t\t\t\t}\n\t\t\t\t\t],\n\t\t\t\t\t\"combinations\":[[0],[1]]\n\t\t\t\t}", test.typ, test.value)
            } as http::HandlerFunc))
            defer ts.close()
            let mutable auth: &Authorization = nil
            let mutable err: Error = nil
            let cl = Client { key: test_key_ec, directory_url_field: ts.url, dir: &Directory { authz_url: ts.url } }
            when test.typ is {
                "dns" => {
                    (auth, err) = cl.authorize(context::background(), test.value)
                }
                "ip" => {
                    (auth, err) = cl.authorize_ip(context::background(), test.value)
                }
                _ => {
                    t_1.fatalf("unknown identifier type: %q", test.typ)
                }
            }
            if err != nil {
                t_1.fatal(err)
            }
            if auth.uri != "https://ca.tld/acme/auth/1" {
                t_1.errorf("URI = %q; want https://ca.tld/acme/auth/1", auth.uri)
            }
            if auth.status != "pending" {
                t_1.errorf("Status = %q; want pending", auth.status)
            }
            if auth.identifier.type != test.typ {
                t_1.errorf("Identifier.Type = %q; want %q", auth.identifier.type, test.typ)
            }
            if auth.identifier.value != test.value {
                t_1.errorf("Identifier.Value = %q; want %q", auth.identifier.value, test.value)
            }
            {
                let n = auth.challenges.length()
                if n != 2 {
                    t_1.fatalf("len(auth.Challenges) = %d; want 2", n)
                }
            }
            let mutable c = auth.challenges[0]
            if c.type != "http-01" {
                t_1.errorf("c.Type = %q; want http-01", c.type)
            }
            if c.uri != "https://ca.tld/acme/challenge/publickey/id1" {
                t_1.errorf("c.URI = %q; want https://ca.tld/acme/challenge/publickey/id1", c.uri)
            }
            if c.token != "token1" {
                t_1.errorf("c.Token = %q; want token1", c.token)
            }
            c = auth.challenges[1]
            if c.type != "tls-sni-01" {
                t_1.errorf("c.Type = %q; want tls-sni-01", c.type)
            }
            if c.uri != "https://ca.tld/acme/challenge/publickey/id2" {
                t_1.errorf("c.URI = %q; want https://ca.tld/acme/challenge/publickey/id2", c.uri)
            }
            if c.token != "token2" {
                t_1.errorf("c.Token = %q; want token2", c.token)
            }
            let combs = ([[integer]]) { ([integer]) { 0 }, ([integer]) { 1 } }
            if not reflect::deep_equal(auth.combinations, combs) {
                t_1.errorf("auth.Combinations: %+v\nwant: %+v\n", auth.combinations, combs)
            }
        })
    }
}

export function test_authorize_valid(t: &testing::T) {
    let ts = httptest::new_server((function(w: http::ResponseWriter, r: &http::Request) {
        if r.method == "HEAD" {
            w.header().set("Replay-Nonce", "nonce")
            return
        }
        w.write_header(http::STATUS_CREATED)
        w.write(("{\"status\":\"valid\"}" as [byte]))
    } as http::HandlerFunc))
    defer ts.close()
    let client = Client { key: test_key, directory_url_field: ts.url, dir: &Directory { authz_url: ts.url } }
    let (_, err) = client.authorize(context::background(), "example.com")
    if err != nil {
        t.errorf("err = %v", err)
    }
}

export function test_authorize_unsupported(t: &testing::T) {
    const NONCE = "https://example.com/acme/new-nonce"
    const REG = "https://example.com/acme/new-acct"
    const ORDER = "https://example.com/acme/new-order"
    const REVOKE = "https://example.com/acme/revoke-cert"
    const KEYCHANGE = "https://example.com/acme/key-change"
    const META_TERMS = "https://example.com/acme/terms/2017-5-30"
    const META_WEBSITE = "https://www.example.com/"
    const META_CAA = "example.com"
    let ts = httptest::new_server((function(w: http::ResponseWriter, r: &http::Request) {
        w.header().set("Replay-Nonce", "nonce")
        if r.method == http::METHOD_HEAD {
            return
        }
        when r.url.path is {
            "/" => {
                w.header().set("Content-Type", "application/json")
                fmt::fprintf(w, "{\n                \"newNonce\": %q,\n                \"newAccount\": %q,\n                \"newOrder\": %q,\n                \"revokeCert\": %q,\n                \"keyChange\": %q,\n                \"meta\": {\n                    \"termsOfService\": %q,\n                    \"website\": %q,\n                    \"caaIdentities\": [%q],\n                    \"externalAccountRequired\": true\n                }\n            }", NONCE, REG, ORDER, REVOKE, KEYCHANGE, META_TERMS, META_WEBSITE, META_CAA)
                w.write_header(http::STATUS_OK)
            }
            "/acme/new-authz" => {
                w.write_header(http::STATUS_BAD_REQUEST)
            }
        }
    } as http::HandlerFunc))
    defer ts.close()
    let client = &Client { key: test_key, directory_url_field: ts.url }
    let (dir, err) = client.discover(context::background())
    if err != nil {
        t.fatal(err)
    }
    if dir.authz_url != "" {
        t.fatalf("expected AuthzURL to be empty, got %q", dir.authz_url)
    }
    {
        let (_, err_1) = client.authorize(context::background(), "example.com")
        if not errors::is(err_1, err_pre_authorization_not_supported) {
            t.errorf("expected err to indicate pre-authorization is unsupported, got %+v", err_1)
        }
    }
}

export function test_wait_authorization(t: &testing::T) {
    t.run("wait loop", function(t_1: &testing::T) {
        let mutable count: integer = 0
        let (authz, err) = run_wait_authorization(context::background(), t_1, function(w: http::ResponseWriter, r: &http::Request) {
            count += 1
            w.header().set("Retry-After", "0")
            if count > 1 {
                fmt::fprintf(w, "{\"status\":\"valid\"}")
                return
            }
            fmt::fprintf(w, "{\"status\":\"pending\"}")
        })
        if err != nil {
            t_1.fatalf("non-nil error: %v", err)
        }
        if authz == nil {
            t_1.fatal("authz is nil")
        }
    })
    t.run("invalid status", function(t_2: &testing::T) {
        let (_, err_1) = run_wait_authorization(context::background(), t_2, function(w_1: http::ResponseWriter, r_1: &http::Request) {
            fmt::fprintf(w_1, "{\"status\":\"invalid\"}")
        })
        {
            let (_, ok) = try_as<&AuthorizationError>(err_1)
            if not ok {
                t_2.errorf("err is %v (%T); want non-nil *AuthorizationError", err_1, err_1)
            }
        }
    })
    t.run("invalid status with error returns the authorization error", function(t_3: &testing::T) {
        let (_, err_2) = run_wait_authorization(context::background(), t_3, function(w_2: http::ResponseWriter, r_2: &http::Request) {
            fmt::fprintf(w_2, "{\n\t\t\t\t\"type\": \"dns-01\",\n\t\t\t\t\"status\": \"invalid\",\n\t\t\t\t\"error\": {\n\t\t\t\t  \"type\": \"urn:ietf:params:acme:error:caa\",\n\t\t\t\t  \"detail\": \"CAA record for <domain> prevents issuance\",\n\t\t\t\t  \"status\": 403\n\t\t\t\t},\n\t\t\t\t\"url\": \"https://acme-v02.api.letsencrypt.org/acme/chall-v3/xxx/xxx\",\n\t\t\t\t\"token\": \"xxx\",\n\t\t\t\t\"validationRecord\": [\n\t\t\t\t  {\n\t\t\t\t\t\"hostname\": \"<domain>\"\n\t\t\t\t  }\n\t\t\t\t]\n\t\t\t  }")
        })
        let want = &AuthorizationError { errors: ([Error]) { (&WireError { status: 403, type: "urn:ietf:params:acme:error:caa", detail: "CAA record for <domain> prevents issuance" }).error_1(nil) } }
        let (_, ok_1) = try_as<&AuthorizationError>(err_2)
        if not ok_1 {
            t_3.errorf("err is %T; want non-nil *AuthorizationError", err_2)
        }
        if err_2.error() != want.error() {
            t_3.errorf("err is %v; want %v", err_2, want)
        }
    })
    t.run("non-retriable error", function(t_4: &testing::T) {
        const CODE = http::STATUS_BAD_REQUEST
        let (_, err_3) = run_wait_authorization(context::background(), t_4, function(w_3: http::ResponseWriter, r_3: &http::Request) {
            w_3.write_header(CODE)
        })
        let (res, ok_2) = try_as<&ErrorValue>(err_3)
        if not ok_2 {
            t_4.fatalf("err is %v (%T); want a non-nil *Error", err_3, err_3)
        }
        if res.status_code != CODE {
            t_4.errorf("res.StatusCode = %d; want %d", res.status_code, CODE)
        }
    })
    for code in ([integer]) { http::STATUS_TOO_MANY_REQUESTS, http::STATUS_INTERNAL_SERVER_ERROR } {
        t.run(fmt::sprintf("retriable %d error", code), function(t_5: &testing::T) {
            let mutable count_1: integer = 0
            let (authz_1, err_4) = run_wait_authorization(context::background(), t_5, function(w_4: http::ResponseWriter, r_4: &http::Request) {
                count_1 += 1
                w_4.header().set("Retry-After", "0")
                if count_1 > 1 {
                    fmt::fprintf(w_4, "{\"status\":\"valid\"}")
                    return
                }
                w_4.write_header(code)
            })
            if err_4 != nil {
                t_5.fatalf("non-nil error: %v", err_4)
            }
            if authz_1 == nil {
                t_5.fatal("authz is nil")
            }
        })
    }
    t.run("context cancel", function(t_6: &testing::T) {
        let (ctx, cancel) = context::with_cancel(context::background())
        defer cancel()
        let (_, err_5) = run_wait_authorization(ctx, t_6, function(w_5: http::ResponseWriter, r_5: &http::Request) {
            w_5.header().set("Retry-After", "60")
            fmt::fprintf(w_5, "{\"status\":\"pending\"}")
            time::after_func(1 * time::MILLISECOND, cancel)
        })
        if err_5 == nil {
            t_6.error("err is nil")
        }
    })
}

function run_wait_authorization(ctx: context::Context, t: &testing::T, h: http::HandlerFunc) -> (&Authorization, Error) {
    t.helper()
    let ts = httptest::new_server((function(w: http::ResponseWriter, r: &http::Request) {
        w.header().set("Replay-Nonce", fmt::sprintf("bad-test-nonce-%v", time::now().unix_nano()))
        h(w, r)
    } as http::HandlerFunc))
    defer ts.close()
    let client = &Client { key: test_key, directory_url_field: ts.url, dir: &Directory {}, kid: "some-key-id" }
    return client.wait_authorization(ctx, ts.url)
}

export function test_revoke_authorization(t: &testing::T) {
    let ts = httptest::new_server((function(w: http::ResponseWriter, r: &http::Request) {
        if r.method == "HEAD" {
            w.header().set("Replay-Nonce", "nonce")
            return
        }
        when r.url.path is {
            "/1" => {
                let req: struct { export resource: string `json:"Resource" xml:"Resource,xdefault"`, export status: string `json:"Status" xml:"Status,xdefault"`, export delete: boolean `json:"Delete" xml:"Delete,xdefault"` } = struct { export resource: string `json:"Resource" xml:"Resource,xdefault"`, export status: string `json:"Status" xml:"Status,xdefault"`, export delete: boolean `json:"Delete" xml:"Delete,xdefault"` } {}
                decode_jws_request(t, &req, r.body)
                if req.resource != "authz" {
                    t.errorf("req.Resource = %q; want authz", req.resource)
                }
                if req.status != "deactivated" {
                    t.errorf("req.Status = %q; want deactivated", req.status)
                }
                if not req.delete {
                    t.errorf("req.Delete is false")
                }
            }
            "/2" => {
                w.write_header(http::STATUS_BAD_REQUEST)
            }
        }
    } as http::HandlerFunc))
    defer ts.close()
    let client = &Client { key: test_key, directory_url_field: ts.url, dir: &Directory {} }
    let ctx = context::background()
    {
        let err = client.revoke_authorization(ctx, ts.url + "/1")
        if err != nil {
            t.errorf("err = %v", err)
        }
    }
    if client.revoke_authorization(ctx, ts.url + "/2") == nil {
        t.error("nil error")
    }
}

export function test_fetch_cert_cancel(t: &testing::T) {
    let ts = httptest::new_server((function(w: http::ResponseWriter, r: &http::Request) {
        r.context().done().receive()
        w.header().set("Retry-After", "0")
        w.write_header(http::STATUS_BAD_REQUEST)
    } as http::HandlerFunc))
    defer ts.close()
    let (ctx, cancel) = context::with_cancel(context::background())
    let done = Channel<struct {}>::new()
    let mutable err: Error = nil
    concurrently { function() {
        let cl = new_test_client()
        (_, err) = cl.fetch_cert(ctx, ts.url, false)
        close(done)
    }() }
    cancel()
    done.receive()
    if err != context::canceled {
        t.errorf("err = %v; want %v", err, context::canceled)
    }
}

export function test_fetch_cert_depth(t: &testing::T) {
    let mutable count: byte = 0
    let mutable ts: &httptest::Server = nil
    ts = httptest::new_server((function(w: http::ResponseWriter, r: &http::Request) {
        count += 1
        if count > (MAX_CHAIN_LEN + 1) {
            t.errorf("count = %d; want at most %d", count, MAX_CHAIN_LEN + 1)
            w.write_header(http::STATUS_INTERNAL_SERVER_ERROR)
        }
        w.header().set("Link", fmt::sprintf("<%s>;rel=up", ts.url))
        w.write(([byte]) { count })
    } as http::HandlerFunc))
    defer ts.close()
    let cl = new_test_client()
    let (_, err) = cl.fetch_cert(context::background(), ts.url, true)
    if err == nil {
        t.errorf("err is nil")
    }
}

export function test_fetch_cert_breadth(t: &testing::T) {
    let mutable ts: &httptest::Server = nil
    ts = httptest::new_server((function(w: http::ResponseWriter, r: &http::Request) {
        {
            let mutable i = 0
            while i < (MAX_CHAIN_LEN + 1) {
                w.header().add("Link", fmt::sprintf("<%s>;rel=up", ts.url))
                i += 1
            }
        }
        w.write(([byte]) { 1 })
    } as http::HandlerFunc))
    defer ts.close()
    let cl = new_test_client()
    let (_, err) = cl.fetch_cert(context::background(), ts.url, true)
    if err == nil {
        t.errorf("err is nil")
    }
}

export function test_fetch_cert_size(t: &testing::T) {
    let ts = httptest::new_server((function(w: http::ResponseWriter, r: &http::Request) {
        let b = bytes::repeat(([byte]) { 1 }, MAX_CERT_SIZE + 1)
        w.write(b)
    } as http::HandlerFunc))
    defer ts.close()
    let cl = new_test_client()
    let (_, err) = cl.fetch_cert(context::background(), ts.url, false)
    if err == nil {
        t.errorf("err is nil")
    }
}

export function test_nonce_add(t: &testing::T) {
    let c: Client = Client {}
    c.add_nonce(http::Header { "Replay-Nonce": ([string]) { "nonce" } })
    c.add_nonce(http::Header { "Replay-Nonce": ([string])::with_length(0) })
    c.add_nonce(http::Header { "Replay-Nonce": ([string]) { "nonce" } })
    let nonces = ({string: struct {}}) { "nonce": struct {} {} }
    if not reflect::deep_equal(c.nonces, nonces) {
        t.errorf("c.nonces = %q; want %q", c.nonces, nonces)
    }
}

export function test_nonce_add_max(t: &testing::T) {
    let mutable c = &Client { nonces: ({string: struct {}})::new() }
    {
        let mutable i = 0
        while i < MAX_NONCES {
            c.nonces[fmt::sprintf("%d", i)] = struct {} {}
            i += 1
        }
    }
    c.add_nonce(http::Header { "Replay-Nonce": ([string]) { "nonce" } })
    {
        let n = c.nonces.length()
        if n != MAX_NONCES {
            t.errorf("len(c.nonces) = %d; want %d", n, MAX_NONCES)
        }
    }
}

export function test_nonce_fetch(t: &testing::T) {
    let tests = ([struct { code: integer, nonce: string }]) { struct { code: integer, nonce: string } { code: http::STATUS_OK, nonce: "nonce1" }, struct { code: integer, nonce: string } { code: http::STATUS_BAD_REQUEST, nonce: "nonce2" }, struct { code: integer, nonce: string } { code: http::STATUS_OK, nonce: "" } }
    let mutable i: integer = 0
    let ts = httptest::new_server((function(w: http::ResponseWriter, r: &http::Request) {
        if r.method != "HEAD" {
            t.errorf("%d: r.Method = %q; want HEAD", i, r.method)
        }
        w.header().set("Replay-Nonce", tests[i].nonce)
        w.write_header(tests[i].code)
    } as http::HandlerFunc))
    defer ts.close()
    while i < tests.length() {
        let test = tests[i]
        let c = new_test_client()
        let (n, err) = c.fetch_nonce(context::background(), ts.url)
        if n != test.nonce {
            t.errorf("%d: n=%q; want %q", i, n, test.nonce)
        }
        when {
            ((err == nil) and (test.nonce == "")) => {
                t.errorf("%d: n=%q, err=%v; want non-nil error", i, n, err)
            }
            ((err != nil) and (test.nonce != "")) => {
                t.errorf("%d: n=%q, err=%v; want %q", i, n, err, test.nonce)
            }
        }
        i += 1
    }
}

export function test_nonce_fetch_error(t: &testing::T) {
    let ts = httptest::new_server((function(w: http::ResponseWriter, r: &http::Request) {
        w.write_header(http::STATUS_TOO_MANY_REQUESTS)
    } as http::HandlerFunc))
    defer ts.close()
    let c = new_test_client()
    let (_, err) = c.fetch_nonce(context::background(), ts.url)
    let (e, ok) = try_as<&ErrorValue>(err)
    if not ok {
        t.fatalf("err is %T; want *Error", err)
    }
    if e.status_code != http::STATUS_TOO_MANY_REQUESTS {
        t.errorf("e.StatusCode = %d; want %d", e.status_code, http::STATUS_TOO_MANY_REQUESTS)
    }
}

export function test_nonce_pop_when_empty(t: &testing::T) {
    let ts = httptest::new_server((function(w: http::ResponseWriter, r: &http::Request) {
        if r.method != "HEAD" {
            t.errorf("r.Method = %q; want HEAD", r.method)
        }
        when r.url.path is {
            "/dir-with-nonce" => {
                w.header().set("Replay-Nonce", "dirnonce")
            }
            "/new-nonce" => {
                w.header().set("Replay-Nonce", "newnonce")
            }
            "/dir-no-nonce" | "/empty" => {
            }
            _ => {
                t.errorf("Unknown URL: %s", r.url)
            }
        }
    } as http::HandlerFunc))
    defer ts.close()
    let ctx = context::background()
    let tt = ([struct { dir_url: string, pop_url: string, nonce: string, want_ok: boolean }]) { struct { dir_url: string, pop_url: string, nonce: string, want_ok: boolean } { dir_url: ts.url + "/dir-with-nonce", pop_url: ts.url + "/new-nonce", nonce: "dirnonce", want_ok: true }, struct { dir_url: string, pop_url: string, nonce: string, want_ok: boolean } { dir_url: ts.url + "/dir-no-nonce", pop_url: ts.url + "/new-nonce", nonce: "newnonce", want_ok: true }, struct { dir_url: string, pop_url: string, nonce: string, want_ok: boolean } { dir_url: ts.url + "/dir-no-nonce", pop_url: ts.url + "/empty", nonce: "", want_ok: false } }
    for test in tt {
        t.run(fmt::sprintf("nonce:%s wantOK:%v", test.nonce, test.want_ok), function(t_1: &testing::T) {
            let c = Client { directory_url_field: test.dir_url }
            let (v, err) = c.pop_nonce(ctx, test.pop_url)
            if not test.want_ok {
                if err == nil {
                    t_1.fatalf("c.popNonce(%q) returned nil error", test.pop_url)
                }
                return
            }
            if err != nil {
                t_1.fatalf("c.popNonce(%q): %v", test.pop_url, err)
            }
            if v != test.nonce {
                t_1.errorf("c.popNonce(%q) = %q; want %q", test.pop_url, v, test.nonce)
            }
        })
    }
}

export function test_link_header(t: &testing::T) {
    let h = http::Header { "Link": ([string]) { "<https://example.com/acme/new-authz>;rel=\"next\"", "<https://example.com/acme/recover-reg>; rel=recover", "<https://example.com/acme/terms>; foo=bar; rel=\"terms-of-service\"", "<dup>;rel=\"next\"" } }
    let tests = ([struct { rel: string, out: [string] }]) { struct { rel: string, out: [string] } { rel: "next", out: ([string]) { "https://example.com/acme/new-authz", "dup" } }, struct { rel: string, out: [string] } { rel: "recover", out: ([string]) { "https://example.com/acme/recover-reg" } }, struct { rel: string, out: [string] } { rel: "terms-of-service", out: ([string]) { "https://example.com/acme/terms" } }, struct { rel: string, out: [string] } { rel: "empty", out: nil } }
    for (i, test) in tests {
        {
            let v = link_header(h, test.rel)
            if not reflect::deep_equal(v, test.out) {
                t.errorf("%d: linkHeader(%q): %v; want %v", i, test.rel, v, test.out)
            }
        }
    }
}

export function test_tlsalpn01_challenge_cert(t: &testing::T) {
    const TOKEN = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA"
    const KEY_AUTH = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA." + TEST_KEY_EC_THUMBPRINT
    // echo -n <token.testKeyECThumbprint> | shasum -a 256
    const H = "0420dbbd5eefe7b4d06eb9d1d9f5acb4c7cda27d320e4b30332f0b6cb441734ad7b0"
    const DOMAIN = "example.com"
    let (ext_value, mutable err) = hex::decode_string(H)
    if err != nil {
        t.fatal(err)
    }
    let (tlscert, _tmp) = new_test_client().tlsalpn01_challenge_cert(TOKEN, DOMAIN)
    err = _tmp
    if err != nil {
        t.fatal(err)
    }
    {
        let n = tlscert.certificate.length()
        if n != 1 {
            t.fatalf("len(tlscert.Certificate) = %d; want 1", n)
        }
    }
    let (cert, _tmp_1) = x509::parse_certificate(tlscert.certificate[0])
    err = _tmp_1
    if err != nil {
        t.fatal(err)
    }
    let names = ([string]) { DOMAIN }
    if not reflect::deep_equal(cert.dns_names, names) {
        t.fatalf("cert.DNSNames = %v;\nwant %v", cert.dns_names, names)
    }
    {
        let cn = cert.subject.common_name
        if cn != DOMAIN {
            t.errorf("CommonName = %q; want %q", cn, DOMAIN)
        }
    }
    let mutable acme_exts = ([pkix::Extension])::with_length(0)
    for ext in cert.extensions {
        if id_pe_acme_identifier.equal(ext.id) {
            acme_exts = acme_exts.appending(ext)
        }
    }
    if acme_exts.length() != 1 {
        t.errorf("acmeExts = %v; want exactly one", acme_exts)
    }
    if not acme_exts[0].critical {
        t.errorf("acmeExt.Critical = %v; want true", acme_exts[0].critical)
    }
    if not bytes::equal(acme_exts[0].value, ext_value) {
        t.errorf("acmeExt.Value = %v; want %v", acme_exts[0].value, ext_value)
    }
}

export function test_tls_challenge_cert_opt(t: &testing::T) {
    let (key, mutable err) = rsa::generate_key(rand::reader, 1024)
    if err != nil {
        t.fatal(err)
    }
    let domain = "example.com"
    let tmpl = &x509::Certificate { serial_number: big::new_int(2), subject: pkix::Name { organization: ([string]) { "Test" } }, dns_names: ([string]) { "should-be-overwritten" } }
    let opts = ([CertOption]) { with_key(key), with_template(tmpl) }
    let client = new_test_client()
    let (cert, _tmp) = client.tlsalpn01_challenge_cert("token", domain, opts...)
    err = _tmp
    if err != nil {
        t.fatal(err)
    }
    let (tlskey, mutable ok) = try_as<&rsa::PrivateKey>(cert.private_key)
    if not ok {
        t.fatalf("tlscert.PrivateKey is %T; want *rsa.PrivateKey", cert.private_key)
    }
    if tlskey.d.cmp(key.d) != 0 {
        t.errorf("tlskey.D = %v; want %v", tlskey.d, key.d)
    }
    let (x509_cert, _tmp_1) = x509::parse_certificate(cert.certificate[0])
    err = _tmp_1
    if err != nil {
        t.fatal(err)
    }
    let (tlspub, _tmp_2) = try_as<&rsa::PublicKey>(x509_cert.public_key)
    ok = _tmp_2
    if not ok {
        t.fatalf("x509Cert.PublicKey is %T; want *rsa.PublicKey", x509_cert.public_key)
    }
    if tlspub.n.cmp(key.public_key.n) != 0 {
        t.errorf("tlspub.N = %v; want %v", tlspub.n, key.public_key.n)
    }
    let sn = big::new_int(2)
    if x509_cert.serial_number.cmp(sn) != 0 {
        t.errorf("SerialNumber = %v; want %v", x509_cert.serial_number, sn)
    }
    let org = ([string]) { "Test" }
    if not reflect::deep_equal(x509_cert.subject.organization, org) {
        t.errorf("Subject.Organization = %+v; want %+v", x509_cert.subject.organization, org)
    }
    for v in x509_cert.dns_names {
        if v != domain {
            t.errorf("invalid DNSNames element: %q", v)
        }
    }
}

export function test_http01_challenge(t: &testing::T) {
    const TOKEN = "xxx"
    // thumbprint is precomputed for testKeyEC in jws_test.go
    const VALUE = TOKEN + "." + TEST_KEY_EC_THUMBPRINT
    const URLPATH = "/.well-known/acme-challenge/" + TOKEN
    let client = new_test_client()
    let (val, err) = client.http01_challenge_response(TOKEN)
    if err != nil {
        t.fatal(err)
    }
    if val != VALUE {
        t.errorf("val = %q; want %q", val, VALUE)
    }
    {
        let path = client.http01_challenge_path(TOKEN)
        if path != URLPATH {
            t.errorf("path = %q; want %q", path, URLPATH)
        }
    }
}

export function test_dns01_challenge_record(t: &testing::T) {
    const VALUE = "8DERMexQ5VcdJ_prpPiA0mVdp7imgbCgjsG4SqqNMIo"
    let (val, err) = new_test_client().dns01_challenge_record("xxx")
    if err != nil {
        t.fatal(err)
    }
    if val != VALUE {
        t.errorf("val = %q; want %q", val, VALUE)
    }
}
