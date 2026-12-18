// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module acme

import context
import fmt
import io
import net.http
import net.http.httptest
import reflect
import strings
import testing
import time

export function test_default_backoff(t: &testing::T) {
    let tt = ([struct { nretry: integer, retry_after: string, out: time::Duration }]) { struct { nretry: integer, retry_after: string, out: time::Duration } { nretry: -1, retry_after: "", out: time::SECOND }, struct { nretry: integer, retry_after: string, out: time::Duration } { nretry: 0, retry_after: "", out: time::SECOND }, struct { nretry: integer, retry_after: string, out: time::Duration } { nretry: 100, retry_after: "", out: 10 * time::SECOND }, struct { nretry: integer, retry_after: string, out: time::Duration } { nretry: 1, retry_after: "3600", out: time::HOUR }, struct { nretry: integer, retry_after: string, out: time::Duration } { nretry: 1, retry_after: "", out: 1 * time::SECOND }, struct { nretry: integer, retry_after: string, out: time::Duration } { nretry: 2, retry_after: "", out: 2 * time::SECOND }, struct { nretry: integer, retry_after: string, out: time::Duration } { nretry: 3, retry_after: "", out: 4 * time::SECOND }, struct { nretry: integer, retry_after: string, out: time::Duration } { nretry: 4, retry_after: "", out: 8 * time::SECOND } }
    for (i, test) in tt {
        let r = httptest::new_request("GET", "/", nil)
        let resp = &http::Response { header: http::Header::new() }
        if test.retry_after != "" {
            resp.header.set("Retry-After", test.retry_after)
        }
        let d = default_backoff(test.nretry, r, resp)
        let max_1 = test.out + time::SECOND
        if (d < test.out) or (max_1 < d) {
            t.errorf("%d: defaultBackoff(%v) = %v; want between %v and %v", i, test.nretry, d, test.out, max_1)
        }
    }
}

export function test_error_response(t: &testing::T) {
    let s = "{\n\t\t\"status\": 400,\n\t\t\"type\": \"urn:acme:error:xxx\",\n\t\t\"detail\": \"text\"\n\t}"
    let res = &http::Response { status_code: 400, status: "400 Bad Request", body: io::nop_closer(strings::new_reader(s)), header: http::Header { "X-Foo": ([string]) { "bar" } } }
    let err = response_error(res)
    let (v, ok) = try_as<&ErrorValue>(err)
    if not ok {
        t.fatalf("err = %+v (%T); want *Error type", err, err)
    }
    if v.status_code != 400 {
        t.errorf("v.StatusCode = %v; want 400", v.status_code)
    }
    if v.problem_type != "urn:acme:error:xxx" {
        t.errorf("v.ProblemType = %q; want urn:acme:error:xxx", v.problem_type)
    }
    if v.detail != "text" {
        t.errorf("v.Detail = %q; want text", v.detail)
    }
    if not reflect::deep_equal(v.header, res.header) {
        t.errorf("v.Header = %+v; want %+v", v.header, res.header)
    }
}

export function test_post_with_retries(t: &testing::T) {
    let mutable count: integer = 0
    let ts = httptest::new_server((function(w: http::ResponseWriter, r: &http::Request) {
        count += 1
        w.header().set("Replay-Nonce", fmt::sprintf("nonce%d", count))
        if r.method == "HEAD" {
            return
        }
        let (head, err) = decode_jws_head(r.body)
        when {
            (err != nil) => {
                t.errorf("decodeJWSHead: %v", err)
            }
            (head.nonce == "") => {
                t.error("head.Nonce is empty")
            }
            (head.nonce == "nonce1") => {
                w.header().set("Retry-After", "0")
                w.write_header(http::STATUS_BAD_REQUEST)
                w.write(("{\"type\":\"urn:ietf:params:acme:error:badNonce\"}" as [byte]))
                return
            }
        }
        w.write_header(http::STATUS_CREATED)
        w.write(("{\"status\":\"valid\"}" as [byte]))
    } as http::HandlerFunc))
    defer ts.close()
    let client = &Client { key: test_key, directory_url_field: ts.url, dir: &Directory { authz_url: ts.url } }
    {
        let (_, err_1) = client.authorize(context::background(), "example.com")
        if err_1 != nil {
            t.errorf("client.Authorize 1: %v", err_1)
        }
    }
    if count != 3 {
        t.errorf("total requests count: %d; want 3", count)
    }
}

export function test_retry_error_type(t: &testing::T) {
    let ts = httptest::new_server((function(w: http::ResponseWriter, r: &http::Request) {
        w.header().set("Replay-Nonce", "nonce")
        w.write_header(http::STATUS_TOO_MANY_REQUESTS)
        w.write(("{\"type\":\"rateLimited\"}" as [byte]))
    } as http::HandlerFunc))
    defer ts.close()
    let client = &Client { key: test_key, retry_backoff: function(n: integer, r_1: &http::Request, res: &http::Response) -> time::Duration {
        return 0
    }, dir: &Directory { authz_url: ts.url } }
    t.run("post", function(t_1: &testing::T) {
        test_retry_error_type_1(t_1, function() -> Error {
            let (_, err) = client.authorize(context::background(), "example.com")
            return err
        })
    })
    t.run("get", function(t_2: &testing::T) {
        test_retry_error_type_1(t_2, function() -> Error {
            let (_, err_1) = client.get_authorization(context::background(), ts.url)
            return err_1
        })
    })
}

function test_retry_error_type_1(t: &testing::T, call_client: () -> Error) {
    t.helper()
    let err = call_client()
    if err == nil {
        t.fatal("client.Authorize returned nil error")
    }
    let (acme_err, ok) = try_as<&ErrorValue>(err)
    if not ok {
        t.fatalf("err is %v (%T); want *Error", err, err)
    }
    if acme_err.status_code != http::STATUS_TOO_MANY_REQUESTS {
        t.errorf("acmeErr.StatusCode = %d; want %d", acme_err.status_code, http::STATUS_TOO_MANY_REQUESTS)
    }
    if acme_err.problem_type != "rateLimited" {
        t.errorf("acmeErr.ProblemType = %q; want 'rateLimited'", acme_err.problem_type)
    }
}

export function test_retry_backoff_args(t: &testing::T) {
    const RES_CODE = http::STATUS_INTERNAL_SERVER_ERROR
    let ts = httptest::new_server((function(w: http::ResponseWriter, r: &http::Request) {
        w.header().set("Replay-Nonce", "test-nonce")
        w.write_header(RES_CODE)
    } as http::HandlerFunc))
    defer ts.close()
    let (ctx, cancel) = context::with_cancel(context::background())
    let mutable nretry: integer = 0
    let backoff = function(n: integer, r_1: &http::Request, res: &http::Response) -> time::Duration {
        nretry += 1
        if n != nretry {
            t.errorf("n = %d; want %d", n, nretry)
        }
        if nretry == 3 {
            cancel()
        }
        if r_1 == nil {
            t.error("r is nil")
        }
        if res.status_code != RES_CODE {
            t.errorf("res.StatusCode = %d; want %d", res.status_code, RES_CODE)
        }
        return time::MILLISECOND
    }
    let client = &Client { key: test_key, retry_backoff: backoff, dir: &Directory { authz_url: ts.url } }
    {
        let (_, err) = client.authorize(ctx, "example.com")
        if err == nil {
            t.error("err is nil")
        }
    }
    if nretry != 3 {
        t.errorf("nretry = %d; want 3", nretry)
    }
}

export function test_user_agent(t: &testing::T) {
    for custom in ([string]) { "", "CUSTOM_UA" } {
        let ts = httptest::new_server((function(w: http::ResponseWriter, r: &http::Request) {
            t.log(r.user_agent())
            {
                let s = "golang.org/x/crypto/acme"
                if not strings::contains(r.user_agent(), s) {
                    t.errorf("expected User-Agent to contain %q, got %q", s, r.user_agent())
                }
            }
            if not strings::contains(r.user_agent(), custom) {
                t.errorf("expected User-Agent to contain %q, got %q", custom, r.user_agent())
            }
            w.write_header(http::STATUS_OK)
            w.write(("{\"newOrder\": \"sure\"}" as [byte]))
        } as http::HandlerFunc))
        defer ts.close()
        let client = &Client { key: test_key, directory_url_field: ts.url, user_agent_field: custom }
        {
            let (_, err) = client.discover(context::background())
            if err != nil {
                t.errorf("client.Discover: %v", err)
            }
        }
    }
}

export function test_account_kid_loop(t: &testing::T) {
    let client = &Client { dir: &Directory { order_url: ":)" } }
    let (_, _, err) = client.post_no_retry(context::background(), nil, "", nil)
    if err == nil {
        t.fatal("Client.postNoRetry didn't fail with a nil key")
    }
    let expected = "acme: Client.Key must be populated to make POST requests"
    if err.error() != expected {
        t.fatalf("Unexpected error returned: wanted %q, got %q", expected, err.error())
    }
}
