// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module acme

import bytes
import context
import crypto
import crypto.rand
import encoding.json
import errors
import fmt
import io
import math.big
import net.http
import runtime.debug
import strconv
import strings
import time

// retryTimer encapsulates common logic for retrying unsuccessful requests.
// It is not safe for concurrent use.
struct RetryTimer {
    backoff_fn: (n: integer, r: &http::Request, res: &http::Response) -> time::Duration,
    n: integer,
}

function (mutable t: &RetryTimer).inc() {
    t.n += 1
}

// backoff pauses the current goroutine as described in Client.RetryBackoff.
function (t: &RetryTimer).backoff(ctx: context::Context, r: &http::Request, res: &http::Response) -> Error {
    let d = t.backoff_fn(t.n, r, res)
    if d <= 0 {
        return fmt::errorf("acme: no more retries for %s; tried %d time(s)", r.url, t.n)
    }
    let wakeup = time::new_timer(d)
    defer wakeup.stop()
    wait race {
        ctx.done().receive() => {
            return ctx.err()
        }
        wakeup.c.receive() => {
            return nil
        }
    }
}

function (c: &Client).retry_timer() -> &RetryTimer {
    let mutable f = c.retry_backoff
    if f == nil {
        f = default_backoff
    }
    return &RetryTimer { backoff_fn: f }
}

// defaultBackoff provides default Client.RetryBackoff implementation
// using a truncated exponential backoff algorithm,
// as described in Client.RetryBackoff.
//
// The n argument is always bounded between 1 and 30.
// The returned value is always greater than 0.
function default_backoff(mutable n: integer, r: &http::Request, res: &http::Response) -> time::Duration {
    const MAX_VAL = 10 * time::SECOND
    let mutable jitter: time::Duration = 0
    {
        let (x, err) = rand::int_val(rand::reader, big::new_int(1000))
        if err == nil {
            jitter = (1 + (x.int64() as time::Duration)) * time::MILLISECOND
        }
    }
    {
        let (v, ok) = res.header["Retry-After"]
        if ok {
            return retry_after(v[0]) + jitter
        }
    }
    if n < 1 {
        n = 1
    }
    if n > 30 {
        n = 30
    }
    let d = (((1 << ((n - 1) as uint)) as time::Duration) * time::SECOND) + jitter
    return min(d, MAX_VAL)
}

// retryAfter parses a Retry-After HTTP header value,
// trying to convert v into an int (seconds) or use http.ParseTime otherwise.
// It returns zero value if v cannot be parsed.
function retry_after(v: string) -> time::Duration {
    {
        let (i, err) = strconv::atoi(v)
        if err == nil {
            return (i as time::Duration) * time::SECOND
        }
    }
    let (t, err_1) = http::parse_time(v)
    if err_1 != nil {
        return 0
    }
    return t.sub(time_now())
}

// resOkay is a function that reports whether the provided response is okay.
// It is expected to keep the response body unread.
type ResOkay = (&http::Response) -> boolean

// wantStatus returns a function which reports whether the code
// matches the status code of a response.
function want_status(codes: [integer]...) -> ResOkay {
    return function(res: &http::Response) -> boolean {
        for code in codes {
            if code == res.status_code {
                return true
            }
        }
        return false
    }
}

// get issues an unsigned GET request to the specified URL.
// It returns a non-error value only when ok reports true.
//
// get retries unsuccessful attempts according to c.RetryBackoff
// until the context is done or a non-retriable error is received.
function (c: &Client).get(ctx: context::Context, url: string, ok: ResOkay) -> (&http::Response, Error) {
    let retry = c.retry_timer()
    loop {
        let (req, mutable err) = http::new_request_with_context(ctx, "GET", url, nil)
        if err != nil {
            return (nil, err)
        }
        let (res, _tmp) = c.do_no_retry(ctx, req)
        err = _tmp
        when {
            (err != nil) => {
                return (nil, err)
            }
            ok(res) => {
                return (res, nil)
            }
            is_retriable(res.status_code) => {
                retry.inc()
                let res_err = response_error(res)
                res.body.close()
                if retry.backoff(ctx, req, res) != nil {
                    return (nil, res_err)
                }
            }
            _ => {
                defer res.body.close()
                return (nil, response_error(res))
            }
        }
    }
}

// postAsGet is POST-as-GET, a replacement for GET in RFC 8555
// as described in https://tools.ietf.org/html/rfc8555#section-6.3.
// It makes a POST request in KID form with zero JWS payload.
// See nopayload doc comments in jws.go.
function (c: &Client).post_as_get(ctx: context::Context, url: string, ok: ResOkay) -> (&http::Response, Error) {
    return c.post(ctx, nil, url, NO_PAYLOAD, ok)
}

// post issues a signed POST request in JWS format using the provided key
// to the specified URL. If key is nil, c.Key is used instead.
// It returns a non-error value only when ok reports true.
//
// post retries unsuccessful attempts according to c.RetryBackoff
// until the context is done or a non-retriable error is received.
// It uses postNoRetry to make individual requests.
function (c: &Client).post(ctx: context::Context, key: crypto::Signer, url: string, body: any, ok: ResOkay) -> (&http::Response, Error) {
    let retry = c.retry_timer()
    loop {
        let (res, req, err) = c.post_no_retry(ctx, key, url, body)
        if err != nil {
            return (nil, err)
        }
        if ok(res) {
            return (res, nil)
        }
        let res_err = response_error(res)
        res.body.close()
        when {
            is_bad_nonce(res_err) => {
                c.clear_nonces()
            }
            not is_retriable(res.status_code) => {
                return (nil, res_err)
            }
        }
        retry.inc()
        {
            let err_1 = retry.backoff(ctx, req, res)
            if err_1 != nil {
                return (nil, res_err)
            }
        }
    }
}

// postNoRetry signs the body with the given key and POSTs it to the provided url.
// It is used by c.post to retry unsuccessful attempts.
// The body argument must be JSON-serializable.
//
// If key argument is nil, c.Key is used to sign the request.
// If key argument is nil and c.accountKID returns a non-zero keyID,
// the request is sent in KID form. Otherwise, JWK form is used.
//
// In practice, when interfacing with RFC-compliant CAs most requests are sent in KID form
// and JWK is used only when KID is unavailable: new account endpoint and certificate
// revocation requests authenticated by a cert key.
// See jwsEncodeJSON for other details.
function (c: &Client).post_no_retry(ctx: context::Context, mutable key: crypto::Signer, url: string, body: any) -> (&http::Response, &http::Request, Error) {
    let mutable kid = NO_KEY_ID
    if key == nil {
        if c.key == nil {
            return (nil, nil, errors::new("acme: Client.Key must be populated to make POST requests"))
        }
        key = c.key
        kid = c.account_kid(ctx)
    }
    let (nonce, mutable err) = c.pop_nonce(ctx, url)
    if err != nil {
        return (nil, nil, err)
    }
    let (b, _tmp) = jws_encode_json(body, key, kid, nonce, url)
    err = _tmp
    if err != nil {
        return (nil, nil, err)
    }
    let (req, _tmp_1) = http::new_request_with_context(ctx, "POST", url, bytes::new_reader(b))
    err = _tmp_1
    if err != nil {
        return (nil, nil, err)
    }
    req.header.set("Content-Type", "application/jose+json")
    let (res, _tmp_2) = c.do_no_retry(ctx, req)
    err = _tmp_2
    if err != nil {
        return (nil, nil, err)
    }
    c.add_nonce(res.header)
    return (res, req, nil)
}

// doNoRetry issues a request req, replacing its context (if any) with ctx.
function (c: &Client).do_no_retry(ctx: context::Context, req: &http::Request) -> (&http::Response, Error) {
    req.header.set("User-Agent", c.user_agent())
    let (res, err) = c.http_client().do(req.with_context(ctx))
    if err != nil {
        wait race {
            ctx.done().receive() => {
                return (nil, ctx.err())
            }
            _ => {
                return (nil, err)
            }
        }
    }
    return (res, nil)
}

function (c: &Client).http_client() -> &http::Client {
    if c.http_client_field != nil {
        return c.http_client_field
    }
    return http::default_client
}

// packageVersion is the version of the module that contains this package, for
// sending as part of the User-Agent header.
let mutable package_version: string

function init() {
    let (info, ok) = debug::read_build_info()
    if not ok {
        return
    }
    for m in info.deps {
        if m.path != "golang.org/x/crypto" {
            continue
        }
        if m.replace == nil {
            package_version = m.version
        }
        break
    }
}

// userAgent returns the User-Agent header value. It includes the package name,
// the module version (if available), and the c.UserAgent value (if set).
function (c: &Client).user_agent() -> string {
    let mutable ua = "golang.org/x/crypto/acme"
    if package_version != "" {
        ua += "@" + package_version
    }
    if c.user_agent_field != "" {
        ua = c.user_agent_field + " " + ua
    }
    return ua
}

// isBadNonce reports whether err is an ACME "badnonce" error.
function is_bad_nonce(err: Error) -> boolean {
    let (ae, ok) = try_as<&ErrorValue>(err)
    return ok and strings::has_suffix(strings::to_lower(ae.problem_type), ":badnonce")
}

// isRetriable reports whether a request can be retried
// based on the response status code.
//
// Note that a "bad nonce" error is returned with a non-retriable 400 Bad Request code.
// Callers should parse the response and check with isBadNonce.
function is_retriable(code: integer) -> boolean {
    return (code <= 399) or (code >= 500) or (code == http::STATUS_TOO_MANY_REQUESTS)
}

// responseError creates an error of Error type from resp.
function response_error(resp: &http::Response) -> Error {
    let (b, _) = io::read_all(resp.body)
    let mutable e = &WireError { status: resp.status_code }
    {
        let err = json::unmarshal(b, e)
        if err != nil {
            e.detail = (b as string)
            if e.detail == "" {
                e.detail = resp.status
            }
        }
    }
    return e.error_1(resp.header)
}
