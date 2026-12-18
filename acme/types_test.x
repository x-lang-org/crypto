// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module acme

import errors
import net.http
import reflect
import testing
import time

export function test_external_account_binding_string(t: &testing::T) {
    let eab = ExternalAccountBinding { kid: "kid", key: ("key" as [byte]) }
    let got = eab.string()
    let want = "&{KID: \"kid\", Key: redacted}"
    if got != want {
        t.errorf("eab.String() = %q, want: %q", got, want)
    }
}

export function test_rate_limit(t: &testing::T) {
    let now = time::date(2017, 04, 27, 10, 0, 0, 0, time::utc)
    let f = time_now
    defer function() {
        time_now = f
    }()
    time_now = function() -> time::Time {
        return now
    }
    let (h120, h_time) = (http::Header::new(), http::Header::new())
    h120.set("Retry-After", "120")
    h_time.set("Retry-After", "Tue Apr 27 11:00:00 2017")
    let err1 = &ErrorValue { problem_type: "urn:ietf:params:acme:error:nolimit", header: h120 }
    let err2 = &ErrorValue { problem_type: "urn:ietf:params:acme:error:rateLimited", header: h120 }
    let err3 = &ErrorValue { problem_type: "urn:ietf:params:acme:error:rateLimited", header: nil }
    let err4 = &ErrorValue { problem_type: "urn:ietf:params:acme:error:rateLimited", header: h_time }
    let tt = ([struct { err: Error, res: time::Duration, ok: boolean }]) { struct { err: Error, res: time::Duration, ok: boolean } { err: nil, res: 0, ok: false }, struct { err: Error, res: time::Duration, ok: boolean } { err: errors::new("dummy"), res: 0, ok: false }, struct { err: Error, res: time::Duration, ok: boolean } { err: err1, res: 0, ok: false }, struct { err: Error, res: time::Duration, ok: boolean } { err: err2, res: 2 * time::MINUTE, ok: true }, struct { err: Error, res: time::Duration, ok: boolean } { err: err3, res: 0, ok: true }, struct { err: Error, res: time::Duration, ok: boolean } { err: err4, res: time::HOUR, ok: true } }
    for (i, test) in tt {
        let (res, ok) = rate_limit(test.err)
        if ok != test.ok {
            t.errorf("%d: RateLimit(%+v): ok = %v; want %v", i, test.err, ok, test.ok)
            continue
        }
        if res != test.res {
            t.errorf("%d: RateLimit(%+v) = %v; want %v", i, test.err, res, test.res)
        }
    }
}

export function test_authorization_error(t: &testing::T) {
    let tests = ([struct { desc: string, err: &AuthorizationError, msg: string }]) { struct { desc: string, err: &AuthorizationError, msg: string } { desc: "when auth error identifier is set", err: &AuthorizationError { identifier: "domain.com", errors: ([Error]) { (&WireError { status: 403, type: "urn:ietf:params:acme:error:caa", detail: "CAA record for domain.com prevents issuance" }).error_1(nil) } }, msg: "acme: authorization error for domain.com: 403 urn:ietf:params:acme:error:caa: CAA record for domain.com prevents issuance" }, struct { desc: string, err: &AuthorizationError, msg: string } { desc: "when auth error identifier is unset", err: &AuthorizationError { errors: ([Error]) { (&WireError { status: 403, type: "urn:ietf:params:acme:error:caa", detail: "CAA record for domain.com prevents issuance" }).error_1(nil) } }, msg: "acme: authorization error: 403 urn:ietf:params:acme:error:caa: CAA record for domain.com prevents issuance" } }
    for tt in tests {
        if tt.err.error() != tt.msg {
            t.errorf("got: %s\nwant: %s", tt.err, tt.msg)
        }
    }
}

export function test_subproblems(t: &testing::T) {
    let tests = ([struct { wire: WireError, expected_out: ErrorValue }]) { struct { wire: WireError, expected_out: ErrorValue } { wire: WireError { status: 1, type: "urn:error", detail: "it's an error" }, expected_out: ErrorValue { status_code: 1, problem_type: "urn:error", detail: "it's an error" } }, struct { wire: WireError, expected_out: ErrorValue } { wire: WireError { status: 1, type: "urn:error", detail: "it's an error", subproblems: ([Subproblem]) { Subproblem { type: "urn:error:sub", detail: "it's a subproblem" } } }, expected_out: ErrorValue { status_code: 1, problem_type: "urn:error", detail: "it's an error", subproblems: ([Subproblem]) { Subproblem { type: "urn:error:sub", detail: "it's a subproblem" } } } }, struct { wire: WireError, expected_out: ErrorValue } { wire: WireError { status: 1, type: "urn:error", detail: "it's an error", subproblems: ([Subproblem]) { Subproblem { type: "urn:error:sub", detail: "it's a subproblem", identifier: &AuthzID { type: "dns", value: "example" } } } }, expected_out: ErrorValue { status_code: 1, problem_type: "urn:error", detail: "it's an error", subproblems: ([Subproblem]) { Subproblem { type: "urn:error:sub", detail: "it's a subproblem", identifier: &AuthzID { type: "dns", value: "example" } } } } } }
    for tc in tests {
        let out = tc.wire.error_1(nil)
        if not reflect::deep_equal(*out, tc.expected_out) {
            t.errorf("Unexpected error: wanted %v, got %v", tc.expected_out, *out)
        }
    }
}

export function test_error_stringer_with_subproblems(t: &testing::T) {
    let err = ErrorValue { status_code: 1, problem_type: "urn:error", detail: "it's an error", subproblems: ([Subproblem]) { Subproblem { type: "urn:error:sub", detail: "it's a subproblem" }, Subproblem { type: "urn:error:sub", detail: "it's a subproblem", identifier: &AuthzID { type: "dns", value: "example" } } } }
    let expected_str = "1 urn:error: it's an error; subproblems:\n\turn:error:sub: it's a subproblem\n\turn:error:sub: [dns: example] it's a subproblem"
    if err.error() != expected_str {
        t.errorf("Unexpected error string: wanted %q, got %q", expected_str, err.error())
    }
}

export function test_order_error_problem(t: &testing::T) {
    let oe = &OrderError { order_url: "url", status: "invalid", problem: &ErrorValue { status_code: 400, problem_type: "type", detail: "detail" } }
    let want = "acme: order url status: invalid; problem: 400 type: detail"
    {
        let got = oe.error()
        if got != want {
            t.errorf("oe.Error() = %q, want %q", got, want)
        }
    }
}
