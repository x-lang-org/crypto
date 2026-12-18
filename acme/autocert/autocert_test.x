// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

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
import encoding.asn1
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
import "golang.org/x/crypto/acme"
import "golang.org/x/crypto/acme/autocert/internal/acmetest"

let example_domain = "example.org"
let example_cert_key = CertKey { domain: example_domain }
let example_cert_key_rsa = CertKey { domain: example_domain, is_rsa: true }

struct MemCache {
    t: &testing::T,
    mu: sync::Mutex,
    key_data: {string: [byte]},
}

export function (m: &MemCache).get(ctx: context::Context, key: string) -> ([byte], Error) {
    m.mu.lock()
    defer m.mu.unlock()
    let (v, ok) = m.key_data[key]
    if not ok {
        return (nil, err_cache_miss)
    }
    return (v, nil)
}

// filenameSafe returns whether all characters in s are printable ASCII
// and safe to use in a filename on most filesystems.
function filename_safe(s: string) -> boolean {
    for c in s {
        if (c < 0x20) or (c > 0x7E) {
            return false
        }
        when c is {
            '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => {
                return false
            }
        }
    }
    return true
}

export function (mutable m: &MemCache).put(ctx: context::Context, key: string, data: [byte]) -> Error {
    if not filename_safe(key) {
        m.t.errorf("invalid characters in cache key %q", key)
    }
    m.mu.lock()
    defer m.mu.unlock()
    m.key_data[key] = data
    return nil
}

export function (m: &MemCache).delete(ctx: context::Context, key: string) -> Error {
    m.mu.lock()
    defer m.mu.unlock()
    m.key_data.remove(key)
    return nil
}

function new_mem_cache(t: &testing::T) -> &MemCache {
    return &MemCache { t: t, key_data: ({string: [byte]})::new() }
}

function (m: &MemCache).num_certs() -> integer {
    m.mu.lock()
    defer m.mu.unlock()
    let mutable res = 0
    for (key, _) in m.key_data {
        if strings::has_suffix(key, "+token") or strings::has_suffix(key, "+key") or strings::has_suffix(key, "+http-01") {
            continue
        }
        res += 1
    }
    return res
}

function dummy_cert(pub: any, san: [string]...) -> ([byte], Error) {
    return date_dummy_cert(pub, time::now(), time::now().add(90 * 24 * time::HOUR), san...)
}

function date_dummy_cert(mutable pub: any, start: time::Time, end: time::Time, san: [string]...) -> ([byte], Error) {
    let (key, err) = ecdsa::generate_key(elliptic::p256(), rand::reader)
    if err != nil {
        return (nil, err)
    }
    let t = &x509::Certificate { serial_number: random_serial(), not_before: start, not_after: end, basic_constraints_valid: true, key_usage: x509::KEY_USAGE_KEY_ENCIPHERMENT, dns_names: san }
    if pub == nil {
        pub = &key.public_key
    }
    return x509::create_certificate(rand::reader, t, t, pub, key)
}

function random_serial() -> &big::Int {
    let (serial, err) = rand::int_val(rand::reader, (&big::Int {}).lsh(big::new_int(1), 32))
    if err != nil {
        panic(err)
    }
    return serial
}

type AlgorithmSupport = integer

const ALG_RSA: AlgorithmSupport = 0
const ALG_ECDSA: AlgorithmSupport = 1

function client_hello_info(sni: string, alg: AlgorithmSupport) -> &tls::ClientHelloInfo {
    let mutable hello = &tls::ClientHelloInfo { server_name: sni, cipher_suites: ([uint16]) { tls::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305 } }
    if alg == ALG_ECDSA {
        hello.cipher_suites = hello.cipher_suites.appending(tls::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305)
    }
    return hello
}

function test_manager(t: &testing::T) -> &Manager {
    let man = &Manager { prompt: accept_tos, cache: new_mem_cache(t) }
    t.cleanup(man.stop_renew)
    return man
}

export function test_get_certificate(t: &testing::T) {
    let tests = ([struct { name: string, hello: &tls::ClientHelloInfo, domain: string, expect_error: string, prepare: (t: &testing::T, man: &Manager, s: &acmetest::CAServer) -> unit, verify: (t: &testing::T, man: &Manager, leaf: &x509::Certificate) -> unit, disable_alpn: boolean, disable_http: boolean }]) { struct { name: string, hello: &tls::ClientHelloInfo, domain: string, expect_error: string, prepare: (t: &testing::T, man: &Manager, s: &acmetest::CAServer) -> unit, verify: (t: &testing::T, man: &Manager, leaf: &x509::Certificate) -> unit, disable_alpn: boolean, disable_http: boolean } { name: "ALPN", hello: client_hello_info("example.org", ALG_ECDSA), domain: "example.org", disable_http: true }, struct { name: string, hello: &tls::ClientHelloInfo, domain: string, expect_error: string, prepare: (t: &testing::T, man: &Manager, s: &acmetest::CAServer) -> unit, verify: (t: &testing::T, man: &Manager, leaf: &x509::Certificate) -> unit, disable_alpn: boolean, disable_http: boolean } { name: "HTTP", hello: client_hello_info("example.org", ALG_ECDSA), domain: "example.org", disable_alpn: true }, struct { name: string, hello: &tls::ClientHelloInfo, domain: string, expect_error: string, prepare: (t: &testing::T, man: &Manager, s: &acmetest::CAServer) -> unit, verify: (t: &testing::T, man: &Manager, leaf: &x509::Certificate) -> unit, disable_alpn: boolean, disable_http: boolean } { name: "nilPrompt", hello: client_hello_info("example.org", ALG_ECDSA), domain: "example.org", prepare: function(t_1: &testing::T, mutable man: &Manager, s: &acmetest::CAServer) {
        man.prompt = nil
    }, expect_error: "missing Manager.Prompt" }, struct { name: string, hello: &tls::ClientHelloInfo, domain: string, expect_error: string, prepare: (t: &testing::T, man: &Manager, s: &acmetest::CAServer) -> unit, verify: (t: &testing::T, man: &Manager, leaf: &x509::Certificate) -> unit, disable_alpn: boolean, disable_http: boolean } { name: "trailingDot", hello: client_hello_info("example.org.", ALG_ECDSA), domain: "example.org" }, struct { name: string, hello: &tls::ClientHelloInfo, domain: string, expect_error: string, prepare: (t: &testing::T, man: &Manager, s: &acmetest::CAServer) -> unit, verify: (t: &testing::T, man: &Manager, leaf: &x509::Certificate) -> unit, disable_alpn: boolean, disable_http: boolean } { name: "unicodeIDN", hello: client_hello_info("éé.com", ALG_ECDSA), domain: "xn--9caa.com" }, struct { name: string, hello: &tls::ClientHelloInfo, domain: string, expect_error: string, prepare: (t: &testing::T, man: &Manager, s: &acmetest::CAServer) -> unit, verify: (t: &testing::T, man: &Manager, leaf: &x509::Certificate) -> unit, disable_alpn: boolean, disable_http: boolean } { name: "unicodeIDN/mixedCase", hello: client_hello_info("éÉ.com", ALG_ECDSA), domain: "xn--9caa.com" }, struct { name: string, hello: &tls::ClientHelloInfo, domain: string, expect_error: string, prepare: (t: &testing::T, man: &Manager, s: &acmetest::CAServer) -> unit, verify: (t: &testing::T, man: &Manager, leaf: &x509::Certificate) -> unit, disable_alpn: boolean, disable_http: boolean } { name: "upperCase", hello: client_hello_info("EXAMPLE.ORG", ALG_ECDSA), domain: "example.org" }, struct { name: string, hello: &tls::ClientHelloInfo, domain: string, expect_error: string, prepare: (t: &testing::T, man: &Manager, s: &acmetest::CAServer) -> unit, verify: (t: &testing::T, man: &Manager, leaf: &x509::Certificate) -> unit, disable_alpn: boolean, disable_http: boolean } { name: "goodCache", hello: client_hello_info("example.org", ALG_ECDSA), domain: "example.org", prepare: function(t_2: &testing::T, man_1: &Manager, s_1: &acmetest::CAServer) {
        let c = s_1.start().leaf_cert(example_domain, "ECDSA", time::date(2022, time::JANUARY, 1, 0, 0, 0, 0, time::utc), time::date(2122, time::JANUARY, 1, 0, 0, 0, 0, time::utc))
        {
            let err = man_1.cache_put(context::background(), example_cert_key, c)
            if err != nil {
                t_2.fatalf("man.cachePut: %v", err)
            }
        }
    }, disable_alpn: true, disable_http: true }, struct { name: string, hello: &tls::ClientHelloInfo, domain: string, expect_error: string, prepare: (t: &testing::T, man: &Manager, s: &acmetest::CAServer) -> unit, verify: (t: &testing::T, man: &Manager, leaf: &x509::Certificate) -> unit, disable_alpn: boolean, disable_http: boolean } { name: "expiredCache", hello: client_hello_info("example.org", ALG_ECDSA), domain: "example.org", prepare: function(t_3: &testing::T, man_2: &Manager, s_2: &acmetest::CAServer) {
        let c_1 = s_2.start().leaf_cert(example_domain, "ECDSA", time::now().add(-10 * time::MINUTE), time::now().add(-5 * time::MINUTE))
        {
            let err_1 = man_2.cache_put(context::background(), example_cert_key, c_1)
            if err_1 != nil {
                t_3.fatalf("man.cachePut: %v", err_1)
            }
        }
    } }, struct { name: string, hello: &tls::ClientHelloInfo, domain: string, expect_error: string, prepare: (t: &testing::T, man: &Manager, s: &acmetest::CAServer) -> unit, verify: (t: &testing::T, man: &Manager, leaf: &x509::Certificate) -> unit, disable_alpn: boolean, disable_http: boolean } { name: "forceRSA", hello: client_hello_info("example.org", ALG_ECDSA), domain: "example.org", prepare: function(t_4: &testing::T, mutable man_3: &Manager, s_3: &acmetest::CAServer) {
        man_3.force_rsa = true
    }, verify: function(t_5: &testing::T, man_4: &Manager, leaf: &x509::Certificate) {
        {
            let (_, ok) = try_as<&ecdsa::PublicKey>(leaf.public_key)
            if not ok {
                t_5.errorf("leaf.PublicKey is %T; want *ecdsa.PublicKey", leaf.public_key)
            }
        }
    } }, struct { name: string, hello: &tls::ClientHelloInfo, domain: string, expect_error: string, prepare: (t: &testing::T, man: &Manager, s: &acmetest::CAServer) -> unit, verify: (t: &testing::T, man: &Manager, leaf: &x509::Certificate) -> unit, disable_alpn: boolean, disable_http: boolean } { name: "goodLetsEncrypt", hello: client_hello_info("example.org", ALG_ECDSA), domain: "example.org", prepare: function(t_6: &testing::T, man_5: &Manager, s_4: &acmetest::CAServer) {
        s_4.issuer_name(pkix::Name { country: ([string]) { "US" }, organization: ([string]) { "Let's Encrypt" }, common_name: "R3" })
        let c_2 = s_4.start().leaf_cert(example_domain, "ECDSA", time::date(2022, time::JANUARY, 26, 12, 0, 0, 0, time::utc), time::date(2122, time::JANUARY, 1, 0, 0, 0, 0, time::utc))
        {
            let err_2 = man_5.cache_put(context::background(), example_cert_key, c_2)
            if err_2 != nil {
                t_6.fatalf("man.cachePut: %v", err_2)
            }
        }
    }, disable_alpn: true, disable_http: true }, struct { name: string, hello: &tls::ClientHelloInfo, domain: string, expect_error: string, prepare: (t: &testing::T, man: &Manager, s: &acmetest::CAServer) -> unit, verify: (t: &testing::T, man: &Manager, leaf: &x509::Certificate) -> unit, disable_alpn: boolean, disable_http: boolean } { name: "revokedLetsEncrypt", hello: client_hello_info("example.org", ALG_ECDSA), domain: "example.org", prepare: function(t_7: &testing::T, man_6: &Manager, s_5: &acmetest::CAServer) {
        s_5.issuer_name(pkix::Name { country: ([string]) { "US" }, organization: ([string]) { "Let's Encrypt" }, common_name: "R3" })
        let c_3 = s_5.start().leaf_cert(example_domain, "ECDSA", time::date(2022, time::JANUARY, 1, 0, 0, 0, 0, time::utc), time::date(2122, time::JANUARY, 1, 0, 0, 0, 0, time::utc))
        {
            let err_3 = man_6.cache_put(context::background(), example_cert_key, c_3)
            if err_3 != nil {
                t_7.fatalf("man.cachePut: %v", err_3)
            }
        }
    }, verify: function(t_8: &testing::T, man_7: &Manager, leaf_1: &x509::Certificate) {
        if leaf_1.not_before.before(time::now().add(-10 * time::MINUTE)) {
            t_8.error("certificate was not reissued")
        }
    } }, struct { name: string, hello: &tls::ClientHelloInfo, domain: string, expect_error: string, prepare: (t: &testing::T, man: &Manager, s: &acmetest::CAServer) -> unit, verify: (t: &testing::T, man: &Manager, leaf: &x509::Certificate) -> unit, disable_alpn: boolean, disable_http: boolean } { name: "tokenCacheALPN", hello: client_hello_info("example.org", ALG_ECDSA), domain: "example.org", prepare: function(t_9: &testing::T, man_8: &Manager, s_6: &acmetest::CAServer) {
        let mutable man2 = test_manager(t_9)
        man2.cache = man_8.cache
        s_6.resolve_get_certificate("example.org", man2.get_certificate)
    }, disable_alpn: true }, struct { name: string, hello: &tls::ClientHelloInfo, domain: string, expect_error: string, prepare: (t: &testing::T, man: &Manager, s: &acmetest::CAServer) -> unit, verify: (t: &testing::T, man: &Manager, leaf: &x509::Certificate) -> unit, disable_alpn: boolean, disable_http: boolean } { name: "tokenCacheHTTP", hello: client_hello_info("example.org", ALG_ECDSA), domain: "example.org", prepare: function(t_10: &testing::T, man_9: &Manager, s_7: &acmetest::CAServer) {
        let mutable man2_1 = test_manager(t_10)
        man2_1.cache = man_9.cache
        s_7.resolve_handler("example.org", man2_1.http_handler(nil))
    }, disable_http: true }, struct { name: string, hello: &tls::ClientHelloInfo, domain: string, expect_error: string, prepare: (t: &testing::T, man: &Manager, s: &acmetest::CAServer) -> unit, verify: (t: &testing::T, man: &Manager, leaf: &x509::Certificate) -> unit, disable_alpn: boolean, disable_http: boolean } { name: "ecdsa", hello: client_hello_info("example.org", ALG_ECDSA), domain: "example.org", verify: function(t_11: &testing::T, man_10: &Manager, leaf_2: &x509::Certificate) {
        {
            let (_, ok_1) = try_as<&ecdsa::PublicKey>(leaf_2.public_key)
            if not ok_1 {
                t_11.error("an ECDSA client was served a non-ECDSA certificate")
            }
        }
    } }, struct { name: string, hello: &tls::ClientHelloInfo, domain: string, expect_error: string, prepare: (t: &testing::T, man: &Manager, s: &acmetest::CAServer) -> unit, verify: (t: &testing::T, man: &Manager, leaf: &x509::Certificate) -> unit, disable_alpn: boolean, disable_http: boolean } { name: "rsa", hello: client_hello_info("example.org", ALG_RSA), domain: "example.org", verify: function(t_12: &testing::T, man_11: &Manager, leaf_3: &x509::Certificate) {
        {
            let (_, ok_2) = try_as<&rsa::PublicKey>(leaf_3.public_key)
            if not ok_2 {
                t_12.error("an RSA client was served a non-RSA certificate")
            }
        }
    } }, struct { name: string, hello: &tls::ClientHelloInfo, domain: string, expect_error: string, prepare: (t: &testing::T, man: &Manager, s: &acmetest::CAServer) -> unit, verify: (t: &testing::T, man: &Manager, leaf: &x509::Certificate) -> unit, disable_alpn: boolean, disable_http: boolean } { name: "wrongCacheKeyType", hello: client_hello_info("example.org", ALG_ECDSA), domain: "example.org", prepare: function(t_13: &testing::T, man_12: &Manager, s_8: &acmetest::CAServer) {
        let c_4 = s_8.start().leaf_cert(example_domain, "RSA", time::now(), time::now().add(90 * 24 * time::HOUR))
        {
            let err_4 = man_12.cache_put(context::background(), example_cert_key, c_4)
            if err_4 != nil {
                t_13.fatalf("man.cachePut: %v", err_4)
            }
        }
    }, verify: function(t_14: &testing::T, man_13: &Manager, leaf_4: &x509::Certificate) {
        {
            let (_, ok_3) = try_as<&ecdsa::PublicKey>(leaf_4.public_key)
            if not ok_3 {
                t_14.error("an ECDSA client was served a non-ECDSA certificate")
            }
        }
        {
            let num_certs = assert_as<&MemCache>(man_13.cache).num_certs()
            if num_certs != 1 {
                t_14.errorf("found %d certificates in cache; want %d", num_certs, 1)
            }
        }
    } }, struct { name: string, hello: &tls::ClientHelloInfo, domain: string, expect_error: string, prepare: (t: &testing::T, man: &Manager, s: &acmetest::CAServer) -> unit, verify: (t: &testing::T, man: &Manager, leaf: &x509::Certificate) -> unit, disable_alpn: boolean, disable_http: boolean } { name: "almostExpiredCache", hello: client_hello_info("example.org", ALG_ECDSA), domain: "example.org", prepare: function(t_15: &testing::T, mutable man_14: &Manager, s_9: &acmetest::CAServer) {
        man_14.renew_before = 24 * time::HOUR
        let c_5 = s_9.start().leaf_cert(example_domain, "ECDSA", time::now(), time::now().add(10 * time::MINUTE))
        {
            let err_5 = man_14.cache_put(context::background(), example_cert_key, c_5)
            if err_5 != nil {
                t_15.fatalf("man.cachePut: %v", err_5)
            }
        }
    } }, struct { name: string, hello: &tls::ClientHelloInfo, domain: string, expect_error: string, prepare: (t: &testing::T, man: &Manager, s: &acmetest::CAServer) -> unit, verify: (t: &testing::T, man: &Manager, leaf: &x509::Certificate) -> unit, disable_alpn: boolean, disable_http: boolean } { name: "provideExternalAuth", hello: client_hello_info("example.org", ALG_ECDSA), domain: "example.org", prepare: function(t_16: &testing::T, mutable man_15: &Manager, s_10: &acmetest::CAServer) {
        s_10.external_account_required()
        man_15.external_account_binding = &acme::ExternalAccountBinding { kid: "test-key", key: ([byte])::with_length(32) }
    } } }
    for tt in tests {
        t.run(tt.name, function(t_17: &testing::T) {
            let mutable man_16 = test_manager(t_17)
            let s_11 = acmetest::new_ca_server(t_17)
            if not tt.disable_alpn {
                s_11.resolve_get_certificate(tt.domain, man_16.get_certificate)
            }
            if not tt.disable_http {
                s_11.resolve_handler(tt.domain, man_16.http_handler(nil))
            }
            if tt.prepare != nil {
                tt.prepare(t_17, man_16, s_11)
            }
            s_11.start()
            man_16.client = &acme::Client { directory_url_field: s_11.url() }
            let (tlscert, mutable err_6) = man_16.get_certificate(tt.hello)
            if tt.expect_error != "" {
                if err_6 == nil {
                    t_17.fatal("expected error, got certificate")
                }
                if not strings::contains(err_6.error(), tt.expect_error) {
                    t_17.errorf("got %q, expected %q", err_6, tt.expect_error)
                }
                return
            }
            if err_6 != nil {
                t_17.fatalf("man.GetCertificate: %v", err_6)
            }
            let (leaf_5, _tmp) = x509::parse_certificate(tlscert.certificate[0])
            err_6 = _tmp
            if err_6 != nil {
                t_17.fatal(err_6)
            }
            let opts = x509::VerifyOptions { dns_name: tt.domain, intermediates: x509::new_cert_pool(), roots: s_11.roots() }
            for cert in tlscert.certificate[1..] {
                let (c_6, mutable err_7) = x509::parse_certificate(cert)
                if err_7 != nil {
                    t_17.fatal(err_7)
                }
                opts.intermediates.add_cert(c_6)
            }
            {
                let (_, mutable err_8) = leaf_5.verify(opts)
                if err_8 != nil {
                    t_17.error(err_8)
                }
            }
            {
                let san = leaf_5.dns_names[0]
                if san != tt.domain {
                    t_17.errorf("got SAN %q, expected %q", san, tt.domain)
                }
            }
            if tt.verify != nil {
                tt.verify(t_17, man_16, leaf_5)
            }
        })
    }
}

export function test_get_certificate_failed_attempt(t: &testing::T) {
    let ts = httptest::new_server((function(w: http::ResponseWriter, r: &http::Request) {
        w.write_header(http::STATUS_BAD_REQUEST)
    } as http::HandlerFunc))
    defer ts.close()
    let d = create_cert_retry_after
    let f = test_did_remove_state
    defer function() {
        create_cert_retry_after = d
        test_did_remove_state = f
    }()
    create_cert_retry_after = 0
    let done = Channel<struct {}>::new()
    test_did_remove_state = function(ck: CertKey) {
        if ck != example_cert_key {
            t.errorf("testDidRemoveState: domain = %v; want %v", ck, example_cert_key)
        }
        close(done)
    }
    let man = &Manager { prompt: accept_tos, client: &acme::Client { directory_url_field: ts.url } }
    defer man.stop_renew()
    let hello = client_hello_info(example_domain, ALG_ECDSA)
    {
        let (_, err) = man.get_certificate(hello)
        if err == nil {
            t.error("GetCertificate: err is nil")
        }
    }
    done.receive()
    man.state_mu.lock()
    defer man.state_mu.unlock()
    {
        let (v, exist) = man.state[example_cert_key]
        if exist {
            t.errorf("state exists for %v: %+v", example_cert_key, v)
        }
    }
}

// TestGetCertificate_concurrent guards against a data race on certState
// fields between the goroutine performing the ACME work for a domain and
// the other goroutines waiting on the result. See golang/go#80119.
export function test_get_certificate_concurrent(t: &testing::T) {
    let m = &Manager { prompt: accept_tos, client: &acme::Client { directory_url_field: "http://127.0.0.1:1/" } }
    defer m.stop_renew()
    let start = Channel<struct {}>::new()
    let wg: sync::WaitGroup = sync::WaitGroup {}
    {
        let mutable i = 0
        while i < 64 {
            wg.add(1)
            concurrently { function() {
                defer wg.done()
                start.receive()
                m.get_certificate(client_hello_info(example_domain, ALG_ECDSA))
            }() }
            i += 1
        }
    }
    close(start)
    wg.wait()
}

export function test_revoke_failed_authz(t: &testing::T) {
    let ca = acmetest::new_ca_server(t)
    ca.challenge_types("fake-01", "fake-02")
    ca.start()
    let mutable m = test_manager(t)
    m.client = &acme::Client { directory_url_field: ca.url() }
    let (_, err) = m.get_certificate(client_hello_info("example.org", ALG_ECDSA))
    if err == nil {
        t.fatal("expected GetCertificate to fail")
    }
    let log_ticker = time::new_ticker(3 * time::SECOND)
    defer log_ticker.stop()
    loop {
        let (authz, err_1) = m.client.get_authorization(context::background(), ca.url() + "/authz/0")
        if err_1 != nil {
            t.fatal(err_1)
        }
        if authz.status == acme::STATUS_DEACTIVATED {
            return
        }
        wait race {
            log_ticker.c.receive() => {
                t.logf("still waiting on revocations")
            }
            _ => {
            }
        }
        time::sleep(50 * time::MILLISECOND)
    }
}

export function test_http_handler_default_fallback(t: &testing::T) {
    let tt = ([struct { method: string, url: string, want_code: integer, want_location: string }]) { struct { method: string, url: string, want_code: integer, want_location: string } { method: "GET", url: "http://example.org", want_code: 302, want_location: "https://example.org/" }, struct { method: string, url: string, want_code: integer, want_location: string } { method: "GET", url: "http://example.org/foo", want_code: 302, want_location: "https://example.org/foo" }, struct { method: string, url: string, want_code: integer, want_location: string } { method: "GET", url: "http://example.org/foo/bar/", want_code: 302, want_location: "https://example.org/foo/bar/" }, struct { method: string, url: string, want_code: integer, want_location: string } { method: "GET", url: "http://example.org/?a=b", want_code: 302, want_location: "https://example.org/?a=b" }, struct { method: string, url: string, want_code: integer, want_location: string } { method: "GET", url: "http://example.org/foo?a=b", want_code: 302, want_location: "https://example.org/foo?a=b" }, struct { method: string, url: string, want_code: integer, want_location: string } { method: "GET", url: "http://example.org:80/foo?a=b", want_code: 302, want_location: "https://example.org:443/foo?a=b" }, struct { method: string, url: string, want_code: integer, want_location: string } { method: "GET", url: "http://example.org:80/foo%20bar", want_code: 302, want_location: "https://example.org:443/foo%20bar" }, struct { method: string, url: string, want_code: integer, want_location: string } { method: "GET", url: "http://[2602:d1:abcd::c60a]:1234", want_code: 302, want_location: "https://[2602:d1:abcd::c60a]:443/" }, struct { method: string, url: string, want_code: integer, want_location: string } { method: "GET", url: "http://[2602:d1:abcd::c60a]", want_code: 302, want_location: "https://[2602:d1:abcd::c60a]/" }, struct { method: string, url: string, want_code: integer, want_location: string } { method: "GET", url: "http://[2602:d1:abcd::c60a]/foo?a=b", want_code: 302, want_location: "https://[2602:d1:abcd::c60a]/foo?a=b" }, struct { method: string, url: string, want_code: integer, want_location: string } { method: "HEAD", url: "http://example.org", want_code: 302, want_location: "https://example.org/" }, struct { method: string, url: string, want_code: integer, want_location: string } { method: "HEAD", url: "http://example.org/foo", want_code: 302, want_location: "https://example.org/foo" }, struct { method: string, url: string, want_code: integer, want_location: string } { method: "HEAD", url: "http://example.org/foo/bar/", want_code: 302, want_location: "https://example.org/foo/bar/" }, struct { method: string, url: string, want_code: integer, want_location: string } { method: "HEAD", url: "http://example.org/?a=b", want_code: 302, want_location: "https://example.org/?a=b" }, struct { method: string, url: string, want_code: integer, want_location: string } { method: "HEAD", url: "http://example.org/foo?a=b", want_code: 302, want_location: "https://example.org/foo?a=b" }, struct { method: string, url: string, want_code: integer, want_location: string } { method: "POST", url: "http://example.org", want_code: 400, want_location: "" }, struct { method: string, url: string, want_code: integer, want_location: string } { method: "PUT", url: "http://example.org", want_code: 400, want_location: "" }, struct { method: string, url: string, want_code: integer, want_location: string } { method: "GET", url: "http://example.org/.well-known/acme-challenge/x", want_code: 404, want_location: "" } }
    let m: Manager = Manager {}
    let h = m.http_handler(nil)
    for (i, test) in tt {
        let r = httptest::new_request(test.method, test.url, nil)
        let w = httptest::new_recorder()
        h.serve_http(w, r)
        if w.code != test.want_code {
            t.errorf("%d: w.Code = %d; want %d", i, w.code, test.want_code)
            t.errorf("%d: body: %s", i, w.body.bytes())
        }
        {
            let v = w.header().get("Location")
            if v != test.want_location {
                t.errorf("%d: Location = %q; want %q", i, v, test.want_location)
            }
        }
    }
}

export function test_account_key_cache(t: &testing::T) {
    let m = Manager { cache: new_mem_cache(t) }
    let ctx = context::background()
    let (k1, mutable err) = m.account_key(ctx)
    if err != nil {
        t.fatal(err)
    }
    let (k2, _tmp) = m.account_key(ctx)
    err = _tmp
    if err != nil {
        t.fatal(err)
    }
    if not reflect::deep_equal(k1, k2) {
        t.errorf("account keys don't match: k1 = %#v; k2 = %#v", k1, k2)
    }
}

export function test_cache(t: &testing::T) {
    let (ecdsa_key, mutable err) = ecdsa::generate_key(elliptic::p256(), rand::reader)
    if err != nil {
        t.fatal(err)
    }
    let (mutable cert, _tmp) = dummy_cert(ecdsa_key.public(), example_domain)
    err = _tmp
    if err != nil {
        t.fatal(err)
    }
    let ecdsa_cert = &tls::Certificate { certificate: ([[byte]]) { cert }, private_key: ecdsa_key }
    let (rsa_key, _tmp_1) = rsa::generate_key(rand::reader, 1024)
    err = _tmp_1
    if err != nil {
        t.fatal(err)
    }
    (cert, err) = dummy_cert(rsa_key.public(), example_domain)
    if err != nil {
        t.fatal(err)
    }
    let rsa_cert = &tls::Certificate { certificate: ([[byte]]) { cert }, private_key: rsa_key }
    let man = &Manager { cache: new_mem_cache(t) }
    defer man.stop_renew()
    let ctx = context::background()
    {
        let mutable err_1 = man.cache_put(ctx, example_cert_key, ecdsa_cert)
        if err_1 != nil {
            t.fatalf("man.cachePut: %v", err_1)
        }
    }
    {
        let mutable err_2 = man.cache_put(ctx, example_cert_key_rsa, rsa_cert)
        if err_2 != nil {
            t.fatalf("man.cachePut: %v", err_2)
        }
    }
    let (mutable res, _tmp_2) = man.cache_get(ctx, example_cert_key)
    err = _tmp_2
    if err != nil {
        t.fatalf("man.cacheGet: %v", err)
    }
    if (res == nil) or not bytes::equal(res.certificate[0], ecdsa_cert.certificate[0]) {
        t.errorf("man.cacheGet = %+v; want %+v", res, ecdsa_cert)
    }
    (res, err) = man.cache_get(ctx, example_cert_key_rsa)
    if err != nil {
        t.fatalf("man.cacheGet: %v", err)
    }
    if (res == nil) or not bytes::equal(res.certificate[0], rsa_cert.certificate[0]) {
        t.errorf("man.cacheGet = %+v; want %+v", res, rsa_cert)
    }
}

export function test_host_whitelist(t: &testing::T) {
    let policy = host_whitelist("example.com", "EXAMPLE.ORG", "*.example.net", "éÉ.com")
    let tt = ([struct { host: string, allow: boolean }]) { struct { host: string, allow: boolean } { host: "example.com", allow: true }, struct { host: string, allow: boolean } { host: "example.org", allow: true }, struct { host: string, allow: boolean } { host: "xn--9caa.com", allow: true }, struct { host: string, allow: boolean } { host: "one.example.com", allow: false }, struct { host: string, allow: boolean } { host: "two.example.org", allow: false }, struct { host: string, allow: boolean } { host: "three.example.net", allow: false }, struct { host: string, allow: boolean } { host: "dummy", allow: false } }
    for (i, test) in tt {
        let err = policy(nil, test.host)
        if (err != nil) and test.allow {
            t.errorf("%d: policy(%q): %v; want nil", i, test.host, err)
        }
        if (err == nil) and not test.allow {
            t.errorf("%d: policy(%q): nil; want an error", i, test.host)
        }
    }
}

export function test_valid_cert(t: &testing::T) {
    let (key1, mutable err) = ecdsa::generate_key(elliptic::p256(), rand::reader)
    if err != nil {
        t.fatal(err)
    }
    let (key2, _tmp) = ecdsa::generate_key(elliptic::p256(), rand::reader)
    err = _tmp
    if err != nil {
        t.fatal(err)
    }
    let (key3, _tmp_1) = rsa::generate_key(rand::reader, 1024)
    err = _tmp_1
    if err != nil {
        t.fatal(err)
    }
    let (cert1, _tmp_2) = dummy_cert(key1.public(), "example.org")
    err = _tmp_2
    if err != nil {
        t.fatal(err)
    }
    let (cert2, _tmp_3) = dummy_cert(key2.public(), "example.org")
    err = _tmp_3
    if err != nil {
        t.fatal(err)
    }
    let (cert3, _tmp_4) = dummy_cert(key3.public(), "example.org")
    err = _tmp_4
    if err != nil {
        t.fatal(err)
    }
    let now = time::now()
    let (early, _tmp_5) = date_dummy_cert(key1.public(), now.add(time::HOUR), now.add(2 * time::HOUR), "example.org")
    err = _tmp_5
    if err != nil {
        t.fatal(err)
    }
    let (expired, _tmp_6) = date_dummy_cert(key1.public(), now.add(-2 * time::HOUR), now.add(-time::HOUR), "example.org")
    err = _tmp_6
    if err != nil {
        t.fatal(err)
    }
    let tt = ([struct { ck: CertKey, key: crypto::Signer, cert: [[byte]], ok: boolean }]) { struct { ck: CertKey, key: crypto::Signer, cert: [[byte]], ok: boolean } { ck: CertKey { domain: "example.org" }, key: key1, cert: ([[byte]]) { cert1 }, ok: true }, struct { ck: CertKey, key: crypto::Signer, cert: [[byte]], ok: boolean } { ck: CertKey { domain: "example.org", is_rsa: true }, key: key3, cert: ([[byte]]) { cert3 }, ok: true }, struct { ck: CertKey, key: crypto::Signer, cert: [[byte]], ok: boolean } { ck: CertKey { domain: "example.org" }, key: key1, cert: ([[byte]]) { cert1, cert2, cert3 }, ok: true }, struct { ck: CertKey, key: crypto::Signer, cert: [[byte]], ok: boolean } { ck: CertKey { domain: "example.org" }, key: key1, cert: ([[byte]]) { cert1, ([byte]) { 1 } }, ok: false }, struct { ck: CertKey, key: crypto::Signer, cert: [[byte]], ok: boolean } { ck: CertKey { domain: "example.org" }, key: key1, cert: ([[byte]]) { ([byte]) { 1 } }, ok: false }, struct { ck: CertKey, key: crypto::Signer, cert: [[byte]], ok: boolean } { ck: CertKey { domain: "example.org" }, key: key1, cert: ([[byte]]) { cert2 }, ok: false }, struct { ck: CertKey, key: crypto::Signer, cert: [[byte]], ok: boolean } { ck: CertKey { domain: "example.org" }, key: key2, cert: ([[byte]]) { cert1 }, ok: false }, struct { ck: CertKey, key: crypto::Signer, cert: [[byte]], ok: boolean } { ck: CertKey { domain: "example.org" }, key: key1, cert: ([[byte]]) { cert3 }, ok: false }, struct { ck: CertKey, key: crypto::Signer, cert: [[byte]], ok: boolean } { ck: CertKey { domain: "example.org" }, key: key3, cert: ([[byte]]) { cert1 }, ok: false }, struct { ck: CertKey, key: crypto::Signer, cert: [[byte]], ok: boolean } { ck: CertKey { domain: "example.net" }, key: key1, cert: ([[byte]]) { cert1 }, ok: false }, struct { ck: CertKey, key: crypto::Signer, cert: [[byte]], ok: boolean } { ck: CertKey { domain: "example.org" }, key: key1, cert: ([[byte]]) { early }, ok: false }, struct { ck: CertKey, key: crypto::Signer, cert: [[byte]], ok: boolean } { ck: CertKey { domain: "example.org" }, key: key1, cert: ([[byte]]) { expired }, ok: false }, struct { ck: CertKey, key: crypto::Signer, cert: [[byte]], ok: boolean } { ck: CertKey { domain: "example.org", is_rsa: true }, key: key1, cert: ([[byte]]) { cert1 }, ok: false }, struct { ck: CertKey, key: crypto::Signer, cert: [[byte]], ok: boolean } { ck: CertKey { domain: "example.org" }, key: key3, cert: ([[byte]]) { cert3 }, ok: false } }
    for (i, test) in tt {
        let (leaf, mutable err_1) = valid_cert(test.ck, test.cert, test.key, now)
        if (err_1 != nil) and test.ok {
            t.errorf("%d: err = %v", i, err_1)
        }
        if (err_1 == nil) and not test.ok {
            t.errorf("%d: err is nil", i)
        }
        if (err_1 == nil) and test.ok and (leaf == nil) {
            t.errorf("%d: leaf is nil", i)
        }
    }
}

type CacheGetFunc = (ctx: context::Context, key: string) -> ([byte], Error)

export function (f: CacheGetFunc).get(ctx: context::Context, key: string) -> ([byte], Error) {
    return f(ctx, key)
}

export function (f: CacheGetFunc).put(ctx: context::Context, key: string, data: [byte]) -> Error {
    return fmt::errorf("unsupported Put of %q = %q", key, data)
}

export function (f: CacheGetFunc).delete(ctx: context::Context, key: string) -> Error {
    return fmt::errorf("unsupported Delete of %q", key)
}

export function test_manager_get_certificate_bogus_sni(t: &testing::T) {
    let m = Manager { prompt: accept_tos, cache: (function(ctx: context::Context, key: string) -> ([byte], Error) {
        return (nil, fmt::errorf("cache.Get of %s", key))
    } as CacheGetFunc) }
    let tests = ([struct { name: string, want_err: string }]) { struct { name: string, want_err: string } { name: "foo.com", want_err: "cache.Get of foo.com" }, struct { name: string, want_err: string } { name: "foo.com.", want_err: "cache.Get of foo.com" }, struct { name: string, want_err: string } { name: "a\\b.com", want_err: "acme/autocert: server name contains invalid character" }, struct { name: string, want_err: string } { name: "a/b.com", want_err: "acme/autocert: server name contains invalid character" }, struct { name: string, want_err: string } { name: "", want_err: "acme/autocert: missing server name" }, struct { name: string, want_err: string } { name: "foo", want_err: "acme/autocert: server name component count invalid" }, struct { name: string, want_err: string } { name: ".foo", want_err: "acme/autocert: server name component count invalid" }, struct { name: string, want_err: string } { name: "foo.", want_err: "acme/autocert: server name component count invalid" }, struct { name: string, want_err: string } { name: "fo.o", want_err: "cache.Get of fo.o" } }
    for tt in tests {
        let (_, err) = m.get_certificate(client_hello_info(tt.name, ALG_ECDSA))
        let got = fmt::sprint(err)
        if got != tt.want_err {
            t.errorf("GetCertificate(SNI = %q) = %q; want %q", tt.name, got, tt.want_err)
        }
    }
}

export function test_cert_request(t: &testing::T) {
    let (key, mutable err) = ecdsa::generate_key(elliptic::p256(), rand::reader)
    if err != nil {
        t.fatal(err)
    }
    let ext = pkix::Extension { id: asn1::ObjectIdentifier { 1, 3, 6, 1, 5, 5, 7, 1 }, value: ("dummy" as [byte]) }
    let (b, _tmp) = cert_request(key, "example.org", ([pkix::Extension]) { ext })
    err = _tmp
    if err != nil {
        t.fatalf("certRequest: %v", err)
    }
    let (r, _tmp_1) = x509::parse_certificate_request(b)
    err = _tmp_1
    if err != nil {
        t.fatalf("ParseCertificateRequest: %v", err)
    }
    let mutable found: boolean = false
    for v in r.extensions {
        if v.id.equal(ext.id) {
            found = true
            break
        }
    }
    if not found {
        t.errorf("want %v in Extensions: %v", ext, r.extensions)
    }
}

export function test_supports_ecdsa(t: &testing::T) {
    let tests = ([struct { export cipher_suites: [uint16] `json:"CipherSuites" xml:"CipherSuites,xdefault"`, export signature_schemes: [tls::SignatureScheme] `json:"SignatureSchemes" xml:"SignatureSchemes,xdefault"`, export supported_curves: [tls::CurveID] `json:"SupportedCurves" xml:"SupportedCurves,xdefault"`, ecdsa_ok: boolean }]) { struct { export cipher_suites: [uint16] `json:"CipherSuites" xml:"CipherSuites,xdefault"`, export signature_schemes: [tls::SignatureScheme] `json:"SignatureSchemes" xml:"SignatureSchemes,xdefault"`, export supported_curves: [tls::CurveID] `json:"SupportedCurves" xml:"SupportedCurves,xdefault"`, ecdsa_ok: boolean } { cipher_suites: ([uint16]) { tls::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 }, signature_schemes: nil, supported_curves: nil, ecdsa_ok: false }, struct { export cipher_suites: [uint16] `json:"CipherSuites" xml:"CipherSuites,xdefault"`, export signature_schemes: [tls::SignatureScheme] `json:"SignatureSchemes" xml:"SignatureSchemes,xdefault"`, export supported_curves: [tls::CurveID] `json:"SupportedCurves" xml:"SupportedCurves,xdefault"`, ecdsa_ok: boolean } { cipher_suites: ([uint16]) { tls::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 }, signature_schemes: nil, supported_curves: nil, ecdsa_ok: true }, struct { export cipher_suites: [uint16] `json:"CipherSuites" xml:"CipherSuites,xdefault"`, export signature_schemes: [tls::SignatureScheme] `json:"SignatureSchemes" xml:"SignatureSchemes,xdefault"`, export supported_curves: [tls::CurveID] `json:"SupportedCurves" xml:"SupportedCurves,xdefault"`, ecdsa_ok: boolean } { cipher_suites: ([uint16]) { tls::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 }, signature_schemes: ([tls::SignatureScheme]) { tls::PKCS1_WITH_SHA256, tls::ECDSA_WITH_P256_AND_SHA256 }, supported_curves: nil, ecdsa_ok: false }, struct { export cipher_suites: [uint16] `json:"CipherSuites" xml:"CipherSuites,xdefault"`, export signature_schemes: [tls::SignatureScheme] `json:"SignatureSchemes" xml:"SignatureSchemes,xdefault"`, export supported_curves: [tls::CurveID] `json:"SupportedCurves" xml:"SupportedCurves,xdefault"`, ecdsa_ok: boolean } { cipher_suites: ([uint16]) { tls::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 }, signature_schemes: ([tls::SignatureScheme]) { tls::PKCS1_WITH_SHA256 }, supported_curves: nil, ecdsa_ok: false }, struct { export cipher_suites: [uint16] `json:"CipherSuites" xml:"CipherSuites,xdefault"`, export signature_schemes: [tls::SignatureScheme] `json:"SignatureSchemes" xml:"SignatureSchemes,xdefault"`, export supported_curves: [tls::CurveID] `json:"SupportedCurves" xml:"SupportedCurves,xdefault"`, ecdsa_ok: boolean } { cipher_suites: ([uint16]) { tls::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 }, signature_schemes: ([tls::SignatureScheme]) { tls::PKCS1_WITH_SHA256, tls::ECDSA_WITH_P256_AND_SHA256 }, supported_curves: nil, ecdsa_ok: true }, struct { export cipher_suites: [uint16] `json:"CipherSuites" xml:"CipherSuites,xdefault"`, export signature_schemes: [tls::SignatureScheme] `json:"SignatureSchemes" xml:"SignatureSchemes,xdefault"`, export supported_curves: [tls::CurveID] `json:"SupportedCurves" xml:"SupportedCurves,xdefault"`, ecdsa_ok: boolean } { cipher_suites: ([uint16]) { tls::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 }, signature_schemes: ([tls::SignatureScheme]) { tls::PKCS1_WITH_SHA256, tls::ECDSA_WITH_P256_AND_SHA256 }, supported_curves: ([tls::CurveID]) { tls::CURVE_P521 }, ecdsa_ok: false }, struct { export cipher_suites: [uint16] `json:"CipherSuites" xml:"CipherSuites,xdefault"`, export signature_schemes: [tls::SignatureScheme] `json:"SignatureSchemes" xml:"SignatureSchemes,xdefault"`, export supported_curves: [tls::CurveID] `json:"SupportedCurves" xml:"SupportedCurves,xdefault"`, ecdsa_ok: boolean } { cipher_suites: ([uint16]) { tls::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 }, signature_schemes: ([tls::SignatureScheme]) { tls::PKCS1_WITH_SHA256, tls::ECDSA_WITH_P256_AND_SHA256 }, supported_curves: ([tls::CurveID]) { tls::CURVE_P256, tls::CURVE_P521 }, ecdsa_ok: true } }
    for (i, tt) in tests {
        let result = supports_ecdsa(&tls::ClientHelloInfo { cipher_suites: tt.cipher_suites, signature_schemes: tt.signature_schemes, supported_curves: tt.supported_curves })
        if result != tt.ecdsa_ok {
            t.errorf("%d: supportsECDSA = %v; want %v", i, result, tt.ecdsa_ok)
        }
    }
}

export function test_end_to_end_alpn(t: &testing::T) {
    const DOMAIN = "example.org"
    let ca = acmetest::new_ca_server(t).start()
    let m = &Manager { prompt: accept_tos, client: &acme::Client { directory_url_field: ca.url() } }
    let mutable us = httptest::new_unstarted_server((function(w: http::ResponseWriter, r: &http::Request) {
        w.write(("OK" as [byte]))
    } as http::HandlerFunc))
    us.tls = &tls::Config { next_protos: ([string]) { "http/1.1", acme::ALPN_PROTO }, get_certificate: function(hello: &tls::ClientHelloInfo) -> (&tls::Certificate, Error) {
        let (cert, err) = m.get_certificate(hello)
        if err != nil {
            t.errorf("m.GetCertificate: %v", err)
        }
        return (cert, err)
    } }
    us.start_tls()
    defer us.close()
    ca.resolve(DOMAIN, strings::trim_prefix(us.url, "https://"))
    let tr = &http::Transport { tls_client_config: &tls::Config { root_c_as: ca.roots(), server_name: DOMAIN } }
    let client = &http::Client { transport: tr }
    let (res, mutable err_1) = client.get(us.url)
    if err_1 != nil {
        t.fatal(err_1)
    }
    defer res.body.close()
    let (b, _tmp) = io::read_all(res.body)
    err_1 = _tmp
    if err_1 != nil {
        t.fatal(err_1)
    }
    {
        let v = (b as string)
        if v != "OK" {
            t.errorf("user server response: %q; want 'OK'", v)
        }
    }
}

export function test_end_to_end_http(t: &testing::T) {
    const DOMAIN = "example.org"
    let ca = acmetest::new_ca_server(t).challenge_types("http-01").start()
    let mutable m = test_manager(t)
    m.client = &acme::Client { directory_url_field: ca.url() }
    let s = httptest::new_server(m.http_handler(nil))
    defer s.close()
    let mutable ss = httptest::new_unstarted_server((function(w: http::ResponseWriter, r: &http::Request) {
        w.write(("OK" as [byte]))
    } as http::HandlerFunc))
    ss.tls = &tls::Config { next_protos: ([string]) { "http/1.1", acme::ALPN_PROTO }, get_certificate: function(hello: &tls::ClientHelloInfo) -> (&tls::Certificate, Error) {
        let (cert, err) = m.get_certificate(hello)
        if err != nil {
            t.errorf("m.GetCertificate: %v", err)
        }
        return (cert, err)
    } }
    ss.start_tls()
    defer ss.close()
    ca.resolve(DOMAIN, strings::trim_prefix(s.url, "http://"))
    let tr = &http::Transport { tls_client_config: &tls::Config { root_c_as: ca.roots(), server_name: DOMAIN } }
    let client = &http::Client { transport: tr }
    let (res, mutable err_1) = client.get(ss.url)
    if err_1 != nil {
        t.fatal(err_1)
    }
    defer res.body.close()
    let (b, _tmp) = io::read_all(res.body)
    err_1 = _tmp
    if err_1 != nil {
        t.fatal(err_1)
    }
    {
        let v = (b as string)
        if v != "OK" {
            t.errorf("user server response: %q; want 'OK'", v)
        }
    }
}
