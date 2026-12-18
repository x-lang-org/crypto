// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module autocert

import context
import crypto
import crypto.ecdsa
import testing
import time
import "golang.org/x/crypto/acme"
import "golang.org/x/crypto/acme/autocert/internal/acmetest"

export function test_renewal_next(t: &testing::T) {
    let now = time::now()
    let now_fn = function() -> time::Time {
        return now
    }
    let tt = ([struct { name: string, renew_before: time::Duration, not_before: time::Time, valid_for: time::Duration, wait_min: time::Duration, wait_max: time::Duration }]) { struct { name: string, renew_before: time::Duration, not_before: time::Time, valid_for: time::Duration, wait_min: time::Duration, wait_max: time::Duration } { name: "default renewal, 1h cert, valid", renew_before: 0, not_before: now, valid_for: time::HOUR, wait_min: 40 * time::MINUTE, wait_max: 50 * time::MINUTE }, struct { name: string, renew_before: time::Duration, not_before: time::Time, valid_for: time::Duration, wait_min: time::Duration, wait_max: time::Duration } { name: "default renewal, 1h cert, should renew", renew_before: 0, not_before: now.add(-50 * time::MINUTE), valid_for: time::HOUR, wait_min: 0, wait_max: 0 }, struct { name: string, renew_before: time::Duration, not_before: time::Time, valid_for: time::Duration, wait_min: time::Duration, wait_max: time::Duration } { name: "default renewal, 1h cert, expired", renew_before: 0, not_before: now.add(-400 * 24 * time::HOUR), valid_for: time::HOUR, wait_min: 0, wait_max: 0 }, struct { name: string, renew_before: time::Duration, not_before: time::Time, valid_for: time::Duration, wait_min: time::Duration, wait_max: time::Duration } { name: "default renewal, 6d cert, valid", renew_before: 0, not_before: now, valid_for: 6 * 24 * time::HOUR, wait_min: 4 * 24 * time::HOUR, wait_max: ((4 * 24) + 1) * time::HOUR }, struct { name: string, renew_before: time::Duration, not_before: time::Time, valid_for: time::Duration, wait_min: time::Duration, wait_max: time::Duration } { name: "default renewal, 6d cert, should renew", renew_before: 0, not_before: now.add(-5 * 24 * time::HOUR), valid_for: 6 * 24 * time::HOUR, wait_min: 0, wait_max: 0 }, struct { name: string, renew_before: time::Duration, not_before: time::Time, valid_for: time::Duration, wait_min: time::Duration, wait_max: time::Duration } { name: "default renewal, 6d cert, expired", renew_before: 0, not_before: now.add(-400 * 24 * time::HOUR), valid_for: 6 * 24 * time::HOUR, wait_min: 0, wait_max: 0 }, struct { name: string, renew_before: time::Duration, not_before: time::Time, valid_for: time::Duration, wait_min: time::Duration, wait_max: time::Duration } { name: "default renewal, 90d cert, valid", renew_before: 0, not_before: now, valid_for: 90 * 24 * time::HOUR, wait_min: 60 * 24 * time::HOUR, wait_max: ((60 * 24) + 1) * time::HOUR }, struct { name: string, renew_before: time::Duration, not_before: time::Time, valid_for: time::Duration, wait_min: time::Duration, wait_max: time::Duration } { name: "default renewal, 90d cert, should renew", renew_before: 0, not_before: now.add(-70 * 24 * time::HOUR), valid_for: 90 * 24 * time::HOUR, wait_min: 0, wait_max: 0 }, struct { name: string, renew_before: time::Duration, not_before: time::Time, valid_for: time::Duration, wait_min: time::Duration, wait_max: time::Duration } { name: "default renewal, 90d cert, expired", renew_before: 0, not_before: now.add(-400 * 24 * time::HOUR), valid_for: 90 * 24 * time::HOUR, wait_min: 0, wait_max: 0 }, struct { name: string, renew_before: time::Duration, not_before: time::Time, valid_for: time::Duration, wait_min: time::Duration, wait_max: time::Duration } { name: "default renewal, 398d cert, valid", renew_before: 0, not_before: now, valid_for: 398 * 24 * time::HOUR, wait_min: (368 * 24) * time::HOUR, wait_max: ((368 * 24) + 1) * time::HOUR }, struct { name: string, renew_before: time::Duration, not_before: time::Time, valid_for: time::Duration, wait_min: time::Duration, wait_max: time::Duration } { name: "default renewal, 398d cert, should renew", renew_before: 0, not_before: now.add(-378 * 24 * time::HOUR), valid_for: 398 * 24 * time::HOUR, wait_min: 0, wait_max: 0 }, struct { name: string, renew_before: time::Duration, not_before: time::Time, valid_for: time::Duration, wait_min: time::Duration, wait_max: time::Duration } { name: "default renewal, 398d cert, expired", renew_before: 0, not_before: now.add(-400 * 24 * time::HOUR), valid_for: 398 * 24 * time::HOUR, wait_min: 0, wait_max: 0 }, struct { name: string, renew_before: time::Duration, not_before: time::Time, valid_for: time::Duration, wait_min: time::Duration, wait_max: time::Duration } { name: "7d renewal, 90d cert, valid", renew_before: 7 * 24 * time::HOUR, not_before: now, valid_for: 90 * 24 * time::HOUR, wait_min: 83 * 24 * time::HOUR, wait_max: ((83 * 24) + 1) * time::HOUR }, struct { name: string, renew_before: time::Duration, not_before: time::Time, valid_for: time::Duration, wait_min: time::Duration, wait_max: time::Duration } { name: "7d renewal, 90d cert, should not renew", renew_before: 7 * 24 * time::HOUR, not_before: now.add(-70 * 24 * time::HOUR), valid_for: 90 * 24 * time::HOUR, wait_min: 13 * 24 * time::HOUR, wait_max: ((13 * 24) + 1) * time::HOUR }, struct { name: string, renew_before: time::Duration, not_before: time::Time, valid_for: time::Duration, wait_min: time::Duration, wait_max: time::Duration } { name: "7d renewal, 90d cert, should renew", renew_before: 7 * 24 * time::HOUR, not_before: now.add(-85 * 24 * time::HOUR), valid_for: 90 * 24 * time::HOUR, wait_min: 0, wait_max: 0 }, struct { name: string, renew_before: time::Duration, not_before: time::Time, valid_for: time::Duration, wait_min: time::Duration, wait_max: time::Duration } { name: "7d renewal, 90d cert, expired", renew_before: 7 * 24 * time::HOUR, not_before: now.add(-400 * 24 * time::HOUR), valid_for: 90 * 24 * time::HOUR, wait_min: 0, wait_max: 0 } }
    for test in tt {
        t.run(test.name, function(t_1: &testing::T) {
            let dr = &DomainRenewal { m: &Manager { renew_before: test.renew_before, now_func: now_fn } }
            defer dr.m.stop_renew()
            let next = dr.next(test.not_before, test.not_before.add(test.valid_for))
            if (next < test.wait_min) or (next > test.wait_max) {
                t_1.errorf("expected wait time: %v <= %v <= %v", test.wait_min, next, test.wait_max)
            }
        })
    }
}

export function test_renew_from_cache(t: &testing::T) {
    let mutable man = test_manager(t)
    man.renew_before = 24 * time::HOUR
    let ca = acmetest::new_ca_server(t).start()
    ca.resolve_get_certificate(example_domain, man.get_certificate)
    man.client = &acme::Client { directory_url_field: ca.url() }
    let now = time::now()
    let c = ca.leaf_cert(example_domain, "ECDSA", now.add(-2 * time::HOUR), now.add(time::MINUTE))
    {
        let mutable err = man.cache_put(context::background(), example_cert_key, c)
        if err != nil {
            t.fatal(err)
        }
    }
    defer function() {
        man.stop_renew()
        test_did_renew_loop = function(next: time::Duration, err_1: Error) {
        }
    }()
    let mutable renewed = Channel<boolean>::new(1)
    test_did_renew_loop = function(next_1: time::Duration, mutable err_2: Error) {
        defer function() {
            wait race {
                renewed.send(true) => {
                }
                _ => {
                }
            }
        }()
        if err_2 != nil {
            t.errorf("testDidRenewLoop: %v", err_2)
        }
        let future = 88 * 24 * time::HOUR
        if next_1 < future {
            t.errorf("testDidRenewLoop: next = %v; want >= %v", next_1, future)
        }
        let after = time::now().add(future)
        let (mutable tlscert, _tmp) = man.cache_get(context::background(), example_cert_key)
        err_2 = _tmp
        if err_2 != nil {
            t.errorf("man.cacheGet: %v", err_2)
            return
        }
        if not tlscert.leaf.not_after.after(after) {
            t.errorf("cache leaf.NotAfter = %v; want > %v", tlscert.leaf.not_after, after)
        }
        man.state_mu.lock()
        defer man.state_mu.unlock()
        let s = man.state[example_cert_key]
        if s == nil {
            t.errorf("m.state[%q] is nil", example_cert_key)
            return
        }
        (tlscert, err_2) = s.tlscert()
        if err_2 != nil {
            t.errorf("s.tlscert: %v", err_2)
            return
        }
        if not tlscert.leaf.not_after.after(after) {
            t.errorf("state leaf.NotAfter = %v; want > %v", tlscert.leaf.not_after, after)
        }
    }
    let hello = client_hello_info(example_domain, ALG_ECDSA)
    {
        let (_, mutable err_3) = man.get_certificate(hello)
        if err_3 != nil {
            t.fatal(err_3)
        }
    }
    renewed.receive()
}

export function test_renew_from_cache_already_renewed(t: &testing::T) {
    let ca = acmetest::new_ca_server(t).start()
    let mutable man = test_manager(t)
    man.renew_before = 24 * time::HOUR
    man.client = &acme::Client { directory_url_field: "invalid" }
    let now = time::now()
    let new_cert = ca.leaf_cert(example_domain, "ECDSA", now.add(-2 * time::HOUR), now.add(time::HOUR * 24 * 90))
    {
        let mutable err = man.cache_put(context::background(), example_cert_key, new_cert)
        if err != nil {
            t.fatal(err)
        }
    }
    let (new_leaf, mutable err_1) = valid_cert(example_cert_key, new_cert.certificate, assert_as<crypto::Signer>(new_cert.private_key), now)
    if err_1 != nil {
        t.fatal(err_1)
    }
    let old_cert = ca.leaf_cert(example_domain, "ECDSA", now.add(-2 * time::HOUR), now.add(time::MINUTE))
    let (old_leaf, _tmp) = valid_cert(example_cert_key, old_cert.certificate, assert_as<crypto::Signer>(old_cert.private_key), now)
    err_1 = _tmp
    if err_1 != nil {
        t.fatal(err_1)
    }
    man.state_mu.lock()
    if man.state == nil {
        man.state = ({CertKey: &CertState})::new()
    }
    let s = &CertState { key: assert_as<crypto::Signer>(old_cert.private_key), cert: old_cert.certificate, leaf: old_leaf }
    man.state[example_cert_key] = s
    man.state_mu.unlock()
    defer function() {
        man.stop_renew()
        test_did_renew_loop = function(next: time::Duration, err_2: Error) {
        }
    }()
    let mutable renewed = Channel<boolean>::new(1)
    test_did_renew_loop = function(next_1: time::Duration, mutable err_3: Error) {
        defer function() {
            wait race {
                renewed.send(true) => {
                }
                _ => {
                }
            }
        }()
        if err_3 != nil {
            t.errorf("testDidRenewLoop: %v", err_3)
        }
        let future = 88 * 24 * time::HOUR
        if next_1 < future {
            t.errorf("testDidRenewLoop: next = %v; want >= %v", next_1, future)
        }
        let (mutable tlscert, _tmp_1) = man.cache_get(context::background(), example_cert_key)
        err_3 = _tmp_1
        if err_3 != nil {
            t.errorf("man.cacheGet: %v", err_3)
            return
        }
        if not tlscert.leaf.not_after.equal(new_leaf.not_after) {
            t.errorf("cache leaf.NotAfter = %v; want == %v", tlscert.leaf.not_after, new_leaf.not_after)
        }
        man.state_mu.lock()
        defer man.state_mu.unlock()
        let s_1 = man.state[example_cert_key]
        if s_1 == nil {
            t.errorf("m.state[%q] is nil", example_cert_key)
            return
        }
        let state_key = assert_as<&ecdsa::PublicKey>(s_1.key.public())
        if not state_key.equal(new_leaf.public_key) {
            t.error("state key was not updated from cache")
            return
        }
        (tlscert, err_3) = s_1.tlscert()
        if err_3 != nil {
            t.errorf("s.tlscert: %v", err_3)
            return
        }
        if not tlscert.leaf.not_after.equal(new_leaf.not_after) {
            t.errorf("state leaf.NotAfter = %v; want == %v", tlscert.leaf.not_after, new_leaf.not_after)
        }
    }
    let mutable hello = client_hello_info(example_domain, ALG_ECDSA)
    let (mutable tlscert_1, _tmp_2) = man.get_certificate(hello)
    err_1 = _tmp_2
    if err_1 != nil {
        t.fatal(err_1)
    }
    if not old_leaf.not_after.equal(tlscert_1.leaf.not_after) {
        t.errorf("state leaf.NotAfter = %v; want == %v", tlscert_1.leaf.not_after, old_leaf.not_after)
    }
    man.start_renew(example_cert_key, s.key, s.leaf.not_before, s.leaf.not_after)
    renewed.receive()
    function() {
        man.renewal_mu.lock()
        defer man.renewal_mu.unlock()
        let r = man.renewal[example_cert_key]
        if r == nil {
            t.errorf("m.renewal[%q] is nil", example_cert_key)
            return
        }
        let renewal_key = assert_as<&ecdsa::PublicKey>(r.key.public())
        if not renewal_key.equal(new_leaf.public_key) {
            t.error("renewal private key was not updated from cache")
        }
    }()
    hello = client_hello_info(example_domain, ALG_ECDSA)
    (tlscert_1, err_1) = man.get_certificate(hello)
    if err_1 != nil {
        t.fatal(err_1)
    }
    if not new_leaf.not_after.equal(tlscert_1.leaf.not_after) {
        t.errorf("state leaf.NotAfter = %v; want == %v", tlscert_1.leaf.not_after, new_leaf.not_after)
    }
}
