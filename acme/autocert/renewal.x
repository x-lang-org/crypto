// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module autocert

import context
import crypto
import sync
import time

// domainRenewal tracks the state used by the periodic timers
// renewing a single domain's cert.
struct DomainRenewal {
    m: &Manager,
    ck: CertKey,
    key: crypto::Signer,
    timer_mu: sync::Mutex,
    timer: &time::Timer,
    timer_close: Channel<struct {}>,
}

// start starts a cert renewal timer at the time
// defined by the certificate expiration time exp.
//
// If the timer is already started, calling start is a noop.
function (mutable dr: &DomainRenewal).start(not_before: time::Time, not_after: time::Time) {
    dr.timer_mu.lock()
    defer dr.timer_mu.unlock()
    if dr.timer != nil {
        return
    }
    dr.timer = time::after_func(dr.next(not_before, not_after), dr.renew)
}

// stop stops the cert renewal timer and waits for any in-flight calls to renew
// to complete. If the timer is already stopped, calling stop is a noop.
function (mutable dr: &DomainRenewal).stop() {
    dr.timer_mu.lock()
    defer dr.timer_mu.unlock()
    loop {
        if dr.timer == nil {
            return
        }
        if dr.timer.stop() {
            dr.timer = nil
            return
        } else {
            let timer_close = Channel<struct {}>::new()
            dr.timer_close = timer_close
            dr.timer_mu.unlock()
            timer_close.receive()
            dr.timer_mu.lock()
        }
    }
}

// renew is called periodically by a timer.
// The first renew call is kicked off by dr.start.
function (mutable dr: &DomainRenewal).renew() {
    dr.timer_mu.lock()
    defer dr.timer_mu.unlock()
    if dr.timer_close != nil {
        close(dr.timer_close)
        (dr.timer, dr.timer_close) = (nil, nil)
        return
    }
    let (ctx, cancel) = context::with_timeout(context::background(), 10 * time::MINUTE)
    defer cancel()
    let (mutable next, err) = dr.do(ctx)
    if err != nil {
        next = time::HOUR / 2
        next += (pseudo_rand.int63n((next as int64)) as time::Duration)
    }
    test_did_renew_loop(next, err)
    dr.timer = time::after_func(next, dr.renew)
}

// updateState locks and replaces the relevant Manager.state item with the given
// state. It additionally updates dr.key with the given state's key.
function (mutable dr: &DomainRenewal).update_state(state: &CertState) {
    dr.m.state_mu.lock()
    defer dr.m.state_mu.unlock()
    dr.key = state.key
    dr.m.state[dr.ck] = state
}

// do is similar to Manager.createCert but it doesn't lock a Manager.state item.
// Instead, it requests a new certificate independently and, upon success,
// replaces dr.m.state item with a new one and updates cache for the given domain.
//
// It may lock and update the Manager.state if the expiration date of the currently
// cached cert is far enough in the future.
//
// The returned value is a time interval after which the renewal should occur again.
function (dr: &DomainRenewal).do(ctx: context::Context) -> (time::Duration, Error) {
    {
        let (tlscert, mutable err) = dr.m.cache_get(ctx, dr.ck)
        if err == nil {
            let next = dr.next(tlscert.leaf.not_before, tlscert.leaf.not_after)
            if next > 0 {
                let (signer, ok) = try_as<crypto::Signer>(tlscert.private_key)
                if ok {
                    let state = &CertState { key: signer, cert: tlscert.certificate, leaf: tlscert.leaf }
                    dr.update_state(state)
                    return (next, nil)
                }
            }
        }
    }
    let (der, leaf, mutable err_1) = dr.m.authorized_cert(ctx, dr.key, dr.ck)
    if err_1 != nil {
        return (0, err_1)
    }
    let state_1 = &CertState { key: dr.key, cert: der, leaf: leaf }
    let (tlscert_1, _tmp) = state_1.tlscert()
    err_1 = _tmp
    if err_1 != nil {
        return (0, err_1)
    }
    {
        let mutable err_2 = dr.m.cache_put(ctx, dr.ck, tlscert_1)
        if err_2 != nil {
            return (0, err_2)
        }
    }
    dr.update_state(state_1)
    return (dr.next(leaf.not_before, leaf.not_after), nil)
}

// next returns the wait time before the next renewal should start.
// If manager.RenewBefore is set, it uses that capped at 30 days,
// otherwise it uses a default of 1/3 of the cert lifetime.
// It builds in a jitter of 10% of the renew threshold, capped at 1 hour.
function (dr: &DomainRenewal).next(not_before: time::Time, not_after: time::Time) -> time::Duration {
    let mutable threshold = min(not_after.sub(not_before) / 3, 30 * 24 * time::HOUR)
    if dr.m.renew_before > 0 {
        threshold = min(dr.m.renew_before, 30 * 24 * time::HOUR)
    }
    let max_jitter = min(threshold / 10, time::HOUR)
    let jitter = pseudo_rand.int63n((max_jitter as int64))
    let renew_at = not_after.add(-(threshold - (jitter as time::Duration)))
    let renew_wait = renew_at.sub(dr.m.now())
    return max(0, renew_wait)
}

let mutable test_did_renew_loop = function(next: time::Duration, err: Error) {
}
