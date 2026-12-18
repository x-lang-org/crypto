// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module chacha20poly1305

import bytes
import crypto.cipher
import crypto.rand as cryptorand
import encoding.hex
import fmt
import math.rand as mathrand
import strconv
import testing

export function test_vectors(t: &testing::T) {
    for (i, test) in chacha20_poly1305_tests {
        let (key, _) = hex::decode_string(test.key)
        let (mutable nonce, _) = hex::decode_string(test.nonce)
        let (mutable ad, _) = hex::decode_string(test.aad)
        let (plaintext, _) = hex::decode_string(test.plaintext)
        let mutable aead: cipher::AEAD = nil
        let mutable err: Error = nil
        when nonce.length() is {
            NONCE_SIZE => {
                (aead, err) = new(key)
            }
            NONCE_SIZE_X => {
                (aead, err) = new_x(key)
            }
            _ => {
                t.fatalf("#%d: wrong nonce length: %d", i, nonce.length())
            }
        }
        if err != nil {
            t.fatal(err)
        }
        let mutable ct = aead.seal(nil, nonce, plaintext, ad)
        {
            let ct_hex = hex::encode_to_string(ct)
            if ct_hex != test.out {
                t.errorf("#%d: got %s, want %s", i, ct_hex, test.out)
                continue
            }
        }
        let (plaintext2, _tmp) = aead.open(nil, nonce, ct, ad)
        err = _tmp
        if err != nil {
            t.errorf("#%d: Open failed", i)
            continue
        }
        if not bytes::equal(plaintext, plaintext2) {
            t.errorf("#%d: plaintext's don't match: got %x vs %x", i, plaintext2, plaintext)
            continue
        }
        if ad.length() > 0 {
            let alter_ad_idx = mathrand::intn(ad.length())
            ad[alter_ad_idx] ^= 0x80
            {
                let (_, mutable err_1) = aead.open(nil, nonce, ct, ad)
                if err_1 == nil {
                    t.errorf("#%d: Open was successful after altering additional data", i)
                }
            }
            ad[alter_ad_idx] ^= 0x80
        }
        let alter_nonce_idx = mathrand::intn(aead.nonce_size())
        nonce[alter_nonce_idx] ^= 0x80
        {
            let (_, mutable err_2) = aead.open(nil, nonce, ct, ad)
            if err_2 == nil {
                t.errorf("#%d: Open was successful after altering nonce", i)
            }
        }
        nonce[alter_nonce_idx] ^= 0x80
        let alter_ct_idx = mathrand::intn(ct.length())
        ct[alter_ct_idx] ^= 0x80
        {
            let (_, mutable err_3) = aead.open(nil, nonce, ct, ad)
            if err_3 == nil {
                t.errorf("#%d: Open was successful after altering ciphertext", i)
            }
        }
        ct[alter_ct_idx] ^= 0x80
    }
}

export function test_random(t: &testing::T) {
    let f = function(t_1: &testing::T, nonce_size: integer) {
        {
            let mutable i = 0
            while i < 256 {
                let mutable nonce = ([byte])::with_length(nonce_size)
                let key: [byte; 32] = ([byte; 32])::zero()
                let al = mathrand::intn(128)
                let pl = mathrand::intn(16384)
                let mutable ad = ([byte])::with_length(al)
                let plaintext = ([byte])::with_length(pl)
                cryptorand::read(key[..])
                cryptorand::read(nonce[..])
                cryptorand::read(ad)
                cryptorand::read(plaintext)
                let mutable aead: cipher::AEAD = nil
                let mutable err: Error = nil
                when nonce.length() is {
                    NONCE_SIZE => {
                        (aead, err) = new(key[..])
                    }
                    NONCE_SIZE_X => {
                        (aead, err) = new_x(key[..])
                    }
                    _ => {
                        t_1.fatalf("#%d: wrong nonce length: %d", i, nonce.length())
                    }
                }
                if err != nil {
                    t_1.fatal(err)
                }
                let mutable ct = aead.seal(nil, nonce[..], plaintext, ad)
                let (plaintext2, _tmp) = aead.open(nil, nonce[..], ct, ad)
                err = _tmp
                if err != nil {
                    t_1.errorf("Random #%d: Open failed", i)
                    i += 1
                    continue
                }
                if not bytes::equal(plaintext, plaintext2) {
                    t_1.errorf("Random #%d: plaintext's don't match: got %x vs %x", i, plaintext2, plaintext)
                    i += 1
                    continue
                }
                if ad.length() > 0 {
                    let alter_ad_idx = mathrand::intn(ad.length())
                    ad[alter_ad_idx] ^= 0x80
                    {
                        let (_, mutable err_1) = aead.open(nil, nonce[..], ct, ad)
                        if err_1 == nil {
                            t_1.errorf("Random #%d: Open was successful after altering additional data", i)
                        }
                    }
                    ad[alter_ad_idx] ^= 0x80
                }
                let alter_nonce_idx = mathrand::intn(aead.nonce_size())
                nonce[alter_nonce_idx] ^= 0x80
                {
                    let (_, mutable err_2) = aead.open(nil, nonce[..], ct, ad)
                    if err_2 == nil {
                        t_1.errorf("Random #%d: Open was successful after altering nonce", i)
                    }
                }
                nonce[alter_nonce_idx] ^= 0x80
                let alter_ct_idx = mathrand::intn(ct.length())
                ct[alter_ct_idx] ^= 0x80
                {
                    let (_, mutable err_3) = aead.open(nil, nonce[..], ct, ad)
                    if err_3 == nil {
                        t_1.errorf("Random #%d: Open was successful after altering ciphertext", i)
                    }
                }
                ct[alter_ct_idx] ^= 0x80
                i += 1
            }
        }
    }
    t.run("Standard", function(t_2: &testing::T) {
        f(t_2, NONCE_SIZE)
    })
    t.run("X", function(t_3: &testing::T) {
        f(t_3, NONCE_SIZE_X)
    })
}

function benchmark_cha_cha20_poly1305_seal(b: &testing::B, buf: [byte], nonce_size: integer) {
    b.report_allocs()
    b.set_bytes((buf.length() as int64))
    let key: [byte; 32] = ([byte; 32])::zero()
    let nonce = ([byte])::with_length(nonce_size)
    let ad: [byte; 13] = ([byte; 13])::zero()
    let mutable out: [byte] = nil
    let mutable aead: cipher::AEAD = nil
    when nonce.length() is {
        NONCE_SIZE => {
            (aead, _) = new(key[..])
        }
        NONCE_SIZE_X => {
            (aead, _) = new_x(key[..])
        }
    }
    b.reset_timer()
    {
        let mutable i = 0
        while i < b.n {
            out = aead.seal(out[..<0], nonce[..], buf[..], ad[..])
            i += 1
        }
    }
}

function benchmark_cha_cha20_poly1305_open(b: &testing::B, buf: [byte], nonce_size: integer) {
    b.report_allocs()
    b.set_bytes((buf.length() as int64))
    let key: [byte; 32] = ([byte; 32])::zero()
    let nonce = ([byte])::with_length(nonce_size)
    let ad: [byte; 13] = ([byte; 13])::zero()
    let mutable ct: [byte] = nil
    let mutable out: [byte] = nil
    let mutable aead: cipher::AEAD = nil
    when nonce.length() is {
        NONCE_SIZE => {
            (aead, _) = new(key[..])
        }
        NONCE_SIZE_X => {
            (aead, _) = new_x(key[..])
        }
    }
    ct = aead.seal(ct[..<0], nonce[..], buf[..], ad[..])
    b.reset_timer()
    {
        let mutable i = 0
        while i < b.n {
            (out, _) = aead.open(out[..<0], nonce[..], ct[..], ad[..])
            i += 1
        }
    }
}

export function benchmark_chacha20_poly1305(b: &testing::B) {
    for length in ([integer]) { 64, 1350, 8 * 1024 } {
        b.run("Open-" + strconv::itoa(length), function(b_1: &testing::B) {
            benchmark_cha_cha20_poly1305_open(b_1, ([byte])::with_length(length), NONCE_SIZE)
        })
        b.run("Seal-" + strconv::itoa(length), function(b_2: &testing::B) {
            benchmark_cha_cha20_poly1305_seal(b_2, ([byte])::with_length(length), NONCE_SIZE)
        })
        b.run("Open-" + strconv::itoa(length) + "-X", function(b_3: &testing::B) {
            benchmark_cha_cha20_poly1305_open(b_3, ([byte])::with_length(length), NONCE_SIZE_X)
        })
        b.run("Seal-" + strconv::itoa(length) + "-X", function(b_4: &testing::B) {
            benchmark_cha_cha20_poly1305_seal(b_4, ([byte])::with_length(length), NONCE_SIZE_X)
        })
    }
}

export function example_new_x() {
    let key = ([byte])::with_length(KEY_SIZE)
    {
        let (_, err) = cryptorand::read(key)
        if err != nil {
            panic(err)
        }
    }
    let (aead, err_1) = new_x(key)
    if err_1 != nil {
        panic(err_1)
    }
    let mutable encrypted_msg: [byte] = nil
    {
        let msg = ("Gophers, gophers, gophers everywhere!" as [byte])
        let nonce = ([byte])::with_length_and_capacity(aead.nonce_size(), aead.nonce_size() + msg.length() + aead.overhead())
        {
            let (_, err_2) = cryptorand::read(nonce)
            if err_2 != nil {
                panic(err_2)
            }
        }
        encrypted_msg = aead.seal(nonce, nonce, msg, nil)
    }
    {
        if encrypted_msg.length() < aead.nonce_size() {
            panic("ciphertext too short")
        }
        let (nonce_1, ciphertext) = (encrypted_msg[..<aead.nonce_size()], encrypted_msg[aead.nonce_size()..])
        let (plaintext, err_3) = aead.open(nil, nonce_1, ciphertext, nil)
        if err_3 != nil {
            panic(err_3)
        }
        fmt::printf("%s\n", plaintext)
    }
}
