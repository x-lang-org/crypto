// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package poly1305 implements Poly1305 one-time message authentication code as
// specified in https://cr.yp.to/mac/poly1305-20050329.pdf.
//
// Poly1305 is a fast, one-time authentication function. It is infeasible for an
// attacker to generate an authenticator for a message without the key. However, a
// key must only be used for a single message. Authenticating two different
// messages with the same key allows an attacker to forge authenticators for other
// messages with the same key.
//
// Poly1305 was originally coupled with AES in order to make Poly1305-AES. AES was
// used with a fixed key in order to generate one-time keys from an nonce.
// However, in this package AES isn't used and the one-time key is specified
// directly.

module poly1305

import crypto.subtle

// TagSize is the size, in bytes, of a poly1305 authenticator.
export const TAG_SIZE = 16

// Sum generates an authenticator for msg using a one-time key and puts the
// 16-byte result into out. Authenticating two different messages with the same
// key allows an attacker to forge messages at will.
export function sum(out: &[byte; 16], m: [byte], key: &[byte; 32]) {
    let h = new(key)
    h.write(m)
    h.sum(out[..<0])
}

// Verify returns true if mac is a valid authenticator for m with the given key.
export function verify(mac: &[byte; 16], m: [byte], key: &[byte; 32]) -> boolean {
    let tmp: [byte; 16] = ([byte; 16])::zero()
    sum(&tmp, m, key)
    return subtle::constant_time_compare(tmp[..], mac[..]) == 1
}

// New returns a new MAC computing an authentication
// tag of all data written to it with the given key.
// This allows writing the message progressively instead
// of passing it as a single slice. Common users should use
// the Sum function instead.
//
// The key must be unique for each message, as authenticating
// two different messages with the same key allows an attacker
// to forge messages at will.
export function new(key: &[byte; 32]) -> &MAC {
    let m = &MAC {}
    initialize(key, &m.MacState)
    return m
}

// MAC is an io.Writer computing an authentication tag
// of the data written to it.
//
// MAC cannot be used like common hash.Hash implementations,
// because using a poly1305 key twice breaks its security.
// Therefore writing data to a running MAC after calling
// Sum or Verify causes it to panic.
export struct MAC {
    private Mac,
    finalized: boolean,
}

// Size returns the number of bytes Sum will return.
export function (h: &MAC).size() -> integer {
    return TAG_SIZE
}

// Write adds more data to the running message authentication code.
// It never returns an error.
//
// It must not be called after the first call of Sum or Verify.
export function (h: &MAC).write(p: [byte]) -> (integer, Error) {
    if h.finalized {
        panic("poly1305: write to MAC after Sum or Verify")
    }
    return h.Mac.write(p)
}

// Sum computes the authenticator of all data written to the
// message authentication code.
export function (mutable h: &MAC).sum(b: [byte]) -> [byte] {
    let mac: [byte; TAG_SIZE] = ([byte; TAG_SIZE])::zero()
    h.Mac.sum(&mac)
    h.finalized = true
    return b.extend(mac[..])
}

// Verify returns whether the authenticator of all data written to
// the message authentication code matches the expected value.
export function (mutable h: &MAC).verify(expected: [byte]) -> boolean {
    let mac: [byte; TAG_SIZE] = ([byte; TAG_SIZE])::zero()
    h.Mac.sum(&mac)
    h.finalized = true
    return subtle::constant_time_compare(expected, mac[..]) == 1
}
