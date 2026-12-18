// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package auth authenticates a message using a secret key.
//
// This package is interoperable with [NaCl].
//
// The auth package is essentially a wrapper for HMAC-SHA-512 (implemented by
// crypto/hmac and crypto/sha512), truncated to 32 bytes. It is [frozen] and is
// not accepting new features.
//
// [NaCl]: https://nacl.cr.yp.to/auth.html
// [frozen]: https://go.dev/wiki/Frozen

module auth

import crypto.hmac
import crypto.sha512

// Size is the size, in bytes, of an authenticated digest.
export const SIZE = 32
// KeySize is the size, in bytes, of an authentication key.
export const KEY_SIZE = 32

// Sum generates an authenticator for m using a secret key and returns the
// 32-byte digest.
export function sum(m: [byte], key: &[byte; KEY_SIZE]) -> &[byte; SIZE] {
    let mac = hmac::new(sha512::new, key[..])
    mac.write(m)
    let out = new(([byte; SIZE])::zero())
    out[..].copy_from(mac.sum(nil)[..<SIZE])
    return out
}

// Verify checks that digest is a valid authenticator of message m under the
// given secret key. Verify does not leak timing information.
export function verify(digest: [byte], m: [byte], key: &[byte; KEY_SIZE]) -> boolean {
    if digest.length() != SIZE {
        return false
    }
    let mac = hmac::new(sha512::new, key[..])
    mac.write(m)
    let expected_mac = mac.sum(nil)
    return hmac::equal(digest, expected_mac[..<SIZE])
}
