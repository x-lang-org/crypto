// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package sign signs small messages using public-key cryptography.
//
// This package is interoperable with [libsodium], as well as [TweetNaCl].
//
// The sign package is essentially a wrapper for the Ed25519 signature
// algorithm (implemented by crypto/ed25519). It is [frozen] and is not accepting
// new features.
//
// [libsodium]: https://libsodium.gitbook.io/doc/public-key_cryptography/public-key_signatures
// [TweetNaCl]: https://tweetnacl.cr.yp.to/
// [frozen]: https://go.dev/wiki/Frozen

module sign

import crypto.ed25519
import io
import "golang.org/x/crypto/internal/alias" as alias_val

// Overhead is the number of bytes of overhead when signing a message.
export const OVERHEAD = 64

// GenerateKey generates a new public/private key pair suitable for use with
// Sign and Open.
export function generate_key(rand: io::Reader) -> (&[byte; 32], &[byte; 64], Error) {
    let mutable public_key: &[byte; 32] = nil
    _ = public_key
    let mutable private_key: &[byte; 64] = nil
    _ = private_key
    let mutable err: Error = nil
    _ = err
    let (pub, priv, _tmp) = ed25519::generate_key(rand)
    err = _tmp
    if err != nil {
        return (nil, nil, err)
    }
    (public_key, private_key) = (new(([byte; 32])::zero()), new(([byte; 64])::zero()))
    (*public_key)[..].copy_from(pub)
    (*private_key)[..].copy_from(priv)
    return (public_key, private_key, nil)
}

// Sign appends a signed copy of message to out, which will be Overhead bytes
// longer than the original and must not overlap it.
export function sign(mutable out: [byte], message: [byte], private_key: &[byte; 64]) -> [byte] {
    let sig = ed25519::sign(((*private_key)[..] as ed25519::PrivateKey), message)
    let (ret, _tmp) = slice_for_append(out, OVERHEAD + message.length())
    out = _tmp
    if alias_val::any_overlap(out, message) {
        panic("nacl: invalid buffer overlap")
    }
    out.copy_from(sig)
    out[OVERHEAD..].copy_from(message)
    return ret
}

// Open verifies a signed message produced by Sign and appends the message to
// out, which must not overlap the signed message. The output will be Overhead
// bytes smaller than the signed message.
export function open(mutable out: [byte], signed_message: [byte], public_key: &[byte; 32]) -> ([byte], boolean) {
    if signed_message.length() < OVERHEAD {
        return (nil, false)
    }
    if not ed25519::verify(((*public_key)[..] as ed25519::PublicKey), signed_message[OVERHEAD..], signed_message[..<OVERHEAD]) {
        return (nil, false)
    }
    let (ret, _tmp) = slice_for_append(out, signed_message.length() - OVERHEAD)
    out = _tmp
    if alias_val::any_overlap(out, signed_message) {
        panic("nacl: invalid buffer overlap")
    }
    out.copy_from(signed_message[OVERHEAD..])
    return (ret, true)
}

// sliceForAppend takes a slice and a requested number of bytes. It returns a
// slice with the contents of the given slice followed by that many bytes and a
// second slice that aliases into it and contains only the extra bytes. If the
// original slice has sufficient capacity then no allocation is performed.
function slice_for_append(in: [byte], n: integer) -> ([byte], [byte]) {
    let mutable head: [byte] = nil
    _ = head
    let mutable tail: [byte] = nil
    _ = tail
    {
        let total = in.length() + n
        if in.capacity() >= total {
            head = in[..<total]
        } else {
            head = ([byte])::with_length(total)
            head.copy_from(in)
        }
    }
    tail = head[in.length()..]
    return (head, tail)
}
