// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

/*
Package secretbox encrypts and authenticates small messages.

Secretbox uses XSalsa20 and Poly1305 to encrypt and authenticate messages with
secret-key cryptography. The length of messages is not hidden.

It is the caller's responsibility to ensure the uniqueness of nonces—for
example, by using nonce 1 for the first message, nonce 2 for the second
message, etc. Nonces are long enough that randomly generated nonces have
negligible risk of collision.

Messages should be small because:

1. The whole message needs to be held in memory to be processed.

2. Using large messages pressures implementations on small machines to decrypt
and process plaintext before authenticating it. This is very dangerous, and
this API does not allow it, but a protocol that uses excessive message sizes
might present some implementations with no other choice.

3. Fixed overheads will be sufficiently amortised by messages as small as 8KB.

4. Performance may be improved by working with messages that fit into data caches.

Thus large amounts of data should be chunked so that each message is small.
(Each message still needs a unique nonce.) If in doubt, 16KB is a reasonable
chunk size.

This package is interoperable with NaCl: https://nacl.cr.yp.to/secretbox.html.
*/

module secretbox

import "golang.org/x/crypto/internal/alias" as alias_val
import "golang.org/x/crypto/internal/poly1305"
import "golang.org/x/crypto/salsa20/salsa"

// Overhead is the number of bytes of overhead when boxing a message.
export const OVERHEAD = poly1305::TAG_SIZE

// setup produces a sub-key and Salsa20 counter given a nonce and key.
function setup(sub_key: &[byte; 32], counter: &[byte; 16], nonce: &[byte; 24], key: &[byte; 32]) {
    let h_nonce: [byte; 16] = ([byte; 16])::zero()
    h_nonce[..].copy_from(nonce[..])
    salsa::h_salsa20(sub_key, &h_nonce, key, &salsa::sigma)
    counter[..].copy_from(nonce[16..])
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

// Seal appends an encrypted and authenticated copy of message to out, which
// must not overlap message. The key and nonce pair must be unique for each
// distinct message and the output will be Overhead bytes longer than message.
export function seal(mutable out: [byte], mutable message: [byte], nonce: &[byte; 24], key: &[byte; 32]) -> [byte] {
    let sub_key: [byte; 32] = ([byte; 32])::zero()
    let mutable counter: [byte; 16] = ([byte; 16])::zero()
    setup(&sub_key, &counter, nonce, key)
    let first_block: [byte; 64] = ([byte; 64])::zero()
    salsa::xor_key_stream(first_block[..], first_block[..], &counter, &sub_key)
    let poly1305_key: [byte; 32] = ([byte; 32])::zero()
    poly1305_key[..].copy_from(first_block[..])
    let (ret, _tmp) = slice_for_append(out, message.length() + poly1305::TAG_SIZE)
    out = _tmp
    if alias_val::any_overlap(out, message) {
        panic("nacl: invalid buffer overlap")
    }
    let mutable first_message_block = message
    if first_message_block.length() > 32 {
        first_message_block = first_message_block[..<32]
    }
    let tag_out = out
    out = out[poly1305::TAG_SIZE..]
    for (i, x) in first_message_block {
        out[i] = first_block[32 + i] ^ x
    }
    message = message[first_message_block.length()..]
    let ciphertext = out
    out = out[first_message_block.length()..]
    counter[8] = 1
    salsa::xor_key_stream(out, message, &counter, &sub_key)
    let tag: [byte; poly1305::TAG_SIZE] = ([byte; poly1305::TAG_SIZE])::zero()
    poly1305::sum(&tag, ciphertext, &poly1305_key)
    tag_out.copy_from(tag[..])
    return ret
}

// Open authenticates and decrypts a box produced by Seal and appends the
// message to out, which must not overlap box. The output will be Overhead
// bytes smaller than box.
export function open(mutable out: [byte], mutable box: [byte], nonce: &[byte; 24], key: &[byte; 32]) -> ([byte], boolean) {
    if box.length() < OVERHEAD {
        return (nil, false)
    }
    let sub_key: [byte; 32] = ([byte; 32])::zero()
    let mutable counter: [byte; 16] = ([byte; 16])::zero()
    setup(&sub_key, &counter, nonce, key)
    let first_block: [byte; 64] = ([byte; 64])::zero()
    salsa::xor_key_stream(first_block[..], first_block[..], &counter, &sub_key)
    let poly1305_key: [byte; 32] = ([byte; 32])::zero()
    poly1305_key[..].copy_from(first_block[..])
    let tag: [byte; poly1305::TAG_SIZE] = ([byte; poly1305::TAG_SIZE])::zero()
    tag[..].copy_from(box)
    if not poly1305::verify(&tag, box[poly1305::TAG_SIZE..], &poly1305_key) {
        return (nil, false)
    }
    let (ret, _tmp) = slice_for_append(out, box.length() - OVERHEAD)
    out = _tmp
    if alias_val::any_overlap(out, box) {
        panic("nacl: invalid buffer overlap")
    }
    box = box[OVERHEAD..]
    let mutable first_message_block = box
    if first_message_block.length() > 32 {
        first_message_block = first_message_block[..<32]
    }
    for (i, x) in first_message_block {
        out[i] = first_block[32 + i] ^ x
    }
    box = box[first_message_block.length()..]
    out = out[first_message_block.length()..]
    counter[8] = 1
    salsa::xor_key_stream(out, box, &counter, &sub_key)
    return (ret, true)
}
