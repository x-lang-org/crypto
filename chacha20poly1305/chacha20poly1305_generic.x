// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module chacha20poly1305

import encoding.binary
import "golang.org/x/crypto/chacha20"
import "golang.org/x/crypto/internal/alias" as alias_val
import "golang.org/x/crypto/internal/poly1305"

function write_with_padding(p: &poly1305::MAC, b: [byte]) {
    p.write(b)
    {
        let rem = b.length() % 16
        if rem != 0 {
            let buf: [byte; 16] = ([byte; 16])::zero()
            let pad_len = 16 - rem
            p.write(buf[..<pad_len])
        }
    }
}

function write_uint64(p: &poly1305::MAC, n: integer) {
    let buf: [byte; 8] = ([byte; 8])::zero()
    binary::little_endian.put_uint64(buf[..], (n as uint64))
    p.write(buf[..])
}

function (c: &Chacha20poly1305).seal_generic(dst: [byte], nonce: [byte], plaintext: [byte], additional_data: [byte]) -> [byte] {
    let (ret, out) = slice_for_append(dst, plaintext.length() + poly1305::TAG_SIZE)
    let (ciphertext, tag) = (out[..<plaintext.length()], out[plaintext.length()..])
    if alias_val::inexact_overlap(out, plaintext) {
        panic("chacha20poly1305: invalid buffer overlap of output and input")
    }
    if alias_val::any_overlap(out, additional_data) {
        panic("chacha20poly1305: invalid buffer overlap of output and additional data")
    }
    let poly_key: [byte; 32] = ([byte; 32])::zero()
    let (s, _) = chacha20::new_unauthenticated_cipher(c.key[..], nonce)
    s.xor_key_stream(poly_key[..], poly_key[..])
    s.set_counter(1)
    s.xor_key_stream(ciphertext, plaintext)
    let p = poly1305::new(&poly_key)
    write_with_padding(p, additional_data)
    write_with_padding(p, ciphertext)
    write_uint64(p, additional_data.length())
    write_uint64(p, plaintext.length())
    p.sum(tag[..<0])
    return ret
}

function (c: &Chacha20poly1305).open_generic(dst: [byte], nonce: [byte], mutable ciphertext: [byte], additional_data: [byte]) -> ([byte], Error) {
    let tag = ciphertext[ciphertext.length() - 16..]
    ciphertext = ciphertext[..<ciphertext.length() - 16]
    let poly_key: [byte; 32] = ([byte; 32])::zero()
    let (s, _) = chacha20::new_unauthenticated_cipher(c.key[..], nonce)
    s.xor_key_stream(poly_key[..], poly_key[..])
    s.set_counter(1)
    let p = poly1305::new(&poly_key)
    write_with_padding(p, additional_data)
    write_with_padding(p, ciphertext)
    write_uint64(p, additional_data.length())
    write_uint64(p, ciphertext.length())
    let (ret, mutable out) = slice_for_append(dst, ciphertext.length())
    if alias_val::inexact_overlap(out, ciphertext) {
        panic("chacha20poly1305: invalid buffer overlap of output and input")
    }
    if alias_val::any_overlap(out, additional_data) {
        panic("chacha20poly1305: invalid buffer overlap of output and additional data")
    }
    if not p.verify(tag) {
        for i in 0..<out.length() {
            out[i] = 0
        }
        return (nil, err_open)
    }
    s.xor_key_stream(out, ciphertext)
    return (ret, nil)
}
