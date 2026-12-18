// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package chacha20 implements the ChaCha20 and XChaCha20 encryption algorithms
// as specified in RFC 8439 and draft-irtf-cfrg-xchacha-01.

module chacha20

import crypto.cipher
import encoding.binary
import errors
import math.bits
import "golang.org/x/crypto/internal/alias" as alias_val

// KeySize is the size of the key used by this cipher, in bytes.
export const KEY_SIZE = 32
// NonceSize is the size of the nonce used with the standard variant of this
// cipher, in bytes.
//
// Note that this is too short to be safely generated at random if the same
// key is reused more than 2³² times.
export const NONCE_SIZE = 12
// NonceSizeX is the size of the nonce used with the XChaCha20 variant of
// this cipher, in bytes.
export const NONCE_SIZE_X = 24

// Cipher is a stateful instance of ChaCha20 or XChaCha20 using a particular key
// and nonce. A *Cipher implements the cipher.Stream interface.
export struct Cipher {
    key: [uint32; 8],
    counter: uint32,
    nonce: [uint32; 3],
    buf: [byte; BUF_SIZE],
    len: integer,
    overflow: boolean,
    precomp_done: boolean,
    p1: uint32,
    p5: uint32,
    p9: uint32,
    p13: uint32,
    p2: uint32,
    p6: uint32,
    p10: uint32,
    p14: uint32,
    p3: uint32,
    p7: uint32,
    p11: uint32,
    p15: uint32,
}

let _: cipher::Stream = (nil as (&Cipher))

// NewUnauthenticatedCipher creates a new ChaCha20 stream cipher with the given
// 32 bytes key and a 12 or 24 bytes nonce. If a nonce of 24 bytes is provided,
// the XChaCha20 construction will be used. It returns an error if key or nonce
// have any other length.
//
// Note that ChaCha20, like all stream ciphers, is not authenticated and allows
// attackers to silently tamper with the plaintext. For this reason, it is more
// appropriate as a building block than as a standalone encryption mechanism.
// Instead, consider using package golang.org/x/crypto/chacha20poly1305.
export function new_unauthenticated_cipher(key: [byte], nonce: [byte]) -> (&Cipher, Error) {
    let c = &Cipher {}
    return new_unauthenticated_cipher_1(c, key, nonce)
}

function new_unauthenticated_cipher_1(mutable c: &Cipher, mutable key: [byte], mutable nonce: [byte]) -> (&Cipher, Error) {
    if key.length() != KEY_SIZE {
        return (nil, errors::new("chacha20: wrong key size"))
    }
    if nonce.length() == NONCE_SIZE_X {
        (key, _) = h_cha_cha20(key, nonce[0..<16])
        let c_nonce = ([byte])::with_length(NONCE_SIZE)
        c_nonce[4..<12].copy_from(nonce[16..<24])
        nonce = c_nonce
    } else if nonce.length() != NONCE_SIZE {
        return (nil, errors::new("chacha20: wrong nonce size"))
    }
    (key, nonce) = (key[..<KEY_SIZE], nonce[..<NONCE_SIZE])
    c.key = ([uint32; 8]) { binary::little_endian.uint32(key[0..<4]), binary::little_endian.uint32(key[4..<8]), binary::little_endian.uint32(key[8..<12]), binary::little_endian.uint32(key[12..<16]), binary::little_endian.uint32(key[16..<20]), binary::little_endian.uint32(key[20..<24]), binary::little_endian.uint32(key[24..<28]), binary::little_endian.uint32(key[28..<32]) }
    c.nonce = ([uint32; 3]) { binary::little_endian.uint32(nonce[0..<4]), binary::little_endian.uint32(nonce[4..<8]), binary::little_endian.uint32(nonce[8..<12]) }
    return (c, nil)
}

// The constant first 4 words of the ChaCha20 state.
const J0: uint32 = 0x61707865
const J1: uint32 = 0x3320646e
const J2: uint32 = 0x79622d32
const J3: uint32 = 0x6b206574

const BLOCK_SIZE = 64

// quarterRound is the core of ChaCha20. It shuffles the bits of 4 state words.
// It's executed 4 times for each of the 20 ChaCha20 rounds, operating on all 16
// words each round, in columnar or diagonal groups of 4 at a time.
function quarter_round(mutable a: uint32, mutable b: uint32, mutable c: uint32, mutable d: uint32) -> (uint32, uint32, uint32, uint32) {
    a += b
    d ^= a
    d = bits::rotate_left32(d, 16)
    c += d
    b ^= c
    b = bits::rotate_left32(b, 12)
    a += b
    d ^= a
    d = bits::rotate_left32(d, 8)
    c += d
    b ^= c
    b = bits::rotate_left32(b, 7)
    return (a, b, c, d)
}

// SetCounter sets the Cipher counter. The next invocation of XORKeyStream will
// behave as if (64 * counter) bytes had been encrypted so far.
//
// To prevent accidental counter reuse, SetCounter panics if counter is less
// than the current value.
//
// Note that the execution time of XORKeyStream is not independent of the
// counter value.
export function (mutable s: &Cipher).set_counter(counter: uint32) {
    let output_counter = s.counter - ((s.len as uint32) / BLOCK_SIZE)
    if s.overflow or (counter < output_counter) {
        panic("chacha20: SetCounter attempted to rollback counter")
    }
    if counter < s.counter {
        s.len = ((s.counter - counter) as integer) * BLOCK_SIZE
    } else {
        s.counter = counter
        s.len = 0
    }
}

// XORKeyStream XORs each byte in the given slice with a byte from the
// cipher's key stream. Dst and src must overlap entirely or not at all.
//
// If len(dst) < len(src), XORKeyStream will panic. It is acceptable
// to pass a dst bigger than src, and in that case, XORKeyStream will
// only update dst[:len(src)] and will not touch the rest of dst.
//
// Multiple calls to XORKeyStream behave as if the concatenation of
// the src buffers was passed in a single run. That is, Cipher
// maintains state and does not reset at each XORKeyStream call.
export function (mutable s: &Cipher).xor_key_stream(mutable dst: [byte], mutable src: [byte]) {
    if src.length() == 0 {
        return
    }
    if dst.length() < src.length() {
        panic("chacha20: output smaller than input")
    }
    dst = dst[..<src.length()]
    if alias_val::inexact_overlap(dst, src) {
        panic("chacha20: invalid buffer overlap")
    }
    if s.len != 0 {
        let mutable key_stream = s.buf[BUF_SIZE - s.len..]
        if src.length() < key_stream.length() {
            key_stream = key_stream[..<src.length()]
        }
        _ = src[key_stream.length() - 1]
        for (i, b) in key_stream {
            dst[i] = src[i] ^ b
        }
        s.len -= key_stream.length()
        (dst, src) = (dst[key_stream.length()..], src[key_stream.length()..])
    }
    if src.length() == 0 {
        return
    }
    let num_blocks = (((src.length() as uint64) + BLOCK_SIZE) - 1) / BLOCK_SIZE
    if s.overflow or (((s.counter as uint64) + num_blocks) > (1 << 32)) {
        panic("chacha20: counter overflow")
    } else if ((s.counter as uint64) + num_blocks) == (1 << 32) {
        s.overflow = true
    }
    let full = src.length() - (src.length() % BUF_SIZE)
    if full > 0 {
        s.xor_key_stream_blocks(dst[..<full], src[..<full])
    }
    (dst, src) = (dst[full..], src[full..])
    const BLOCKS_PER_BUF = BUF_SIZE / BLOCK_SIZE
    if ((s.counter as uint64) + BLOCKS_PER_BUF) > (1 << 32) {
        s.buf = ([byte; BUF_SIZE])::zero()
        let num_blocks_1 = ((src.length() + BLOCK_SIZE) - 1) / BLOCK_SIZE
        let buf = s.buf[BUF_SIZE - (num_blocks_1 * BLOCK_SIZE)..]
        buf.copy_from(src)
        s.xor_key_stream_blocks_generic(buf, buf)
        s.len = buf.length() - dst.copy_from(buf)
        return
    }
    if src.length() > 0 {
        s.buf = ([byte; BUF_SIZE])::zero()
        s.buf[..].copy_from(src)
        s.xor_key_stream_blocks(s.buf[..], s.buf[..])
        s.len = BUF_SIZE - dst.copy_from(s.buf[..])
    }
}

function (mutable s: &Cipher).xor_key_stream_blocks_generic(mutable dst: [byte], mutable src: [byte]) {
    if (dst.length() != src.length()) or ((dst.length() % BLOCK_SIZE) != 0) {
        panic("chacha20: internal error: wrong dst and/or src length")
    }
    let (c0, c1, c2, c3) = (J0, J1, J2, J3)
    let (c4, c5, c6, c7) = (s.key[0], s.key[1], s.key[2], s.key[3])
    let (c8, c9, c10, c11) = (s.key[4], s.key[5], s.key[6], s.key[7])
    let (_, c13, c14, c15) = (s.counter, s.nonce[0], s.nonce[1], s.nonce[2])
    if not s.precomp_done {
        (s.p1, s.p5, s.p9, s.p13) = quarter_round(c1, c5, c9, c13)
        (s.p2, s.p6, s.p10, s.p14) = quarter_round(c2, c6, c10, c14)
        (s.p3, s.p7, s.p11, s.p15) = quarter_round(c3, c7, c11, c15)
        s.precomp_done = true
    }
    while (src.length() >= 64) and (dst.length() >= 64) {
        let (fcr0, fcr4, fcr8, fcr12) = quarter_round(c0, c4, c8, s.counter)
        let (mutable x0, mutable x5, mutable x10, mutable x15) = quarter_round(fcr0, s.p5, s.p10, s.p15)
        let (mutable x1, mutable x6, mutable x11, mutable x12) = quarter_round(s.p1, s.p6, s.p11, fcr12)
        let (mutable x2, mutable x7, mutable x8, mutable x13) = quarter_round(s.p2, s.p7, fcr8, s.p13)
        let (mutable x3, mutable x4, mutable x9, mutable x14) = quarter_round(s.p3, fcr4, s.p9, s.p14)
        {
            let mutable i = 0
            while i < 9 {
                (x0, x4, x8, x12) = quarter_round(x0, x4, x8, x12)
                (x1, x5, x9, x13) = quarter_round(x1, x5, x9, x13)
                (x2, x6, x10, x14) = quarter_round(x2, x6, x10, x14)
                (x3, x7, x11, x15) = quarter_round(x3, x7, x11, x15)
                (x0, x5, x10, x15) = quarter_round(x0, x5, x10, x15)
                (x1, x6, x11, x12) = quarter_round(x1, x6, x11, x12)
                (x2, x7, x8, x13) = quarter_round(x2, x7, x8, x13)
                (x3, x4, x9, x14) = quarter_round(x3, x4, x9, x14)
                i += 1
            }
        }
        add_xor(dst[0..<4], src[0..<4], x0, c0)
        add_xor(dst[4..<8], src[4..<8], x1, c1)
        add_xor(dst[8..<12], src[8..<12], x2, c2)
        add_xor(dst[12..<16], src[12..<16], x3, c3)
        add_xor(dst[16..<20], src[16..<20], x4, c4)
        add_xor(dst[20..<24], src[20..<24], x5, c5)
        add_xor(dst[24..<28], src[24..<28], x6, c6)
        add_xor(dst[28..<32], src[28..<32], x7, c7)
        add_xor(dst[32..<36], src[32..<36], x8, c8)
        add_xor(dst[36..<40], src[36..<40], x9, c9)
        add_xor(dst[40..<44], src[40..<44], x10, c10)
        add_xor(dst[44..<48], src[44..<48], x11, c11)
        add_xor(dst[48..<52], src[48..<52], x12, s.counter)
        add_xor(dst[52..<56], src[52..<56], x13, c13)
        add_xor(dst[56..<60], src[56..<60], x14, c14)
        add_xor(dst[60..<64], src[60..<64], x15, c15)
        s.counter += 1
        (src, dst) = (src[BLOCK_SIZE..], dst[BLOCK_SIZE..])
    }
}

// HChaCha20 uses the ChaCha20 core to generate a derived key from a 32 bytes
// key and a 16 bytes nonce. It returns an error if key or nonce have any other
// length. It is used as part of the XChaCha20 construction.
export function h_cha_cha20(key: [byte], nonce: [byte]) -> ([byte], Error) {
    let out = ([byte])::with_length(32)
    return h_cha_cha20_1(out, key, nonce)
}

function h_cha_cha20_1(out: [byte], key: [byte], nonce: [byte]) -> ([byte], Error) {
    if key.length() != KEY_SIZE {
        return (nil, errors::new("chacha20: wrong HChaCha20 key size"))
    }
    if nonce.length() != 16 {
        return (nil, errors::new("chacha20: wrong HChaCha20 nonce size"))
    }
    let (mutable x0, mutable x1, mutable x2, mutable x3) = (J0, J1, J2, J3)
    let mutable x4 = binary::little_endian.uint32(key[0..<4])
    let mutable x5 = binary::little_endian.uint32(key[4..<8])
    let mutable x6 = binary::little_endian.uint32(key[8..<12])
    let mutable x7 = binary::little_endian.uint32(key[12..<16])
    let mutable x8 = binary::little_endian.uint32(key[16..<20])
    let mutable x9 = binary::little_endian.uint32(key[20..<24])
    let mutable x10 = binary::little_endian.uint32(key[24..<28])
    let mutable x11 = binary::little_endian.uint32(key[28..<32])
    let mutable x12 = binary::little_endian.uint32(nonce[0..<4])
    let mutable x13 = binary::little_endian.uint32(nonce[4..<8])
    let mutable x14 = binary::little_endian.uint32(nonce[8..<12])
    let mutable x15 = binary::little_endian.uint32(nonce[12..<16])
    {
        let mutable i = 0
        while i < 10 {
            (x0, x4, x8, x12) = quarter_round(x0, x4, x8, x12)
            (x1, x5, x9, x13) = quarter_round(x1, x5, x9, x13)
            (x2, x6, x10, x14) = quarter_round(x2, x6, x10, x14)
            (x3, x7, x11, x15) = quarter_round(x3, x7, x11, x15)
            (x0, x5, x10, x15) = quarter_round(x0, x5, x10, x15)
            (x1, x6, x11, x12) = quarter_round(x1, x6, x11, x12)
            (x2, x7, x8, x13) = quarter_round(x2, x7, x8, x13)
            (x3, x4, x9, x14) = quarter_round(x3, x4, x9, x14)
            i += 1
        }
    }
    _ = out[31]
    binary::little_endian.put_uint32(out[0..<4], x0)
    binary::little_endian.put_uint32(out[4..<8], x1)
    binary::little_endian.put_uint32(out[8..<12], x2)
    binary::little_endian.put_uint32(out[12..<16], x3)
    binary::little_endian.put_uint32(out[16..<20], x12)
    binary::little_endian.put_uint32(out[20..<24], x13)
    binary::little_endian.put_uint32(out[24..<28], x14)
    binary::little_endian.put_uint32(out[28..<32], x15)
    return (out, nil)
}
