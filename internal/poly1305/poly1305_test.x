// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module poly1305

import crypto.rand
import encoding.binary
import encoding.hex
import flag
import testing
import unsafe

let stress_flag = flag::bool_val("stress", false, "run slow stress tests")

struct Test {
    in: string,
    key_field: string,
    tag_field: string,
    state: string,
}

export function (t: &Test).input() -> [byte] {
    let (in, err) = hex::decode_string(t.in)
    if err != nil {
        panic(err)
    }
    return in
}

export function (t: &Test).key() -> [byte; 32] {
    let (buf, err) = hex::decode_string(t.key_field)
    if err != nil {
        panic(err)
    }
    let key: [byte; 32] = ([byte; 32])::zero()
    key[..].copy_from(buf[..<32])
    return key
}

export function (t: &Test).tag() -> [byte; 16] {
    let (buf, err) = hex::decode_string(t.tag_field)
    if err != nil {
        panic(err)
    }
    let tag: [byte; 16] = ([byte; 16])::zero()
    tag[..].copy_from(buf[..<16])
    return tag
}

export function (t: &Test).initial_state() -> [uint64; 3] {
    if t.state == "" {
        return ([uint64; 3]) { 0, 0, 0 }
    }
    let (buf, err) = hex::decode_string(t.state)
    if err != nil {
        panic(err)
    }
    if buf.length() != (3 * 8) {
        panic("incorrect state length")
    }
    return ([uint64; 3]) { binary::big_endian.uint64(buf[16..<24]), binary::big_endian.uint64(buf[8..<16]), binary::big_endian.uint64(buf[0..<8]) }
}

function test_sum_1(t: &testing::T, unaligned: boolean, sum_impl: (tag: &[byte; TAG_SIZE], msg: [byte], key: &[byte; 32]) -> unit) {
    let mutable tag: [byte; 16] = ([byte; 16])::zero()
    for (i, v) in test_data {
        if v.initial_state() != ([uint64; 3]) { 0, 0, 0 } {
            continue
        }
        let mutable in = v.input()
        if unaligned {
            in = unalign_bytes(in)
        }
        let mutable key = v.key()
        sum_impl(&tag, in, &key)
        if tag != v.tag() {
            t.errorf("%d: expected %x, got %x", i, v.tag(), tag[..])
        }
        if not verify(&tag, in, &key) {
            t.errorf("%d: tag didn't verify", i)
        }
        if (in.length() > 0) and (key != ([byte; 32])::zero()) {
            in[0] ^= 0xff
            if verify(&tag, in, &key) {
                t.errorf("%d: tag verified after altering the input", i)
            }
            in[0] ^= 0xff
        }
        if in.length() > 0 {
            key[0] ^= 0xff
            if verify(&tag, in, &key) {
                t.errorf("%d: tag verified after altering the key", i)
            }
            key[0] ^= 0xff
        }
        tag[0] ^= 0xff
        if verify(&tag, in, &key) {
            t.errorf("%d: tag verified after altering the tag", i)
        }
        tag[0] ^= 0xff
    }
}

export function test_burnin(t: &testing::T) {
    if not *stress_flag {
        t.skip("skipping without -stress")
    }
    let mutable key: [byte; 32] = ([byte; 32])::zero()
    let mutable input: [byte; 25] = ([byte; 25])::zero()
    let output: [byte; 16] = ([byte; 16])::zero()
    for i in 0..<key.length() {
        key[i] = 1
    }
    for i_1 in 0..<input.length() {
        input[i_1] = 2
    }
    {
        let mutable i_2 = (0 as uint64)
        while i_2 < 1e10 {
            sum(&output, input[..], &key)
            key[0..].copy_from(output[..])
            key[16..].copy_from(output[..])
            input[..].copy_from(output[..])
            input[16..].copy_from(output[..])
            i_2 += 1
        }
    }
    const EXPECTED = "5e3b866aea0b636d240c83c428f84bfa"
    {
        let got = hex::encode_to_string(output[..])
        if got != EXPECTED {
            t.errorf("expected %s, got %s", EXPECTED, got)
        }
    }
}

export function test_sum(t: &testing::T) {
    test_sum_1(t, false, sum)
}

export function test_sum_unaligned(t: &testing::T) {
    test_sum_1(t, true, sum)
}

export function test_sum_generic(t: &testing::T) {
    test_sum_1(t, false, sum_generic)
}

export function test_sum_generic_unaligned(t: &testing::T) {
    test_sum_1(t, true, sum_generic)
}

export function test_write_generic(t: &testing::T) {
    test_write_generic_1(t, false)
}

export function test_write_generic_unaligned(t: &testing::T) {
    test_write_generic_1(t, true)
}

export function test_write(t: &testing::T) {
    test_write_1(t, false)
}

export function test_write_unaligned(t: &testing::T) {
    test_write_1(t, true)
}

function test_write_generic_1(t: &testing::T, unaligned: boolean) {
    for (i, v) in test_data {
        let key = v.key()
        let mutable input = v.input()
        let out: [byte; 16] = ([byte; 16])::zero()
        if unaligned {
            input = unalign_bytes(input)
        }
        let mutable h = new_mac_generic(&key)
        {
            let s = v.initial_state()
            if s != ([uint64; 3]) { 0, 0, 0 } {
                h.MacState.h = s
            }
        }
        let (mutable n, mutable err) = h.write(input[..<input.length() / 3])
        if (err != nil) or (n != input[..<input.length() / 3].length()) {
            t.errorf("#%d: unexpected Write results: n = %d, err = %v", i, n, err)
        }
        (n, err) = h.write(input[input.length() / 3..])
        if (err != nil) or (n != input[input.length() / 3..].length()) {
            t.errorf("#%d: unexpected Write results: n = %d, err = %v", i, n, err)
        }
        h.sum(&out)
        {
            let tag = v.tag()
            if out != tag {
                t.errorf("%d: expected %x, got %x", i, tag[..], out[..])
            }
        }
    }
}

function test_write_1(t: &testing::T, unaligned: boolean) {
    for (i, v) in test_data {
        let key = v.key()
        let mutable input = v.input()
        let out: [byte; 16] = ([byte; 16])::zero()
        if unaligned {
            input = unalign_bytes(input)
        }
        let mutable h = new(&key)
        {
            let s = v.initial_state()
            if s != ([uint64; 3]) { 0, 0, 0 } {
                h.MacState.h = s
            }
        }
        let (mutable n, mutable err) = h.write(input[..<input.length() / 3])
        if (err != nil) or (n != input[..<input.length() / 3].length()) {
            t.errorf("#%d: unexpected Write results: n = %d, err = %v", i, n, err)
        }
        (n, err) = h.write(input[input.length() / 3..])
        if (err != nil) or (n != input[input.length() / 3..].length()) {
            t.errorf("#%d: unexpected Write results: n = %d, err = %v", i, n, err)
        }
        h.sum(out[..<0])
        let mutable tag = v.tag()
        if out != tag {
            t.errorf("%d: expected %x, got %x", i, tag[..], out[..])
        }
        if not h.verify(tag[..]) {
            t.errorf("%d: Verify failed", i)
        }
        tag[0] ^= 0xff
        if h.verify(tag[..]) {
            t.errorf("%d: Verify succeeded after modifying the tag", i)
        }
    }
}

function benchmark_sum(b: &testing::B, size: integer, unaligned: boolean) {
    let out: [byte; 16] = ([byte; 16])::zero()
    let key: [byte; 32] = ([byte; 32])::zero()
    let mutable in = ([byte])::with_length(size)
    if unaligned {
        in = unalign_bytes(in)
    }
    rand::read(in)
    b.set_bytes((in.length() as int64))
    b.reset_timer()
    {
        let mutable i = 0
        while i < b.n {
            sum(&out, in, &key)
            i += 1
        }
    }
}

function benchmark_write(b: &testing::B, size: integer, unaligned: boolean) {
    let key: [byte; 32] = ([byte; 32])::zero()
    let h = new(&key)
    let mutable in = ([byte])::with_length(size)
    if unaligned {
        in = unalign_bytes(in)
    }
    rand::read(in)
    b.set_bytes((in.length() as int64))
    b.reset_timer()
    {
        let mutable i = 0
        while i < b.n {
            h.write(in)
            i += 1
        }
    }
}

export function benchmark64(b: &testing::B) {
    benchmark_sum(b, 64, false)
}

export function benchmark1_k(b: &testing::B) {
    benchmark_sum(b, 1024, false)
}

export function benchmark2_m(b: &testing::B) {
    benchmark_sum(b, 2 * 1024 * 1024, false)
}

export function benchmark64_unaligned(b: &testing::B) {
    benchmark_sum(b, 64, true)
}

export function benchmark1_k_unaligned(b: &testing::B) {
    benchmark_sum(b, 1024, true)
}

export function benchmark2_m_unaligned(b: &testing::B) {
    benchmark_sum(b, 2 * 1024 * 1024, true)
}

export function benchmark_write64(b: &testing::B) {
    benchmark_write(b, 64, false)
}

export function benchmark_write1_k(b: &testing::B) {
    benchmark_write(b, 1024, false)
}

export function benchmark_write2_m(b: &testing::B) {
    benchmark_write(b, 2 * 1024 * 1024, false)
}

export function benchmark_write64_unaligned(b: &testing::B) {
    benchmark_write(b, 64, true)
}

export function benchmark_write1_k_unaligned(b: &testing::B) {
    benchmark_write(b, 1024, true)
}

export function benchmark_write2_m_unaligned(b: &testing::B) {
    benchmark_write(b, 2 * 1024 * 1024, true)
}

function unalign_bytes(in: [byte]) -> [byte] {
    let mutable out = ([byte])::with_length(in.length() + 1)
    if ((((&out[0]) as unsafe::Pointer) as uintptr) & (unsafe::alignof((0 as uint32)) - 1)) == 0 {
        out = out[1..]
    } else {
        out = out[..<in.length()]
    }
    out.copy_from(in)
    return out
}
