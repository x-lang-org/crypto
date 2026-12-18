// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module chacha20

import bytes
import encoding.hex
import fmt
import math.rand
import testing

function unused_chacha20_chacha_test_go() {
    let b: [byte; 1] = ([byte; 1])::zero()
    _ = b[BUF_SIZE % BLOCK_SIZE]
}

function hex_decode(s: string) -> [byte] {
    let (ss, err) = hex::decode_string(s)
    if err != nil {
        panic(fmt::sprintf("cannot decode input %#v: %v", s, err))
    }
    return ss
}

// Run the test cases with the input and output in different buffers.
export function test_no_overlap(t: &testing::T) {
    for c in test_vectors {
        let (s, _) = new_unauthenticated_cipher(hex_decode(c.key), hex_decode(c.nonce))
        let input = hex_decode(c.input)
        let output = ([byte])::with_length(input.length())
        s.xor_key_stream(output, input)
        let got = hex::encode_to_string(output)
        if got != c.output {
            t.errorf("length=%v: got %#v, want %#v", input.length(), got, c.output)
        }
    }
}

// Run the test cases with the input and output overlapping entirely.
export function test_overlap(t: &testing::T) {
    for c in test_vectors {
        let (s, _) = new_unauthenticated_cipher(hex_decode(c.key), hex_decode(c.nonce))
        let data = hex_decode(c.input)
        s.xor_key_stream(data, data)
        let got = hex::encode_to_string(data)
        if got != c.output {
            t.errorf("length=%v: got %#v, want %#v", data.length(), got, c.output)
        }
    }
}

// Run the test cases with various source and destination offsets.
export function test_unaligned(t: &testing::T) {
    const MAX = 8
    for c in test_vectors {
        let data = hex_decode(c.input)
        let input = ([byte])::with_length(data.length() + MAX)
        let output = ([byte])::with_length(data.length() + MAX)
        {
            let mutable i = 0
            while i < MAX {
                {
                    let mutable j = 0
                    while j < MAX {
                        let (s, _) = new_unauthenticated_cipher(hex_decode(c.key), hex_decode(c.nonce))
                        let input_1 = input[i..<i + data.length()]
                        let output_1 = output[j..<j + data.length()]
                        input_1.copy_from(data)
                        s.xor_key_stream(output_1, input_1)
                        let got = hex::encode_to_string(output_1)
                        if got != c.output {
                            t.errorf("length=%v: got %#v, want %#v", data.length(), got, c.output)
                        }
                        j += 1
                    }
                }
                i += 1
            }
        }
    }
}

// Run the test cases by calling XORKeyStream multiple times.
export function test_step(t: &testing::T) {
    let steps = ([integer; 10]) { 1, 3, 4, 7, 8, 17, 24, 30, 64, 256 }
    let rnd = rand::new(rand::new_source(123))
    for c in test_vectors {
        let (s, _) = new_unauthenticated_cipher(hex_decode(c.key), hex_decode(c.nonce))
        let input = hex_decode(c.input)
        let output = ([byte])::with_length(input.length())
        let (mutable i, mutable step) = (0, steps[rnd.intn(steps.length())])
        while (i + step) < input.length() {
            s.xor_key_stream(output[i..<i + step], input[i..<i + step])
            if ((i + step) < input.length()) and (output[i + step] != 0) {
                t.errorf("length=%v, i=%v, step=%v: output overwritten", input.length(), i, step)
            }
            i += step
            step = steps[rnd.intn(steps.length())]
        }
        s.xor_key_stream(output[i..], input[i..])
        s.xor_key_stream(output[output.length()..], input[input.length()..])
        let got = hex::encode_to_string(output)
        if got != c.output {
            t.errorf("length=%v: got %#v, want %#v", input.length(), got, c.output)
        }
    }
}

export function test_set_counter(t: &testing::T) {
    let new_cipher = function() -> &Cipher {
        let (s, _) = new_unauthenticated_cipher(([byte])::with_length(KEY_SIZE), ([byte])::with_length(NONCE_SIZE))
        return s
    }
    let mutable s_1 = new_cipher()
    let src = bytes::repeat(("test" as [byte]), 32)
    let dst1 = ([byte])::with_length(src.length())
    s_1.xor_key_stream(dst1, src)
    s_1 = new_cipher()
    s_1.set_counter(1)
    let dst2 = ([byte])::with_length(src.length())
    s_1.xor_key_stream(dst2[64..], src[64..])
    if not bytes::equal(dst1[64..], dst2[64..]) {
        t.error("failed to produce identical output using SetCounter")
    }
    s_1 = new_cipher()
    s_1.xor_key_stream(dst1[..<70], src[..<70])
    s_1 = new_cipher()
    s_1.xor_key_stream(([byte]) { 0 }, ([byte]) { 0 })
    s_1.set_counter(1)
    s_1.xor_key_stream(dst2[64..<70], src[64..<70])
    if not bytes::equal(dst1[64..<70], dst2[64..<70]) {
        t.error("SetCounter did not reset buffer")
    }
    let panics = function(fn: () -> unit) -> boolean {
        let mutable p: boolean = false
        function() {
            defer function() {
                p = recover() != nil
            }()
            fn()
            return
        }()
        return p
    }
    if not panics(function() {
        s_1.set_counter(0)
    }) {
        t.error("counter decreasing should trigger a panic")
    }
}

export function test_last_block(t: &testing::T) {
    let panics = function(fn: () -> unit) -> boolean {
        let mutable p: boolean = false
        function() {
            defer function() {
                p = recover() != nil
            }()
            fn()
            return
        }()
        return p
    }
    let check_last_block = function(b: [byte]) {
        t.helper()
        let last_block = "ace4cd09e294d1912d4ad205d06f95d9c2f2bfcf453e8753f128765b62215f4d" + "92c74f2f626c6a640c0b1284d839ec81f1696281dafc3e684593937023b58b1d"
        {
            let got = hex::encode_to_string(b)
            if got != last_block {
                t.errorf("wrong output for the last block, got %q, want %q", got, last_block)
            }
        }
    }
    let (mutable s, _) = new_unauthenticated_cipher(([byte])::with_length(KEY_SIZE), ([byte])::with_length(NONCE_SIZE))
    s.set_counter(0xffffffff)
    let blocks = ([byte])::with_length(BLOCK_SIZE * 2)
    if not panics(function() {
        s.xor_key_stream(blocks, blocks)
    }) {
        t.error("crypting multiple blocks should trigger a panic")
    }
    (s, _) = new_unauthenticated_cipher(([byte])::with_length(KEY_SIZE), ([byte])::with_length(NONCE_SIZE))
    s.set_counter(0xffffffff - 1)
    if panics(function() {
        s.xor_key_stream(blocks, blocks)
    }) {
        t.error("crypting the last blocks should not trigger a panic")
    }
    check_last_block(blocks[BLOCK_SIZE..])
    if not panics(function() {
        s.set_counter(0xffffffff)
    }) {
        t.error("setting the counter after overflow should trigger a panic")
    }
    let block = ([byte])::with_length(BLOCK_SIZE)
    if not panics(function() {
        s.xor_key_stream(block, block)
    }) {
        t.error("crypting after overflow should trigger a panic")
    }
    (s, _) = new_unauthenticated_cipher(([byte])::with_length(KEY_SIZE), ([byte])::with_length(NONCE_SIZE))
    s.set_counter(0xffffffff)
    if panics(function() {
        s.xor_key_stream(block[..<7], block[..<7])
    }) {
        t.error("crypting part of the last block should not trigger a panic")
    }
    if panics(function() {
        s.xor_key_stream(block[7..], block[7..])
    }) {
        t.error("crypting part of the last block should not trigger a panic")
    }
    check_last_block(block)
    if not panics(function() {
        s.xor_key_stream(block[..<1], block[..<1])
    }) {
        t.error("crypting after overflow should trigger a panic")
    }
}

function benchmark_cha_cha20_1(b: &testing::B, step: integer, count: integer) {
    let tot = step * count
    let src = ([byte])::with_length(tot)
    let dst = ([byte])::with_length(tot)
    let key = ([byte])::with_length(KEY_SIZE)
    let nonce = ([byte])::with_length(NONCE_SIZE)
    b.set_bytes((tot as int64))
    b.reset_timer()
    {
        let mutable i = 0
        while i < b.n {
            let (c, _) = new_unauthenticated_cipher(key, nonce)
            {
                let mutable i_1 = 0
                while i_1 < tot {
                    c.xor_key_stream(dst[i_1..], src[i_1..<i_1 + step])
                    i_1 += step
                }
            }
            i += 1
        }
    }
}

export function benchmark_cha_cha20(b: &testing::B) {
    b.run("64", function(b_1: &testing::B) {
        benchmark_cha_cha20_1(b_1, 64, 1)
    })
    b.run("256", function(b_2: &testing::B) {
        benchmark_cha_cha20_1(b_2, 256, 1)
    })
    b.run("10x25", function(b_3: &testing::B) {
        benchmark_cha_cha20_1(b_3, 10, 25)
    })
    b.run("4096", function(b_4: &testing::B) {
        benchmark_cha_cha20_1(b_4, 4096, 1)
    })
    b.run("100x40", function(b_5: &testing::B) {
        benchmark_cha_cha20_1(b_5, 100, 40)
    })
    b.run("65536", function(b_6: &testing::B) {
        benchmark_cha_cha20_1(b_6, 65536, 1)
    })
    b.run("1000x65", function(b_7: &testing::B) {
        benchmark_cha_cha20_1(b_7, 1000, 65)
    })
}

export function test_h_cha_cha20(t: &testing::T) {
    let key = ([byte]) { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f }
    let nonce = ([byte]) { 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00, 0x31, 0x41, 0x59, 0x27 }
    let expected = ([byte]) { 0x82, 0x41, 0x3b, 0x42, 0x27, 0xb2, 0x7b, 0xfe, 0xd3, 0x0e, 0x42, 0x50, 0x8a, 0x87, 0x7d, 0x73, 0xa0, 0xf9, 0xe4, 0xd5, 0x8a, 0x74, 0xa8, 0x53, 0xc1, 0x2e, 0xc4, 0x13, 0x26, 0xd3, 0xec, 0xdc }
    let (result, err) = h_cha_cha20(key[..], nonce[..])
    if err != nil {
        t.fatal(err)
    }
    if not bytes::equal(expected, result) {
        t.errorf("want %x, got %x", expected, result)
    }
}
