// Copyright 2014 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module sha3

import bytes
import compress.flate
import encoding
import encoding.hex
import encoding.json
import hash
import io
import math.rand
import os
import strings
import testing

const TEST_STRING = "brekeccakkeccak koax koax"
const KAT_FILENAME = "testdata/keccakKats.json.deflate"

// testDigests contains functions returning hash.Hash instances
// with output-length equal to the KAT length for SHA-3, Keccak
// and SHAKE instances.
let test_digests = ({string: () -> hash::Hash}) { "SHA3-224": new224, "SHA3-256": new256, "SHA3-384": new384, "SHA3-512": new512, "Keccak-256": new_legacy_keccak256, "Keccak-512": new_legacy_keccak512 }

// testShakes contains functions that return sha3.ShakeHash instances for
// with output-length equal to the KAT length.
let test_shakes = ({string: struct { constructor: (n: [byte], s: [byte]) -> ShakeHash, def_algo_name: string, def_custom_str: string }}) { "SHAKE128": struct { constructor: (n: [byte], s: [byte]) -> ShakeHash, def_algo_name: string, def_custom_str: string } { constructor: new_c_shake128, def_algo_name: "", def_custom_str: "" }, "SHAKE256": struct { constructor: (n: [byte], s: [byte]) -> ShakeHash, def_algo_name: string, def_custom_str: string } { constructor: new_c_shake256, def_algo_name: "", def_custom_str: "" }, "cSHAKE128": struct { constructor: (n: [byte], s: [byte]) -> ShakeHash, def_algo_name: string, def_custom_str: string } { constructor: new_c_shake128, def_algo_name: "CSHAKE128", def_custom_str: "CustomStrign" }, "cSHAKE256": struct { constructor: (n: [byte], s: [byte]) -> ShakeHash, def_algo_name: string, def_custom_str: string } { constructor: new_c_shake256, def_algo_name: "CSHAKE256", def_custom_str: "CustomStrign" } }

// decodeHex converts a hex-encoded string into a raw byte string.
function decode_hex(s: string) -> [byte] {
    let (b, err) = hex::decode_string(s)
    if err != nil {
        panic(err)
    }
    return b
}

// structs used to marshal JSON test-cases.
export struct KeccakKats {
    export kats: {string: [struct { export digest: string `json:"digest" xml:"Digest,xdefault"`, export length: int64 `json:"length" xml:"Length,xdefault"`, export message: string `json:"message" xml:"Message,xdefault"`, export n: string `json:"N" xml:"N,xdefault"`, export s: string `json:"S" xml:"S,xdefault"` }]} `json:"Kats" xml:"Kats,xdefault"`,
}

// TestKeccakKats tests the SHA-3 and Shake implementations against all the
// ShortMsgKATs from https://github.com/gvanas/KeccakCodePackage
// (The testvectors are stored in keccakKats.json.deflate due to their length.)
export function test_keccak_kats(t: &testing::T) {
    let (deflated, mutable err) = os::open(KAT_FILENAME)
    if err != nil {
        t.errorf("error opening %s: %s", KAT_FILENAME, err)
    }
    let file = flate::new_reader(deflated)
    let dec = json::new_decoder(file)
    let kat_set: KeccakKats = KeccakKats {}
    err = dec.decode(&kat_set)
    if err != nil {
        t.errorf("error decoding KATs: %s", err)
    }
    for (algo, function_) in test_digests {
        let d = function_()
        for kat in kat_set.kats[algo] {
            d.reset()
            let (in, mutable err_1) = hex::decode_string(kat.message)
            if err_1 != nil {
                t.errorf("error decoding KAT: %s", err_1)
            }
            d.write(in[..<kat.length / 8])
            let got = strings::to_upper(hex::encode_to_string(d.sum(nil)))
            if got != kat.digest {
                t.errorf("function=%s, length=%d\nmessage:\n %s\ngot:\n  %s\nwanted:\n %s", algo, kat.length, kat.message, got, kat.digest)
                t.logf("wanted %+v", kat)
                t.fail_now()
            }
            continue
        }
    }
    for (algo_1, v) in test_shakes {
        for kat_1 in kat_set.kats[algo_1] {
            let (n, mutable err_2) = hex::decode_string(kat_1.n)
            if err_2 != nil {
                t.errorf("error decoding KAT: %s", err_2)
            }
            let (s, _tmp) = hex::decode_string(kat_1.s)
            err_2 = _tmp
            if err_2 != nil {
                t.errorf("error decoding KAT: %s", err_2)
            }
            let d_1 = v.constructor(n, s)
            let (in_1, _tmp_1) = hex::decode_string(kat_1.message)
            err_2 = _tmp_1
            if err_2 != nil {
                t.errorf("error decoding KAT: %s", err_2)
            }
            d_1.write(in_1[..<kat_1.length / 8])
            let out = ([byte])::with_length(kat_1.digest.length() / 2)
            d_1.read(out)
            let got_1 = strings::to_upper(hex::encode_to_string(out))
            if got_1 != kat_1.digest {
                t.errorf("function=%s, length=%d N:%s\n S:%s\nmessage:\n %s \ngot:\n  %s\nwanted:\n %s", algo_1, kat_1.length, kat_1.n, kat_1.s, kat_1.message, got_1, kat_1.digest)
                t.logf("wanted %+v", kat_1)
                t.fail_now()
            }
            continue
        }
    }
}

// TestKeccak does a basic test of the non-standardized Keccak hash functions.
export function test_keccak(t: &testing::T) {
    let tests = ([struct { fn: () -> hash::Hash, data: [byte], want: string }]) { struct { fn: () -> hash::Hash, data: [byte], want: string } { fn: new_legacy_keccak256, data: ("abc" as [byte]), want: "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45" }, struct { fn: () -> hash::Hash, data: [byte], want: string } { fn: new_legacy_keccak512, data: ("abc" as [byte]), want: "18587dc2ea106b9a1563e32b3312421ca164c7f1f07bc922a9c83d77cea3a1e5d0c69910739025372dc14ac9642629379540c17e2a65b19d77aa511a9d00bb96" } }
    for u in tests {
        let h = u.fn()
        h.write(u.data)
        let got = h.sum(nil)
        let want = decode_hex(u.want)
        if not bytes::equal(got, want) {
            t.errorf("unexpected hash for size %d: got '%x' want '%s'", h.size() * 8, got, u.want)
        }
    }
}

// TestShakeSum tests that the output of Sum matches the output of Read.
export function test_shake_sum(t: &testing::T) {
    let tests = ([struct { name: string, hash: ShakeHash, expected_len: integer }; 4]) { struct { name: string, hash: ShakeHash, expected_len: integer } { name: "SHAKE128", hash: new_shake128(), expected_len: 32 }, struct { name: string, hash: ShakeHash, expected_len: integer } { name: "SHAKE256", hash: new_shake256(), expected_len: 64 }, struct { name: string, hash: ShakeHash, expected_len: integer } { name: "cSHAKE128", hash: new_c_shake128(([byte]) { 'X' }, nil), expected_len: 32 }, struct { name: string, hash: ShakeHash, expected_len: integer } { name: "cSHAKE256", hash: new_c_shake256(([byte]) { 'X' }, nil), expected_len: 64 } }
    for test in tests {
        t.run(test.name, function(t_1: &testing::T) {
            let s = test.hash.sum(nil)
            if s.length() != test.expected_len {
                t_1.errorf("Unexpected digest length: got %d, want %d", s.length(), test.expected_len)
            }
            let r = ([byte])::with_length(test.expected_len)
            test.hash.read(r)
            if not bytes::equal(s, r) {
                t_1.errorf("Mismatch between Sum and Read:\nSum:  %s\nRead: %s", hex::encode_to_string(s), hex::encode_to_string(r))
            }
        })
    }
}

// TestUnalignedWrite tests that writing data in an arbitrary pattern with
// small input buffers.
export function test_unaligned_write(t: &testing::T) {
    let buf = sequential_bytes(0x10000)
    for (alg, df) in test_digests {
        let d = df()
        d.reset()
        d.write(buf)
        let want = d.sum(nil)
        d.reset()
        {
            let mutable i = 0
            while i < buf.length() {
                let offsets = ([integer; 17]) { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 1 }
                for j in offsets {
                    {
                        let v = buf.length() - i
                        if v < j {
                            j = v
                        }
                    }
                    d.write(buf[i..<i + j])
                    i += j
                }
            }
        }
        let got = d.sum(nil)
        if not bytes::equal(got, want) {
            t.errorf("Unaligned writes, alg=%s\ngot %q, want %q", alg, got, want)
        }
    }
    for (alg_1, df_1) in test_shakes {
        let want_1 = ([byte])::with_length(16)
        let got_1 = ([byte])::with_length(16)
        let d_1 = df_1.constructor((df_1.def_algo_name as [byte]), (df_1.def_custom_str as [byte]))
        d_1.reset()
        d_1.write(buf)
        d_1.read(want_1)
        d_1.reset()
        {
            let mutable i_1 = 0
            while i_1 < buf.length() {
                let offsets_1 = ([integer; 17]) { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 1 }
                for j_1 in offsets_1 {
                    {
                        let v_1 = buf.length() - i_1
                        if v_1 < j_1 {
                            j_1 = v_1
                        }
                    }
                    d_1.write(buf[i_1..<i_1 + j_1])
                    i_1 += j_1
                }
            }
        }
        d_1.read(got_1)
        if not bytes::equal(got_1, want_1) {
            t.errorf("Unaligned writes, alg=%s\ngot %q, want %q", alg_1, got_1, want_1)
        }
    }
}

// TestAppend checks that appending works when reallocation is necessary.
export function test_append(t: &testing::T) {
    let d = new224()
    {
        let mutable capacity = 2
        while capacity <= 66 {
            let mutable buf = ([byte])::with_length_and_capacity(2, capacity)
            d.reset()
            d.write(([byte]) { 0xcc })
            buf = d.sum(buf)
            let expected = "0000DF70ADC49B2E76EEE3A6931B93FA41841C3AF2CDF5B32A18B5478C39"
            {
                let got = strings::to_upper(hex::encode_to_string(buf))
                if got != expected {
                    t.errorf("got %s, want %s", got, expected)
                }
            }
            capacity += 64
        }
    }
}

// TestAppendNoRealloc tests that appending works when no reallocation is necessary.
export function test_append_no_realloc(t: &testing::T) {
    let mutable buf = ([byte])::with_length_and_capacity(1, 200)
    let d = new224()
    d.write(([byte]) { 0xcc })
    buf = d.sum(buf)
    let expected = "00DF70ADC49B2E76EEE3A6931B93FA41841C3AF2CDF5B32A18B5478C39"
    {
        let got = strings::to_upper(hex::encode_to_string(buf))
        if got != expected {
            t.errorf("got %s, want %s", got, expected)
        }
    }
}

// TestSqueezing checks that squeezing the full output a single time produces
// the same output as repeatedly squeezing the instance.
export function test_squeezing(t: &testing::T) {
    for (algo, v) in test_shakes {
        let d0 = v.constructor((v.def_algo_name as [byte]), (v.def_custom_str as [byte]))
        d0.write((TEST_STRING as [byte]))
        let ref = ([byte])::with_length(32)
        d0.read(ref)
        let d1 = v.constructor((v.def_algo_name as [byte]), (v.def_custom_str as [byte]))
        d1.write((TEST_STRING as [byte]))
        let mutable multiple: [byte] = nil
        for _ in ref {
            let one = ([byte])::with_length(1)
            d1.read(one)
            multiple = multiple.extend(one)
        }
        if not bytes::equal(ref, multiple) {
            t.errorf("%s: squeezing %d bytes one at a time failed", algo, ref.length())
        }
    }
}

// sequentialBytes produces a buffer of size consecutive bytes 0x00, 0x01, ..., used for testing.
//
// The alignment of each slice is intentionally randomized to detect alignment
// issues in the implementation. See https://golang.org/issue/37644.
// Ideally, the compiler should fuzz the alignment itself.
// (See https://golang.org/issue/35128.)
function sequential_bytes(size: integer) -> [byte] {
    let alignment_offset = rand::intn(8)
    let mutable result = ([byte])::with_length(size + alignment_offset)[alignment_offset..]
    for i in 0..<result.length() {
        result[i] = (i as byte)
    }
    return result
}

export function test_reset(t: &testing::T) {
    let out1 = ([byte])::with_length(32)
    let out2 = ([byte])::with_length(32)
    for (_, v) in test_shakes {
        let c = v.constructor(nil, ([byte]) { 0x99, 0x98 })
        c.write(sequential_bytes(0x100))
        c.read(out1)
        c.reset()
        c.write(sequential_bytes(0x100))
        c.read(out2)
        if not bytes::equal(out1, out2) {
            t.error("\nExpected:\n", out1, "\ngot:\n", out2)
        }
    }
}

export function test_clone(t: &testing::T) {
    let out1 = ([byte])::with_length(16)
    let out2 = ([byte])::with_length(16)
    for size in ([integer]) { 0x1, 0x100 } {
        let in = sequential_bytes(size)
        for (_, v) in test_shakes {
            let h1 = v.constructor(nil, ([byte]) { 0x01 })
            h1.write(([byte]) { 0x01 })
            let h2 = h1.clone()
            h1.write(in)
            h1.read(out1)
            h2.write(in)
            h2.read(out2)
            if not bytes::equal(out1, out2) {
                t.error("\nExpected:\n", hex::encode_to_string(out1), "\ngot:\n", hex::encode_to_string(out2))
            }
        }
    }
}

export function test_cshake_accumulated(t: &testing::T) {
    t.run("cSHAKE128", function(t_1: &testing::T) {
        test_cshake_accumulated_1(t_1, new_c_shake128, RATE_K256, "bb14f8657c6ec5403d0b0e2ef3d3393497e9d3b1a9a9e8e6c81dbaa5fd809252")
    })
    t.run("cSHAKE256", function(t_2: &testing::T) {
        test_cshake_accumulated_1(t_2, new_c_shake256, RATE_K512, "0baaf9250c6e25f0c14ea5c7f9bfde54c8a922c8276437db28f3895bdf6eeeef")
    })
}

function test_cshake_accumulated_1(t: &testing::T, new_c_shake: (n: [byte], s: [byte]) -> ShakeHash, rate: int64, exp: string) {
    let rnd = new_c_shake(nil, nil)
    let acc = new_c_shake(nil, nil)
    {
        let mutable n = 0
        while n < 200 {
            let n_1 = ([byte])::with_length(n)
            rnd.read(n_1)
            {
                let mutable s = 0
                while s < 200 {
                    let s_1 = ([byte])::with_length(s)
                    rnd.read(s_1)
                    let c = new_c_shake(n_1, s_1)
                    io::copy_n(c, rnd, 100)
                    io::copy_n(acc, c, 200)
                    c.reset()
                    io::copy_n(c, rnd, rate)
                    io::copy_n(acc, c, 200)
                    c.reset()
                    io::copy_n(c, rnd, 200)
                    io::copy_n(acc, c, 200)
                    s += 1
                }
            }
            n += 1
        }
    }
    {
        let got = hex::encode_to_string(acc.sum(nil)[..<32])
        if got != exp {
            t.errorf("got %s, want %s", got, exp)
        }
    }
}

export function test_cshake_large_s(t: &testing::T) {
    if testing::short() {
        t.skip("skipping test in short mode.")
    }
    const S = ((1 << 32) / 8) + 1000
    let s = ([byte])::with_length(S)
    let rnd = new_shake128()
    rnd.read(s)
    let c = new_c_shake128(nil, s)
    io::copy_n(c, rnd, 1000)
    let exp = "2cb9f237767e98f2614b8779cf096a52da9b3a849280bbddec820771ae529cf0"
    {
        let got = hex::encode_to_string(c.sum(nil))
        if got != exp {
            t.errorf("got %s, want %s", got, exp)
        }
    }
}

export function test_marshal_unmarshal(t: &testing::T) {
    t.run("SHA3-224", function(t_1: &testing::T) {
        test_marshal_unmarshal_1(t_1, new224())
    })
    t.run("SHA3-256", function(t_2: &testing::T) {
        test_marshal_unmarshal_1(t_2, new256())
    })
    t.run("SHA3-384", function(t_3: &testing::T) {
        test_marshal_unmarshal_1(t_3, new384())
    })
    t.run("SHA3-512", function(t_4: &testing::T) {
        test_marshal_unmarshal_1(t_4, new512())
    })
    t.run("SHAKE128", function(t_5: &testing::T) {
        test_marshal_unmarshal_1(t_5, new_shake128())
    })
    t.run("SHAKE256", function(t_6: &testing::T) {
        test_marshal_unmarshal_1(t_6, new_shake256())
    })
    t.run("cSHAKE128", function(t_7: &testing::T) {
        test_marshal_unmarshal_1(t_7, new_c_shake128(("N" as [byte]), ("S" as [byte])))
    })
    t.run("cSHAKE256", function(t_8: &testing::T) {
        test_marshal_unmarshal_1(t_8, new_c_shake256(("N" as [byte]), ("S" as [byte])))
    })
    t.run("Keccak-256", function(t_9: &testing::T) {
        test_marshal_unmarshal_1(t_9, new_legacy_keccak256())
    })
    t.run("Keccak-512", function(t_10: &testing::T) {
        test_marshal_unmarshal_1(t_10, new_legacy_keccak512())
    })
}

// TODO(filippo): move this to crypto/internal/cryptotest.
function test_marshal_unmarshal_1(t: &testing::T, h: hash::Hash) {
    let buf = ([byte])::with_length(200)
    rand::read(buf)
    let n = rand::intn(200)
    h.write(buf)
    let want = h.sum(nil)
    h.reset()
    h.write(buf[..<n])
    let (b, err) = assert_as<encoding::BinaryMarshaler>(h).marshal_binary()
    if err != nil {
        t.errorf("MarshalBinary: %v", err)
    }
    h.write(bytes::repeat(([byte]) { 0 }, 200))
    {
        let err_1 = assert_as<encoding::BinaryUnmarshaler>(h).unmarshal_binary(b)
        if err_1 != nil {
            t.errorf("UnmarshalBinary: %v", err_1)
        }
    }
    h.write(buf[n..])
    let got = h.sum(nil)
    if not bytes::equal(got, want) {
        t.errorf("got %x, want %x", got, want)
    }
}
