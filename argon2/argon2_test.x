// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module argon2

import bytes
import encoding.hex
import testing

let gen_kat_password = ([byte]) { 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01 }
let gen_kat_salt = ([byte]) { 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02 }
let gen_kat_secret = ([byte]) { 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03 }
let gen_kat_aad = ([byte]) { 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04 }

export function test_argon2(t: &testing::T) {
    defer function(sse4: boolean) {
        use_sse4 = sse4
    }(use_sse4)
    defer function(lsx: boolean) {
        use_lsx = lsx
    }(use_lsx)
    if use_sse4 {
        t.log("SSE4.1 version")
        test_argon2i(t)
        test_argon2d(t)
        test_argon2id(t)
        use_sse4 = false
    }
    if use_lsx {
        t.log("LSX version")
        test_argon2i(t)
        test_argon2d(t)
        test_argon2id(t)
        use_lsx = false
    }
    t.log("generic version")
    test_argon2i(t)
    test_argon2d(t)
    test_argon2id(t)
}

function test_argon2d(t: &testing::T) {
    let want = ([byte]) { 0x51, 0x2b, 0x39, 0x1b, 0x6f, 0x11, 0x62, 0x97, 0x53, 0x71, 0xd3, 0x09, 0x19, 0x73, 0x42, 0x94, 0xf8, 0x68, 0xe3, 0xbe, 0x39, 0x84, 0xf3, 0xc1, 0xa1, 0x3a, 0x4d, 0xb9, 0xfa, 0xbe, 0x4a, 0xcb }
    let hash = derive_key(ARGON2D, gen_kat_password, gen_kat_salt, gen_kat_secret, gen_kat_aad, 3, 32, 4, 32)
    if not bytes::equal(hash, want) {
        t.errorf("derived key does not match - got: %s , want: %s", hex::encode_to_string(hash), hex::encode_to_string(want))
    }
}

function test_argon2i(t: &testing::T) {
    let want = ([byte]) { 0xc8, 0x14, 0xd9, 0xd1, 0xdc, 0x7f, 0x37, 0xaa, 0x13, 0xf0, 0xd7, 0x7f, 0x24, 0x94, 0xbd, 0xa1, 0xc8, 0xde, 0x6b, 0x01, 0x6d, 0xd3, 0x88, 0xd2, 0x99, 0x52, 0xa4, 0xc4, 0x67, 0x2b, 0x6c, 0xe8 }
    let hash = derive_key(ARGON2I, gen_kat_password, gen_kat_salt, gen_kat_secret, gen_kat_aad, 3, 32, 4, 32)
    if not bytes::equal(hash, want) {
        t.errorf("derived key does not match - got: %s , want: %s", hex::encode_to_string(hash), hex::encode_to_string(want))
    }
}

function test_argon2id(t: &testing::T) {
    let want = ([byte]) { 0x0d, 0x64, 0x0d, 0xf5, 0x8d, 0x78, 0x76, 0x6c, 0x08, 0xc0, 0x37, 0xa3, 0x4a, 0x8b, 0x53, 0xc9, 0xd0, 0x1e, 0xf0, 0x45, 0x2d, 0x75, 0xb6, 0x5e, 0xb5, 0x25, 0x20, 0xe9, 0x6b, 0x01, 0xe6, 0x59 }
    let hash = derive_key(ARGON2ID, gen_kat_password, gen_kat_salt, gen_kat_secret, gen_kat_aad, 3, 32, 4, 32)
    if not bytes::equal(hash, want) {
        t.errorf("derived key does not match - got: %s , want: %s", hex::encode_to_string(hash), hex::encode_to_string(want))
    }
}

export function test_vectors(t: &testing::T) {
    let (password, salt) = (("password" as [byte]), ("somesalt" as [byte]))
    for (i, v) in test_vectors_1 {
        let (want, err) = hex::decode_string(v.hash)
        if err != nil {
            t.fatalf("Test %d: failed to decode hash: %v", i, err)
        }
        let hash = derive_key(v.mode, password, salt, nil, nil, v.time, v.memory, v.threads, (want.length() as uint32))
        if not bytes::equal(hash, want) {
            t.errorf("Test %d - got: %s want: %s", i, hex::encode_to_string(hash), hex::encode_to_string(want))
        }
    }
}

function benchmark_argon2(mode: integer, time: uint32, memory: uint32, threads: uint8, key_len: uint32, b: &testing::B) {
    let password = ("password" as [byte])
    let salt = ("choosing random salts is hard" as [byte])
    b.report_allocs()
    {
        let mutable i = 0
        while i < b.n {
            derive_key(mode, password, salt, nil, nil, time, memory, threads, key_len)
            i += 1
        }
    }
}

export function benchmark_argon2i(b: &testing::B) {
    b.run(" Time: 3 Memory: 32 MB, Threads: 1", function(b_1: &testing::B) {
        benchmark_argon2(ARGON2I, 3, 32 * 1024, 1, 32, b_1)
    })
    b.run(" Time: 4 Memory: 32 MB, Threads: 1", function(b_2: &testing::B) {
        benchmark_argon2(ARGON2I, 4, 32 * 1024, 1, 32, b_2)
    })
    b.run(" Time: 5 Memory: 32 MB, Threads: 1", function(b_3: &testing::B) {
        benchmark_argon2(ARGON2I, 5, 32 * 1024, 1, 32, b_3)
    })
    b.run(" Time: 3 Memory: 64 MB, Threads: 4", function(b_4: &testing::B) {
        benchmark_argon2(ARGON2I, 3, 64 * 1024, 4, 32, b_4)
    })
    b.run(" Time: 4 Memory: 64 MB, Threads: 4", function(b_5: &testing::B) {
        benchmark_argon2(ARGON2I, 4, 64 * 1024, 4, 32, b_5)
    })
    b.run(" Time: 5 Memory: 64 MB, Threads: 4", function(b_6: &testing::B) {
        benchmark_argon2(ARGON2I, 5, 64 * 1024, 4, 32, b_6)
    })
}

export function benchmark_argon2d(b: &testing::B) {
    b.run(" Time: 3, Memory: 32 MB, Threads: 1", function(b_1: &testing::B) {
        benchmark_argon2(ARGON2D, 3, 32 * 1024, 1, 32, b_1)
    })
    b.run(" Time: 4, Memory: 32 MB, Threads: 1", function(b_2: &testing::B) {
        benchmark_argon2(ARGON2D, 4, 32 * 1024, 1, 32, b_2)
    })
    b.run(" Time: 5, Memory: 32 MB, Threads: 1", function(b_3: &testing::B) {
        benchmark_argon2(ARGON2D, 5, 32 * 1024, 1, 32, b_3)
    })
    b.run(" Time: 3, Memory: 64 MB, Threads: 4", function(b_4: &testing::B) {
        benchmark_argon2(ARGON2D, 3, 64 * 1024, 4, 32, b_4)
    })
    b.run(" Time: 4, Memory: 64 MB, Threads: 4", function(b_5: &testing::B) {
        benchmark_argon2(ARGON2D, 4, 64 * 1024, 4, 32, b_5)
    })
    b.run(" Time: 5, Memory: 64 MB, Threads: 4", function(b_6: &testing::B) {
        benchmark_argon2(ARGON2D, 5, 64 * 1024, 4, 32, b_6)
    })
}

export function benchmark_argon2id(b: &testing::B) {
    b.run(" Time: 3, Memory: 32 MB, Threads: 1", function(b_1: &testing::B) {
        benchmark_argon2(ARGON2ID, 3, 32 * 1024, 1, 32, b_1)
    })
    b.run(" Time: 4, Memory: 32 MB, Threads: 1", function(b_2: &testing::B) {
        benchmark_argon2(ARGON2ID, 4, 32 * 1024, 1, 32, b_2)
    })
    b.run(" Time: 5, Memory: 32 MB, Threads: 1", function(b_3: &testing::B) {
        benchmark_argon2(ARGON2ID, 5, 32 * 1024, 1, 32, b_3)
    })
    b.run(" Time: 3, Memory: 64 MB, Threads: 4", function(b_4: &testing::B) {
        benchmark_argon2(ARGON2ID, 3, 64 * 1024, 4, 32, b_4)
    })
    b.run(" Time: 4, Memory: 64 MB, Threads: 4", function(b_5: &testing::B) {
        benchmark_argon2(ARGON2ID, 4, 64 * 1024, 4, 32, b_5)
    })
    b.run(" Time: 5, Memory: 64 MB, Threads: 4", function(b_6: &testing::B) {
        benchmark_argon2(ARGON2ID, 5, 64 * 1024, 4, 32, b_6)
    })
}

// Generated with the CLI of https://github.com/P-H-C/phc-winner-argon2/blob/master/argon2-specs.pdf
let test_vectors_1 = ([struct { mode: integer, time: uint32, memory: uint32, threads: uint8, hash: string }]) { struct { mode: integer, time: uint32, memory: uint32, threads: uint8, hash: string } { mode: ARGON2I, time: 1, memory: 64, threads: 1, hash: "b9c401d1844a67d50eae3967dc28870b22e508092e861a37" }, struct { mode: integer, time: uint32, memory: uint32, threads: uint8, hash: string } { mode: ARGON2D, time: 1, memory: 64, threads: 1, hash: "8727405fd07c32c78d64f547f24150d3f2e703a89f981a19" }, struct { mode: integer, time: uint32, memory: uint32, threads: uint8, hash: string } { mode: ARGON2ID, time: 1, memory: 64, threads: 1, hash: "655ad15eac652dc59f7170a7332bf49b8469be1fdb9c28bb" }, struct { mode: integer, time: uint32, memory: uint32, threads: uint8, hash: string } { mode: ARGON2I, time: 2, memory: 64, threads: 1, hash: "8cf3d8f76a6617afe35fac48eb0b7433a9a670ca4a07ed64" }, struct { mode: integer, time: uint32, memory: uint32, threads: uint8, hash: string } { mode: ARGON2D, time: 2, memory: 64, threads: 1, hash: "3be9ec79a69b75d3752acb59a1fbb8b295a46529c48fbb75" }, struct { mode: integer, time: uint32, memory: uint32, threads: uint8, hash: string } { mode: ARGON2ID, time: 2, memory: 64, threads: 1, hash: "068d62b26455936aa6ebe60060b0a65870dbfa3ddf8d41f7" }, struct { mode: integer, time: uint32, memory: uint32, threads: uint8, hash: string } { mode: ARGON2I, time: 2, memory: 64, threads: 2, hash: "2089f3e78a799720f80af806553128f29b132cafe40d059f" }, struct { mode: integer, time: uint32, memory: uint32, threads: uint8, hash: string } { mode: ARGON2D, time: 2, memory: 64, threads: 2, hash: "68e2462c98b8bc6bb60ec68db418ae2c9ed24fc6748a40e9" }, struct { mode: integer, time: uint32, memory: uint32, threads: uint8, hash: string } { mode: ARGON2ID, time: 2, memory: 64, threads: 2, hash: "350ac37222f436ccb5c0972f1ebd3bf6b958bf2071841362" }, struct { mode: integer, time: uint32, memory: uint32, threads: uint8, hash: string } { mode: ARGON2I, time: 3, memory: 256, threads: 2, hash: "f5bbf5d4c3836af13193053155b73ec7476a6a2eb93fd5e6" }, struct { mode: integer, time: uint32, memory: uint32, threads: uint8, hash: string } { mode: ARGON2D, time: 3, memory: 256, threads: 2, hash: "f4f0669218eaf3641f39cc97efb915721102f4b128211ef2" }, struct { mode: integer, time: uint32, memory: uint32, threads: uint8, hash: string } { mode: ARGON2ID, time: 3, memory: 256, threads: 2, hash: "4668d30ac4187e6878eedeacf0fd83c5a0a30db2cc16ef0b" }, struct { mode: integer, time: uint32, memory: uint32, threads: uint8, hash: string } { mode: ARGON2I, time: 4, memory: 4096, threads: 4, hash: "a11f7b7f3f93f02ad4bddb59ab62d121e278369288a0d0e7" }, struct { mode: integer, time: uint32, memory: uint32, threads: uint8, hash: string } { mode: ARGON2D, time: 4, memory: 4096, threads: 4, hash: "935598181aa8dc2b720914aa6435ac8d3e3a4210c5b0fb2d" }, struct { mode: integer, time: uint32, memory: uint32, threads: uint8, hash: string } { mode: ARGON2ID, time: 4, memory: 4096, threads: 4, hash: "145db9733a9f4ee43edf33c509be96b934d505a4efb33c5a" }, struct { mode: integer, time: uint32, memory: uint32, threads: uint8, hash: string } { mode: ARGON2I, time: 4, memory: 1024, threads: 8, hash: "0cdd3956aa35e6b475a7b0c63488822f774f15b43f6e6e17" }, struct { mode: integer, time: uint32, memory: uint32, threads: uint8, hash: string } { mode: ARGON2D, time: 4, memory: 1024, threads: 8, hash: "83604fc2ad0589b9d055578f4d3cc55bc616df3578a896e9" }, struct { mode: integer, time: uint32, memory: uint32, threads: uint8, hash: string } { mode: ARGON2ID, time: 4, memory: 1024, threads: 8, hash: "8dafa8e004f8ea96bf7c0f93eecf67a6047476143d15577f" }, struct { mode: integer, time: uint32, memory: uint32, threads: uint8, hash: string } { mode: ARGON2I, time: 2, memory: 64, threads: 3, hash: "5cab452fe6b8479c8661def8cd703b611a3905a6d5477fe6" }, struct { mode: integer, time: uint32, memory: uint32, threads: uint8, hash: string } { mode: ARGON2D, time: 2, memory: 64, threads: 3, hash: "22474a423bda2ccd36ec9afd5119e5c8949798cadf659f51" }, struct { mode: integer, time: uint32, memory: uint32, threads: uint8, hash: string } { mode: ARGON2ID, time: 2, memory: 64, threads: 3, hash: "4a15b31aec7c2590b87d1f520be7d96f56658172deaa3079" }, struct { mode: integer, time: uint32, memory: uint32, threads: uint8, hash: string } { mode: ARGON2I, time: 3, memory: 1024, threads: 6, hash: "d236b29c2b2a09babee842b0dec6aa1e83ccbdea8023dced" }, struct { mode: integer, time: uint32, memory: uint32, threads: uint8, hash: string } { mode: ARGON2D, time: 3, memory: 1024, threads: 6, hash: "a3351b0319a53229152023d9206902f4ef59661cdca89481" }, struct { mode: integer, time: uint32, memory: uint32, threads: uint8, hash: string } { mode: ARGON2ID, time: 3, memory: 1024, threads: 6, hash: "1640b932f4b60e272f5d2207b9a9c626ffa1bd88d2349016" } }
