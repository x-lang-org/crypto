// Copyright 2010 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ripemd160

import fmt
import io
import testing

struct MdTest {
    out: string,
    in: string,
}

let vectors = ([MdTest; 8]) { MdTest { out: "9c1185a5c5e9fc54612808977ee8f548b2258d31", in: "" }, MdTest { out: "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe", in: "a" }, MdTest { out: "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc", in: "abc" }, MdTest { out: "5d0689ef49d2fae572b881b123a85ffa21595f36", in: "message digest" }, MdTest { out: "f71c27109c692c1b56bbdceb5b9d2865b3708dbc", in: "abcdefghijklmnopqrstuvwxyz" }, MdTest { out: "12a053384a9c0c88e405a06c27dcf49ada62eb2b", in: "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq" }, MdTest { out: "b0e20b6e3116640286ed3a87a5713079b21f5189", in: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789" }, MdTest { out: "9b752e45573d4b39f4dbd3323cab82bf63326bfb", in: "12345678901234567890123456789012345678901234567890123456789012345678901234567890" } }

export function test_vectors(t: &testing::T) {
    {
        let mutable i = 0
        while i < vectors.length() {
            let tv = vectors[i]
            let md = new()
            {
                let mutable j = 0
                while j < 3 {
                    if j < 2 {
                        io::write_string(md, tv.in)
                    } else {
                        io::write_string(md, tv.in[0..<tv.in.length() / 2])
                        md.sum(nil)
                        io::write_string(md, tv.in[tv.in.length() / 2..])
                    }
                    let s = fmt::sprintf("%x", md.sum(nil))
                    if s != tv.out {
                        t.fatalf("RIPEMD-160[%d](%s) = %s, expected %s", j, tv.in, s, tv.out)
                    }
                    md.reset()
                    j += 1
                }
            }
            i += 1
        }
    }
}

function million_a() -> string {
    let md = new()
    {
        let mutable i = 0
        while i < 100000 {
            io::write_string(md, "aaaaaaaaaa")
            i += 1
        }
    }
    return fmt::sprintf("%x", md.sum(nil))
}

export function test_million_a(t: &testing::T) {
    const OUT = "52783243c1697bdbe16d37f97f68f08325dc1528"
    {
        let s = million_a()
        if s != OUT {
            t.fatalf("RIPEMD-160 (1 million 'a') = %s, expected %s", s, OUT)
        }
    }
}

export function benchmark_million_a(b: &testing::B) {
    {
        let mutable i = 0
        while i < b.n {
            million_a()
            i += 1
        }
    }
}
