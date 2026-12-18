// Copyright 2013 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import crypto.rand
import fmt
import math.big
import reflect
import sync
import testing

// Runs multiple key exchanges concurrent to detect potential data races with
// kex obtained from the global kexAlgoMap.
// This test needs to be executed using the race detector in order to detect
// race conditions.
export function test_kexes(t: &testing::T) {
    struct KexResultErr {
        result: &KexResult,
        err: Error,
    }
    for (name, kex) in kex_algo_map {
        t.run(name, function(t_1: &testing::T) {
            let wg = sync::WaitGroup {}
            {
                let mutable i = 0
                while i < 3 {
                    wg.add(1)
                    concurrently { function() {
                        defer wg.done()
                        let (a, b) = mem_pipe()
                        let mutable s = Channel<KexResultErr>::new(1)
                        let mutable c = Channel<KexResultErr>::new(1)
                        let magics: HandshakeMagics = HandshakeMagics {}
                        concurrently { function() {
                            let (r, e) = kex.client(a, rand::reader, &magics)
                            a.close()
                            c.send(KexResultErr { result: r, err: e })
                        }() }
                        concurrently { function() {
                            let (r_1, e_1) = kex.server(b, rand::reader, &magics, assert_as<AlgorithmSigner>(test_signers["ecdsa"]), test_signers["ecdsa"].public_key().type())
                            b.close()
                            s.send(KexResultErr { result: r_1, err: e_1 })
                        }() }
                        let client_res = c.receive()
                        let server_res = s.receive()
                        if client_res.err != nil {
                            t_1.errorf("client: %v", client_res.err)
                        }
                        if server_res.err != nil {
                            t_1.errorf("server: %v", server_res.err)
                        }
                        if not reflect::deep_equal(client_res.result, server_res.result) {
                            t_1.errorf("kex %q: mismatch %#v, %#v", name, client_res.result, server_res.result)
                        }
                    }() }
                    i += 1
                }
            }
            wg.wait()
        })
    }
}

export function test_choose_dh(t: &testing::T) {
    let oakley = ({integer: string}) { 2048: OAKLEY_GROUP14, 3072: OAKLEY_GROUP15, 4096: OAKLEY_GROUP16 }
    let expected = function(size: integer) -> &big::Int {
        let (hex, ok) = oakley[size]
        if not ok {
            t.fatalf("test setup: no Oakley group for size %d", size)
        }
        let (p, _) = (&big::Int {}).set_string(hex, 16)
        return p
    }
    let tests = ([struct { name: string, request: KexDHGexRequestMsg, want: integer, want_err: boolean }]) { struct { name: string, request: KexDHGexRequestMsg, want: integer, want_err: boolean } { name: "Standard 2048 request", request: KexDHGexRequestMsg { min_bits: 1024, preferred_bits: 2048, max_bits: 8192 }, want: 2048 }, struct { name: string, request: KexDHGexRequestMsg, want: integer, want_err: boolean } { name: "Standard 3072 request", request: KexDHGexRequestMsg { min_bits: 1024, preferred_bits: 3072, max_bits: 8192 }, want: 3072 }, struct { name: string, request: KexDHGexRequestMsg, want: integer, want_err: boolean } { name: "Standard 4096 request", request: KexDHGexRequestMsg { min_bits: 1024, preferred_bits: 4096, max_bits: 8192 }, want: 4096 }, struct { name: string, request: KexDHGexRequestMsg, want: integer, want_err: boolean } { name: "Preferred 2500 -> Expect 3072 (round up)", request: KexDHGexRequestMsg { min_bits: 1024, preferred_bits: 2500, max_bits: 8192 }, want: 3072 }, struct { name: string, request: KexDHGexRequestMsg, want: integer, want_err: boolean } { name: "Preferred 3500 -> Expect 4096 (round up)", request: KexDHGexRequestMsg { min_bits: 1024, preferred_bits: 3500, max_bits: 8192 }, want: 4096 }, struct { name: string, request: KexDHGexRequestMsg, want: integer, want_err: boolean } { name: "Preferred too high (8000) -> Expect 4096 (cap at max available)", request: KexDHGexRequestMsg { min_bits: 1024, preferred_bits: 8000, max_bits: 8192 }, want: 4096 }, struct { name: string, request: KexDHGexRequestMsg, want: integer, want_err: boolean } { name: "No group in range", request: KexDHGexRequestMsg { min_bits: 2500, preferred_bits: 2500, max_bits: 2900 }, want_err: true } }
    for tt in tests {
        t.run(tt.name, function(t_1: &testing::T) {
            let (got, err) = choose_dh(tt.request)
            if (err != nil) != tt.want_err {
                t_1.errorf("chooseDH() error = %v, wantErr %t", err, tt.want_err)
                return
            }
            if tt.want_err {
                return
            }
            if got == nil {
                t_1.fatalf("chooseDH() returned nil big.Int but expected success")
            }
            if got.bit_len() != tt.want {
                t_1.errorf("chooseDH() got size = %d, want %d", got.bit_len(), tt.want)
            }
            {
                let want = expected(tt.want)
                if got.cmp(want) != 0 {
                    t_1.errorf("chooseDH() returned the wrong group for size %d", tt.want)
                }
            }
        })
    }
}

export function benchmark_kexes(b: &testing::B) {
    struct KexResultErr {
        result: &KexResult,
        err: Error,
    }
    for (name, kex) in kex_algo_map {
        b.run(name, function(b_1: &testing::B) {
            {
                let mutable i = 0
                while i < b_1.n {
                    let (t1, t2) = mem_pipe()
                    let mutable s = Channel<KexResultErr>::new(1)
                    let mutable c = Channel<KexResultErr>::new(1)
                    let magics: HandshakeMagics = HandshakeMagics {}
                    concurrently { function() {
                        let (r, e) = kex.client(t1, rand::reader, &magics)
                        t1.close()
                        c.send(KexResultErr { result: r, err: e })
                    }() }
                    concurrently { function() {
                        let (r_1, e_1) = kex.server(t2, rand::reader, &magics, assert_as<AlgorithmSigner>(test_signers["ecdsa"]), test_signers["ecdsa"].public_key().type())
                        t2.close()
                        s.send(KexResultErr { result: r_1, err: e_1 })
                    }() }
                    let client_res = c.receive()
                    let server_res = s.receive()
                    if client_res.err != nil {
                        panic(fmt::sprintf("client: %v", client_res.err))
                    }
                    if server_res.err != nil {
                        panic(fmt::sprintf("server: %v", server_res.err))
                    }
                    i += 1
                }
            }
        })
    }
}
