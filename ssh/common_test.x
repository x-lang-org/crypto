// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import reflect
import slices
import testing

export function test_find_agreed_algorithms(t: &testing::T) {
    let init_kex = function(mutable k: &KexInitMsg) {
        if k.kex_algos == nil {
            k.kex_algos = ([string]) { "kex1" }
        }
        if k.server_host_key_algos == nil {
            k.server_host_key_algos = ([string]) { "hostkey1" }
        }
        if k.ciphers_client_server == nil {
            k.ciphers_client_server = ([string]) { "cipher1" }
        }
        if k.ciphers_server_client == nil {
            k.ciphers_server_client = ([string]) { "cipher1" }
        }
        if k.ma_cs_client_server == nil {
            k.ma_cs_client_server = ([string]) { "mac1" }
        }
        if k.ma_cs_server_client == nil {
            k.ma_cs_server_client = ([string]) { "mac1" }
        }
        if k.compression_client_server == nil {
            k.compression_client_server = ([string]) { "compression1" }
        }
        if k.compression_server_client == nil {
            k.compression_server_client = ([string]) { "compression1" }
        }
        if k.languages_client_server == nil {
            k.languages_client_server = ([string]) { "language1" }
        }
        if k.languages_server_client == nil {
            k.languages_server_client = ([string]) { "language1" }
        }
    }
    let init_dir_algs = function(mutable a: &DirectionAlgorithms) {
        if a.cipher == "" {
            a.cipher = "cipher1"
        }
        if a.mac == "" {
            a.mac = "mac1"
        }
        if a.compression == "" {
            a.compression = "compression1"
        }
    }
    let init_algs = function(mutable a_1: &NegotiatedAlgorithms) {
        if a_1.key_exchange == "" {
            a_1.key_exchange = "kex1"
        }
        if a_1.host_key == "" {
            a_1.host_key = "hostkey1"
        }
        init_dir_algs(&a_1.read)
        init_dir_algs(&a_1.write)
    }
    struct Testcase {
        name: string,
        client_in: KexInitMsg,
        server_in: KexInitMsg,
        want_client: NegotiatedAlgorithms,
        want_server: NegotiatedAlgorithms,
        want_err: boolean,
    }
    let cases = ([Testcase]) { Testcase { name: "standard" }, Testcase { name: "no common hostkey", server_in: KexInitMsg { server_host_key_algos: ([string]) { "hostkey2" } }, want_err: true }, Testcase { name: "no common kex", server_in: KexInitMsg { kex_algos: ([string]) { "kex2" } }, want_err: true }, Testcase { name: "no common cipher", server_in: KexInitMsg { ciphers_client_server: ([string]) { "cipher2" } }, want_err: true }, Testcase { name: "client decides cipher", server_in: KexInitMsg { ciphers_client_server: ([string]) { "cipher1", "cipher2" }, ciphers_server_client: ([string]) { "cipher2", "cipher3" } }, client_in: KexInitMsg { ciphers_client_server: ([string]) { "cipher2", "cipher1" }, ciphers_server_client: ([string]) { "cipher3", "cipher2" } }, want_client: NegotiatedAlgorithms { read: DirectionAlgorithms { cipher: "cipher3" }, write: DirectionAlgorithms { cipher: "cipher2" } }, want_server: NegotiatedAlgorithms { write: DirectionAlgorithms { cipher: "cipher3" }, read: DirectionAlgorithms { cipher: "cipher2" } } } }
    for i in 0..<cases.length() {
        init_kex(&cases[i].client_in)
        init_kex(&cases[i].server_in)
        init_algs(&cases[i].want_client)
        init_algs(&cases[i].want_server)
    }
    for c in cases {
        t.run(c.name, function(t_1: &testing::T) {
            let (server_algs, server_err) = find_agreed_algorithms(false, &c.client_in, &c.server_in)
            let (client_algs, client_err) = find_agreed_algorithms(true, &c.client_in, &c.server_in)
            let server_has_err = server_err != nil
            let client_has_err = client_err != nil
            if (c.want_err != server_has_err) or (c.want_err != client_has_err) {
                t_1.fatalf("got client/server error (%v, %v), want hasError %v", client_err, server_err, c.want_err)
            }
            if c.want_err {
                return
            }
            if not reflect::deep_equal(server_algs, &c.want_server) {
                t_1.errorf("server: got algs %#v, want %#v", server_algs, &c.want_server)
            }
            if not reflect::deep_equal(client_algs, &c.want_client) {
                t_1.errorf("server: got algs %#v, want %#v", client_algs, &c.want_client)
            }
        })
    }
}

export function test_key_format_algorithms(t: &testing::T) {
    let supported_algos = supported_algorithms()
    let insecure_algos = insecure_algorithms()
    let mutable algoritms = supported_algos.public_key_auths.extend(insecure_algos.public_key_auths)
    for (cert_algo, key_algo) in cert_key_algo_names {
        if slices::contains(algoritms, key_algo) {
            algoritms = algoritms.appending(cert_algo)
        }
    }
    for algo in algoritms {
        let key_format = key_format_for_algorithm(algo)
        if key_format == "" {
            t.errorf("got empty key format for algorithm %q", algo)
        }
        if not slices::contains(algorithms_for_key_format(key_format), algo) {
            t.errorf("algorithms for key format %q, does not contain %q", key_format, algo)
        }
    }
}
