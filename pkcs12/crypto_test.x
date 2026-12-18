// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module pkcs12

import bytes
import crypto.x509.pkix
import encoding.asn1
import testing

let sha1_with_triple_des = (([integer]) { 1, 2, 840, 113549, 1, 12, 1, 3 } as asn1::ObjectIdentifier)

export function test_pb_decrypter_for_iteration_limit(t: &testing::T) {
    let (pass, _) = bmp_string("Sesame open")
    let tests = ([struct { name: string, iterations: integer, want_err: boolean }]) { struct { name: string, iterations: integer, want_err: boolean } { name: "at limit", iterations: MAX_ITERATIONS, want_err: false }, struct { name: string, iterations: integer, want_err: boolean } { name: "over limit", iterations: MAX_ITERATIONS + 1, want_err: true }, struct { name: string, iterations: integer, want_err: boolean } { name: "negative", iterations: -1, want_err: true }, struct { name: string, iterations: integer, want_err: boolean } { name: "max int", iterations: (1 << 31) - 1, want_err: true } }
    for tt in tests {
        t.run(tt.name, function(t_1: &testing::T) {
            let (params, _) = asn1::marshal(PbeParams { salt: ([byte]) { 1, 2, 3, 4, 5, 6, 7, 8 }, iterations: tt.iterations })
            let alg = pkix::AlgorithmIdentifier { algorithm: sha1_with_triple_des, parameters: asn1::RawValue { full_bytes: params } }
            let (_, _, err) = pb_decrypter_for(alg, pass)
            if tt.want_err {
                {
                    let (_, ok) = try_as<NotImplementedError>(err)
                    if not ok {
                        t_1.errorf("iterations=%d: got %v, want NotImplementedError", tt.iterations, err)
                    }
                }
            } else {
                if err != nil {
                    t_1.errorf("iterations=%d: unexpected error: %v", tt.iterations, err)
                }
            }
        })
    }
}

export function test_pb_decrypter_for(t: &testing::T) {
    let (params, _) = asn1::marshal(PbeParams { salt: ([byte]) { 1, 2, 3, 4, 5, 6, 7, 8 }, iterations: 2048 })
    let mutable alg = pkix::AlgorithmIdentifier { algorithm: (([integer]) { 1, 2, 3 } as asn1::ObjectIdentifier), parameters: asn1::RawValue { full_bytes: params } }
    let (pass, _) = bmp_string("Sesame open")
    let (_, _, mutable err) = pb_decrypter_for(alg, pass)
    {
        let (_, ok) = try_as<NotImplementedError>(err)
        if not ok {
            t.errorf("expected not implemented error, got: %T %s", err, err)
        }
    }
    alg.algorithm = sha1_with_triple_des
    let (cbc, block_size, _tmp) = pb_decrypter_for(alg, pass)
    err = _tmp
    if err != nil {
        t.errorf("unexpected error from pbDecrypterFor %v", err)
    }
    if block_size != 8 {
        t.errorf("unexpected block size %d, wanted 8", block_size)
    }
    let plaintext = ([byte]) { 1, 2, 3, 4, 5, 6, 7, 8 }
    let expected_ciphertext = ([byte]) { 185, 73, 135, 249, 137, 1, 122, 247 }
    let ciphertext = ([byte])::with_length(plaintext.length())
    cbc.crypt_blocks(ciphertext, plaintext)
    if bytes::compare(ciphertext, expected_ciphertext) != 0 {
        t.errorf("bad ciphertext, got %x but wanted %x", ciphertext, expected_ciphertext)
    }
}

let pb_decrypt_tests = ([struct { in: [byte], expected: [byte], expected_error: Error }]) { struct { in: [byte], expected: [byte], expected_error: Error } { in: ("\x33\x73\xf3\x9f\xda\x49\xae\xfc\xa0\x9a\xdf\x5a\x58\xa0\xea\x46" as [byte]), expected: ("A secret!" as [byte]), expected_error: nil }, struct { in: [byte], expected: [byte], expected_error: Error } { in: ("\x33\x73\xf3\x9f\xda\x49\xae\xfc\x96\x24\x2f\x71\x7e\x32\x3f\xe7" as [byte]), expected: ("A secret" as [byte]), expected_error: nil }, struct { in: [byte], expected: [byte], expected_error: Error } { in: ("\x35\x0c\xc0\x8d\xab\xa9\x5d\x30\x7f\x9a\xec\x6a\xd8\x9b\x9c\xd9" as [byte]), expected: nil, expected_error: err_decryption }, struct { in: [byte], expected: [byte], expected_error: Error } { in: ("\xb2\xf9\x6e\x06\x60\xae\x20\xcf\x08\xa0\x7b\xd9\x6b\x20\xef\x41" as [byte]), expected: nil, expected_error: err_decryption } }

export function test_pb_decrypt(t: &testing::T) {
    for (i, test) in pb_decrypt_tests {
        let decryptable = TestDecryptable { data_field: test.in, algorithm_field: pkix::AlgorithmIdentifier { algorithm: sha1_with_triple_des, parameters: PbeParams { salt: ("\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8" as [byte]), iterations: 4096 }.raw_asn1() } }
        let (password, _) = bmp_string("sesame")
        let (plaintext, err) = pb_decrypt(decryptable, password)
        if err != test.expected_error {
            t.errorf("#%d: got error %q, but wanted %q", i, err, test.expected_error)
            continue
        }
        if not bytes::equal(plaintext, test.expected) {
            t.errorf("#%d: got %x, but wanted %x", i, plaintext, test.expected)
        }
    }
}

struct TestDecryptable {
    data_field: [byte],
    algorithm_field: pkix::AlgorithmIdentifier,
}

export function (d: TestDecryptable).algorithm() -> pkix::AlgorithmIdentifier {
    return d.algorithm_field
}

export function (d: TestDecryptable).data() -> [byte] {
    return d.data_field
}

export function (params: PbeParams).raw_asn1() -> asn1::RawValue {
    let mutable raw: asn1::RawValue = asn1::RawValue {}
    _ = raw
    let (asn1_bytes, mutable err) = asn1::marshal(params)
    if err != nil {
        panic(err)
    }
    (_, err) = asn1::unmarshal(asn1_bytes, &raw)
    if err != nil {
        panic(err)
    }
    return raw
}
