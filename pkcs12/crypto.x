// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module pkcs12

import bytes
import crypto.cipher
import crypto.des
import crypto.x509.pkix
import encoding.asn1
import errors
import "golang.org/x/crypto/pkcs12/internal/rc2"

let oid_pbe_with_sha_and3_key_triple_descbc = (([integer]) { 1, 2, 840, 113549, 1, 12, 1, 3 } as asn1::ObjectIdentifier)
let oid_pbe_with_sha_and40_bit_rc2_cbc = (([integer]) { 1, 2, 840, 113549, 1, 12, 1, 6 } as asn1::ObjectIdentifier)

// pbeCipher is an abstraction of a PKCS#12 cipher.
interface PbeCipher {
    private function create(key: [byte]) -> (cipher::Block, Error)
    private function derive_key(salt: [byte], password: [byte], iterations: integer) -> [byte]
    private function derive_iv(salt: [byte], password: [byte], iterations: integer) -> [byte]
}

struct ShaWithTripleDESCBC {
}

function (self_recv: ShaWithTripleDESCBC).create(key: [byte]) -> (cipher::Block, Error) {
    return des::new_triple_des_cipher(key)
}

function (self_recv: ShaWithTripleDESCBC).derive_key(salt: [byte], password: [byte], iterations: integer) -> [byte] {
    return pbkdf(sha1_sum, 20, 64, salt, password, iterations, 1, 24)
}

function (self_recv: ShaWithTripleDESCBC).derive_iv(salt: [byte], password: [byte], iterations: integer) -> [byte] {
    return pbkdf(sha1_sum, 20, 64, salt, password, iterations, 2, 8)
}

struct ShaWith40BitRC2CBC {
}

function (self_recv: ShaWith40BitRC2CBC).create(key: [byte]) -> (cipher::Block, Error) {
    return rc2::new(key, key.length() * 8)
}

function (self_recv: ShaWith40BitRC2CBC).derive_key(salt: [byte], password: [byte], iterations: integer) -> [byte] {
    return pbkdf(sha1_sum, 20, 64, salt, password, iterations, 1, 5)
}

function (self_recv: ShaWith40BitRC2CBC).derive_iv(salt: [byte], password: [byte], iterations: integer) -> [byte] {
    return pbkdf(sha1_sum, 20, 64, salt, password, iterations, 2, 8)
}

struct PbeParams {
    export salt: [byte] `json:"Salt" xml:"Salt,xdefault"`,
    export iterations: integer `json:"Iterations" xml:"Iterations,xdefault"`,
}

function pb_decrypter_for(algorithm: pkix::AlgorithmIdentifier, password: [byte]) -> (cipher::BlockMode, integer, Error) {
    let mutable cipher_type: PbeCipher = nil
    when {
        algorithm.algorithm.equal(oid_pbe_with_sha_and3_key_triple_descbc) => {
            cipher_type = ShaWithTripleDESCBC {}
        }
        algorithm.algorithm.equal(oid_pbe_with_sha_and40_bit_rc2_cbc) => {
            cipher_type = ShaWith40BitRC2CBC {}
        }
        _ => {
            return (nil, 0, (("algorithm " + algorithm.algorithm.string() + " is not supported") as NotImplementedError))
        }
    }
    let params: PbeParams = PbeParams {}
    {
        let err = unmarshal(algorithm.parameters.full_bytes, &params)
        if err != nil {
            return (nil, 0, err)
        }
    }
    if (params.iterations < 0) or (params.iterations > MAX_ITERATIONS) {
        return (nil, 0, ("iteration count is invalid or too high" as NotImplementedError))
    }
    let key = cipher_type.derive_key(params.salt, password, params.iterations)
    let iv = cipher_type.derive_iv(params.salt, password, params.iterations)
    let (block, err_1) = cipher_type.create(key)
    if err_1 != nil {
        return (nil, 0, err_1)
    }
    return (cipher::new_cbc_decrypter(block, iv), block.block_size(), nil)
}

function pb_decrypt(info: Decryptable, password: [byte]) -> ([byte], Error) {
    let mutable decrypted: [byte] = nil
    _ = decrypted
    let mutable err: Error = nil
    _ = err
    let (cbc, block_size, _tmp) = pb_decrypter_for(info.algorithm(), password)
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    let encrypted = info.data()
    if encrypted.length() == 0 {
        return (nil, errors::new("pkcs12: empty encrypted data"))
    }
    if (encrypted.length() % block_size) != 0 {
        return (nil, errors::new("pkcs12: input is not a multiple of the block size"))
    }
    decrypted = ([byte])::with_length(encrypted.length())
    cbc.crypt_blocks(decrypted, encrypted)
    let ps_len = (decrypted[decrypted.length() - 1] as integer)
    if (ps_len == 0) or (ps_len > block_size) {
        return (nil, err_decryption)
    }
    if decrypted.length() < ps_len {
        return (nil, err_decryption)
    }
    let ps = decrypted[decrypted.length() - ps_len..]
    decrypted = decrypted[..<decrypted.length() - ps_len]
    if not bytes::equal(ps, bytes::repeat(([byte]) { (ps_len as byte) }, ps_len)) {
        return (nil, err_decryption)
    }
    return (decrypted, err)
}

// decryptable abstracts an object that contains ciphertext.
interface Decryptable {
    function algorithm() -> pkix::AlgorithmIdentifier
    function data() -> [byte]
}
