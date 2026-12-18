// Copyright 2014 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import bytes
import crypto.dsa
import crypto.ecdsa
import crypto.ed25519
import crypto.elliptic
import crypto.rand
import crypto.rsa
import crypto.sha256
import crypto.x509
import encoding.asn1
import encoding.base64
import encoding.hex
import encoding.pem
import errors
import fmt
import io
import math.big
import reflect
import strings
import testing
import "golang.org/x/crypto/ssh/testdata"

function raw_key(pub: PublicKey) -> any {
    when pub is {
        &RsaPublicKey as k => {
            return (k as (&rsa::PublicKey))
        }
        &EcdsaPublicKey as k => {
            return (k as (&ecdsa::PublicKey))
        }
        Ed25519PublicKey as k => {
            return (k as (ed25519::PublicKey))
        }
        &Certificate as k => {
            return k
        }
    }
    panic("unknown key type")
}

export function test_key_marshal_parse(t: &testing::T) {
    for (_, priv) in test_signers {
        let pub = priv.public_key()
        let (roundtrip, err) = parse_public_key(pub.marshal())
        if err != nil {
            t.errorf("ParsePublicKey(%T): %v", pub, err)
        }
        let k1 = raw_key(pub)
        let k2 = raw_key(roundtrip)
        if not reflect::deep_equal(k1, k2) {
            t.errorf("got %#v in roundtrip, want %#v", k2, k1)
        }
    }
}

export function test_parse_public_key_with_signing_algo_as_key_format(t: &testing::T) {
    let key = ("rsa-sha2-256 AAAADHJzYS1zaGEyLTI1NgAAAAMBAAEAAAEBAJ7qMyjLXEJCCJmRknuCLo0uPi5GrPY5pQYr84lhlN8Gor5KVL2LKYCW4e70r5xzj7SrHHSCft1FMlYg1KDO9xrprJh733kQqAPWETmSuH0EfRtGtcH6EarKyVxk6As076/yNiiMKVBtG0RPa1L7FviTfcYK4vnCCVrbv3RmA5CCzuG5BSMbRLxzVb4Ri3p8jhxYT8N4QGe/2yqvJLys5vQ9szpZR3tcFp3DJIVZhBRfR6LnoY23XZniAAMQaUVBX86dXQ++dNwAwZSXSt9Og+AniOCiBYqhNVa5n3DID/H7YtEtG+CbZr3r2KD3fv8AfSLRar4XOp8rsRdD31h/kr8=" as [byte])
    let (_, _, _, _, err) = parse_authorized_key(key)
    if err == nil {
        t.fatal("parsing a public key using a signature algorithm as the key format succeeded unexpectedly")
    }
    if not strings::contains(err.error(), "signature algorithm \"rsa-sha2-256\" isn't a key format") {
        t.errorf("got %v, expected 'signature algorithm \"rsa-sha2-256\" isn't a key format'", err)
    }
}

export function test_parse_public_key_unknown_algo_sanitized(t: &testing::T) {
    let in = marshal(struct { export algo: string `json:"Algo" xml:"Algo,xdefault"` } { algo: "evil\x1b[31m\r\n" })
    let (_, err) = parse_public_key(in)
    if err == nil {
        t.fatal("parsing a public key with an unknown algorithm succeeded unexpectedly")
    }
    {
        let want = "ssh: unknown key algorithm: \"evil\\x1b[31m\\r\\n\""
        if err.error() != want {
            t.errorf("got %q, want %q", err, want)
        }
    }
}

export function test_verify_signature_format_sanitized(t: &testing::T) {
    let (ec_key, mutable err) = ecdsa::generate_key(elliptic::p256(), rand::reader)
    if err != nil {
        t.fatal(err)
    }
    let (ed_pub, _, _tmp) = ed25519::generate_key(rand::reader)
    err = _tmp
    if err != nil {
        t.fatal(err)
    }
    let mutable keys = ({string: PublicKey}) { "sk-ecdsa": &SkECDSAPublicKey { PublicKey: ec_key.public_key }, "sk-ed25519": &SkEd25519PublicKey { PublicKey: ed_pub }, "cert": test_signers["cert"].public_key() }
    for (name, k) in test_public_keys {
        keys[name] = k
    }
    const FORMAT = "evil\x1b[31m\r\n"
    for (name_1, k_1) in keys {
        t.run(name_1, function(t_1: &testing::T) {
            let err_1 = k_1.verify(("data" as [byte]), &Signature { format: FORMAT })
            if err_1 == nil {
                t_1.fatal("Verify succeeded unexpectedly")
            }
            let got = err_1.error()
            if not strings::contains(got, "\"evil\\x1b[31m\\r\\n\"") {
                t_1.errorf("got %q, want it to contain the quoted signature format", got)
            }
            {
                let bad = "\n\r\x1b"
                if strings::contains_any(got, bad) {
                    t_1.errorf("got %q, want none of %q", got, bad)
                }
            }
        })
    }
}

export function test_unsupported_curves(t: &testing::T) {
    let (raw, mutable err) = ecdsa::generate_key(elliptic::p224(), rand::reader)
    if err != nil {
        t.fatalf("GenerateKey: %v", err)
    }
    {
        (_, err) = new_signer_from_key(raw)
        if (err == nil) or not strings::contains(err.error(), "only P-256") {
            t.fatalf("NewPrivateKey should not succeed with P-224, got: %v", err)
        }
    }
    {
        (_, err) = new_public_key(&raw.public_key)
        if (err == nil) or not strings::contains(err.error(), "only P-256") {
            t.fatalf("NewPublicKey should not succeed with P-224, got: %v", err)
        }
    }
}

export function test_new_public_key(t: &testing::T) {
    for (_, k) in test_signers {
        let raw = raw_key(k.public_key())
        {
            let (_, ok) = try_as<&Certificate>(raw)
            if ok {
                continue
            }
        }
        let (pub, err) = new_public_key(raw)
        if err != nil {
            t.errorf("NewPublicKey(%#v): %v", raw, err)
        }
        if not reflect::deep_equal(k.public_key(), pub) {
            t.errorf("NewPublicKey(%#v) = %#v, want %#v", raw, pub, k.public_key())
        }
    }
}

export function test_key_sign_verify(t: &testing::T) {
    for (_, priv) in test_signers {
        let pub = priv.public_key()
        let data = ("sign me" as [byte])
        let (mutable sig, err) = priv.sign(rand::reader, data)
        if err != nil {
            t.fatalf("Sign(%T): %v", priv, err)
        }
        {
            let err_1 = pub.verify(data, sig)
            if err_1 != nil {
                t.errorf("publicKey.Verify(%T): %v", priv, err_1)
            }
        }
        sig.blob[5] += 1
        {
            let err_2 = pub.verify(data, sig)
            if err_2 == nil {
                t.errorf("publicKey.Verify on broken sig did not fail")
            }
        }
    }
}

export function test_key_sign_with_algorithm_verify(t: &testing::T) {
    for (k, priv) in test_signers {
        {
            let (algorithm_signer, ok) = try_as<MultiAlgorithmSigner>(priv)
            if not ok {
                t.errorf("Signers %q constructed by ssh package should always implement the MultiAlgorithmSigner interface: %T", k, priv)
            } else {
                let pub = priv.public_key()
                let data = ("sign me" as [byte])
                let sign_with_alg_test_case = function(algorithm: string, expected_alg: string) {
                    let (mutable sig, err) = algorithm_signer.sign_with_algorithm(rand::reader, data, algorithm)
                    if err != nil {
                        t.fatalf("Sign(%T): %v", priv, err)
                    }
                    if sig.format != expected_alg {
                        t.errorf("signature format did not match requested signature algorithm: %s != %s", sig.format, expected_alg)
                    }
                    {
                        let err_1 = pub.verify(data, sig)
                        if err_1 != nil {
                            t.errorf("publicKey.Verify(%T): %v", priv, err_1)
                        }
                    }
                    sig.blob[5] += 1
                    {
                        let err_2 = pub.verify(data, sig)
                        if err_2 == nil {
                            t.errorf("publicKey.Verify on broken sig did not fail")
                        }
                    }
                }
                let (default_sig, err_3) = priv.sign(rand::reader, data)
                if err_3 != nil {
                    t.fatalf("Sign(%T): %v", priv, err_3)
                }
                sign_with_alg_test_case("", default_sig.format)
                if pub.type() == KEY_ALGO_RSA {
                    for algorithm_1 in ([string]) { KEY_ALGO_RSA, KEY_ALGO_RSASHA256, KEY_ALGO_RSASHA512 } {
                        sign_with_alg_test_case(algorithm_1, algorithm_1)
                    }
                }
            }
        }
    }
}

export function test_key_sign_with_short_signature(t: &testing::T) {
    let signer = assert_as<AlgorithmSigner>(test_signers["rsa"])
    let pub = signer.public_key()
    let tests = ([struct { algorithm: string, data: [byte] }]) { struct { algorithm: string, data: [byte] } { algorithm: KEY_ALGO_RSA, data: ("sign me92" as [byte]) }, struct { algorithm: string, data: [byte] } { algorithm: KEY_ALGO_RSASHA256, data: ("sign me294" as [byte]) }, struct { algorithm: string, data: [byte] } { algorithm: KEY_ALGO_RSASHA512, data: ("sign me60" as [byte]) } }
    for tt in tests {
        let (mutable sig, err) = signer.sign_with_algorithm(rand::reader, tt.data, tt.algorithm)
        if err != nil {
            t.fatalf("Sign(%T): %v", signer, err)
        }
        if sig.blob[0] != 0 {
            t.errorf("%s: Expected signature with a leading 0", tt.algorithm)
        }
        sig.blob = sig.blob[1..]
        {
            let err_1 = pub.verify(tt.data, sig)
            if err_1 != nil {
                t.errorf("publicKey.Verify(%s): %v", tt.algorithm, err_1)
            }
        }
    }
}

export function test_parse_rsa_private_key(t: &testing::T) {
    let key = test_private_keys["rsa"]
    let (rsa_1, ok) = try_as<&rsa::PrivateKey>(key)
    if not ok {
        t.fatalf("got %T, want *rsa.PrivateKey", rsa_1)
    }
    {
        let err = rsa_1.validate()
        if err != nil {
            t.errorf("Validate: %v", err)
        }
    }
}

export function test_parse_rsa_modulus_limit(t: &testing::T) {
    let rsa16384 = "ssh-rsa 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"
    {
        let (_, _, _, _, mutable err) = parse_authorized_key((rsa16384 as [byte]))
        if err != nil {
            t.fatalf("ParseAuthorizedKey rejected a 16384-bit modulus: %v", err)
        }
    }
    let n = (&big::Int {}).lsh(big::new_int(1), 16384)
    let (pub, mutable err_1) = new_public_key(&rsa::PublicKey { n: n, e: 65537 })
    if err_1 != nil {
        t.fatalf("NewPublicKey: %v", err_1)
    }
    (_, err_1) = parse_public_key(pub.marshal())
    if err_1 == nil {
        t.fatal("ParsePublicKey accepted a modulus larger than 16384 bits; expected it to be rejected")
    }
    let expected_error = "rsa modulus too large"
    if not strings::contains(err_1.error(), expected_error) {
        t.errorf("unexpected error message: got %q, want substring %q", err_1.error(), expected_error)
    }
}

export function test_parse_private_key_rsa_modulus16384(t: &testing::T) {
    let rsa16384 = ("-----BEGIN OPENSSH PRIVATE KEY-----\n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\nQHAxNnM=\n-----END OPENSSH PRIVATE KEY-----\n" as [byte])
    {
        let (_, err) = parse_raw_private_key(rsa16384)
        if err != nil {
            t.fatalf("ParseRawPrivateKey rejected a 16384-bit modulus: %v", err)
        }
    }
}

export function test_parse_ec_private_key(t: &testing::T) {
    let key = test_private_keys["ecdsa"]
    let (ec_key, ok) = try_as<&ecdsa::PrivateKey>(key)
    if not ok {
        t.fatalf("got %T, want *ecdsa.PrivateKey", ec_key)
    }
    if not validate_ec_public_key(ec_key.public_key.curve, ec_key.public_key.x, ec_key.public_key.y) {
        t.fatalf("public key does not validate.")
    }
}

export function test_parse_encrypted_private_keys_with_passphrase(t: &testing::T) {
    let data = ("sign me" as [byte])
    for tt in testdata::pem_encrypted_keys {
        t.run(tt.name, function(t_1: &testing::T) {
            let (_, mutable err) = parse_private_key_with_passphrase(tt.pem_bytes, ("incorrect" as [byte]))
            if err != x509::incorrect_password_error {
                t_1.errorf("got %v want IncorrectPasswordError", err)
            }
            let (s, _tmp) = parse_private_key_with_passphrase(tt.pem_bytes, (tt.encryption_key as [byte]))
            err = _tmp
            if err != nil {
                t_1.fatalf("ParsePrivateKeyWithPassphrase returned error: %s", err)
            }
            let (sig, _tmp_1) = s.sign(rand::reader, data)
            err = _tmp_1
            if err != nil {
                t_1.fatalf("Signer.Sign: %v", err)
            }
            {
                let mutable err_1 = s.public_key().verify(data, sig)
                if err_1 != nil {
                    t_1.errorf("Verify failed: %v", err_1)
                }
            }
            (_, err) = parse_private_key(tt.pem_bytes)
            if err == nil {
                t_1.fatalf("ParsePrivateKey succeeded, expected an error")
            }
            {
                let (mutable err_2, ok) = try_as<&PassphraseMissingError>(err)
                if not ok {
                    t_1.errorf("got error %q, want PassphraseMissingError", err_2)
                } else if tt.includes_public_key {
                    if err_2.public_key == nil {
                        t_1.fatalf("expected PassphraseMissingError.PublicKey not to be nil")
                    }
                    let (got, want) = (err_2.public_key.marshal(), s.public_key().marshal())
                    if not bytes::equal(got, want) {
                        t_1.errorf("error field %q doesn't match signer public key %q", got, want)
                    }
                }
            }
        })
    }
}

export function test_parse_encrypted_private_keys_with_unsupported_ciphers(t: &testing::T) {
    for tt in testdata::unsupported_cipher_data {
        t.run(tt.name, function(t_1: &testing::T) {
            let (_, err) = parse_private_key_with_passphrase(tt.pem_bytes, (tt.encryption_key as [byte]))
            if err == nil {
                t_1.fatalf("expected 'unknown cipher' error for %q, got nil", tt.name)
            }
            if not strings::contains(err.error(), "unknown cipher") {
                t_1.errorf("wanted 'unknown cipher' error, got %v", err.error())
            }
        })
    }
}

export function test_parse_encrypted_private_keys_with_incorrect_passphrase(t: &testing::T) {
    let pem_1 = testdata::pem_encrypted_keys[0].pem_bytes
    {
        let mutable i = 0
        while i < 4096 {
            let (_, err) = parse_raw_private_key_with_passphrase(pem_1, (fmt::sprintf("%d", i) as [byte]))
            if not errors::is(err, x509::incorrect_password_error) {
                t.fatalf("expected error: %v, got: %v", x509::incorrect_password_error, err)
            }
            i += 1
        }
    }
}

export function test_parse_encrypted_private_key_excessive_bcrypt_rounds(t: &testing::T) {
    let kdf_opts = marshal(struct { export salt: [byte] `json:"Salt" xml:"Salt,xdefault"`, export rounds: uint32 `json:"Rounds" xml:"Rounds,xdefault"` } { salt: ("salt-not-used" as [byte]), rounds: (1 << 11) + 1 })
    let header = marshal(OpenSSHEncryptedPrivateKey { cipher_name: "aes256-ctr", kdf_name: "bcrypt", kdf_opts: (kdf_opts as string), num_keys: 1 })
    let pem_bytes = pem::encode_to_memory(&pem::Block { type: "OPENSSH PRIVATE KEY", bytes: (PRIVATE_KEY_AUTH_MAGIC as [byte]).extend(header) })
    let (_, err) = parse_raw_private_key_with_passphrase(pem_bytes, ("password" as [byte]))
    if err == nil {
        t.fatal("expected error for excessive bcrypt rounds, got nil")
    }
    if not strings::contains(err.error(), "bcrypt KDF rounds") {
        t.errorf("got error %q, want substring %q", err.error(), "bcrypt KDF rounds")
    }
}

export function test_dsa_unsupported(t: &testing::T) {
    let dsa_pem = ("-----BEGIN DSA PRIVATE KEY-----\nMIIBuwIBAAKBgQD6PDSEyXiI9jfNs97WuM46MSDCYlOqWw80ajN16AohtBncs1YB\nlHk//dQOvCYOsYaE+gNix2jtoRjwXhDsc25/IqQbU1ahb7mB8/rsaILRGIbA5WH3\nEgFtJmXFovDz3if6F6TzvhFpHgJRmLYVR8cqsezL3hEZOvvs2iH7MorkxwIVAJHD\nnD82+lxh2fb4PMsIiaXudAsBAoGAQRf7Q/iaPRn43ZquUhd6WwvirqUj+tkIu6eV\n2nZWYmXLlqFQKEy4Tejl7Wkyzr2OSYvbXLzo7TNxLKoWor6ips0phYPPMyXld14r\njuhT24CrhOzuLMhDduMDi032wDIZG4Y+K7ElU8Oufn8Sj5Wge8r6ANmmVgmFfynr\nFhdYCngCgYEA3ucGJ93/Mx4q4eKRDxcWD3QzWyqpbRVRRV1Vmih9Ha/qC994nJFz\nDQIdjxDIT2Rk2AGzMqFEB68Zc3O+Wcsmz5eWWzEwFxaTwOGWTyDqsDRLm3fD+QYj\nnOwuxb0Kce+gWI8voWcqC9cyRm09jGzu2Ab3Bhtpg8JJ8L7gS3MRZK4CFEx4UAfY\nFmsr0W6fHB9nhS4/UXM8\n-----END DSA PRIVATE KEY-----\n" as [byte])
    {
        let (_, err) = parse_raw_private_key(dsa_pem)
        if err == nil {
            t.error("ParseRawPrivateKey accepted a DSA key")
        }
    }
    {
        let (_, err_1) = parse_private_key(dsa_pem)
        if err_1 == nil {
            t.error("ParsePrivateKey accepted a DSA key")
        }
    }
    let (block, _) = pem::decode(dsa_pem)
    {
        let (_, err_2) = parse_dsa_private_key(block.bytes)
        if err_2 == nil {
            t.error("ParseDSAPrivateKey accepted a DSA key")
        }
    }
    let k: struct { export version: integer `json:"Version" xml:"Version,xdefault"`, export p: &big::Int `json:"P" xml:"P,xdefault"`, export q: &big::Int `json:"Q" xml:"Q,xdefault"`, export g: &big::Int `json:"G" xml:"G,xdefault"`, export y: &big::Int `json:"Y" xml:"Y,xdefault"`, export x: &big::Int `json:"X" xml:"X,xdefault"` } = struct { export version: integer `json:"Version" xml:"Version,xdefault"`, export p: &big::Int `json:"P" xml:"P,xdefault"`, export q: &big::Int `json:"Q" xml:"Q,xdefault"`, export g: &big::Int `json:"G" xml:"G,xdefault"`, export y: &big::Int `json:"Y" xml:"Y,xdefault"`, export x: &big::Int `json:"X" xml:"X,xdefault"` } {}
    {
        let (_, err_3) = asn1::unmarshal(block.bytes, &k)
        if err_3 != nil {
            t.fatal(err_3)
        }
    }
    let priv = &dsa::PrivateKey { public_key: dsa::PublicKey { parameters: dsa::Parameters { p: k.p, q: k.q, g: k.g }, y: k.y }, x: k.x }
    {
        let (_, err_4) = new_signer_from_key(priv)
        if err_4 == nil {
            t.error("NewSignerFromKey accepted a DSA key")
        }
    }
    {
        let (_, err_5) = new_public_key(&priv.public_key)
        if err_5 == nil {
            t.error("NewPublicKey accepted a DSA key")
        }
    }
    let pub = marshal(struct { export name: string `json:"Name" xml:"Name,xdefault"`, export p: &big::Int `json:"P" xml:"P,xdefault"`, export q: &big::Int `json:"Q" xml:"Q,xdefault"`, export g: &big::Int `json:"G" xml:"G,xdefault"`, export y: &big::Int `json:"Y" xml:"Y,xdefault"` } { name: INSECURE_KEY_ALGO_DSA, p: priv.public_key.parameters.p, q: priv.public_key.parameters.q, g: priv.public_key.parameters.g, y: priv.public_key.y })
    {
        let (_, err_6) = parse_public_key(pub)
        if err_6 == nil {
            t.error("ParsePublicKey accepted a DSA key")
        }
    }
    let authorized_key = INSECURE_KEY_ALGO_DSA + " " + base64::std_encoding.encode_to_string(pub)
    {
        let (_, _, _, _, err_7) = parse_authorized_key((authorized_key as [byte]))
        if err_7 == nil {
            t.error("ParseAuthorizedKey accepted a DSA key")
        }
    }
    let cert = marshal(struct { export name: string `json:"Name" xml:"Name,xdefault"`, export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"` } { name: INSECURE_CERT_ALGO_DS_AV01, rest: pub })
    {
        let (_, err_8) = parse_public_key(cert)
        if err_8 == nil {
            t.error("ParsePublicKey accepted a DSA certificate")
        }
    }
}

// getTestKey returns a public key, and its base64 encoding.
function get_test_key() -> (PublicKey, string) {
    let k = test_public_keys["rsa"]
    let b = &bytes::Buffer {}
    let e = base64::new_encoder(base64::std_encoding, b)
    e.write(k.marshal())
    e.close()
    return (k, b.string())
}

export function test_marshal_parse_public_key(t: &testing::T) {
    let (pub, pub_serialized) = get_test_key()
    let line = fmt::sprintf("%s %s user@host", pub.type(), pub_serialized)
    let auth_keys = marshal_authorized_key(pub)
    let actual_fields = strings::fields((auth_keys as string))
    if actual_fields.length() == 0 {
        t.fatalf("failed authKeys: %v", auth_keys)
    }
    let expected_fields = strings::fields(line)[0..<2]
    if not reflect::deep_equal(actual_fields, expected_fields) {
        t.errorf("got %v, expected %v", actual_fields, expected_fields)
    }
    let (act_pub, _, _, _, err) = parse_authorized_key((line as [byte]))
    if err != nil {
        t.fatalf("cannot parse %v: %v", line, err)
    }
    if not reflect::deep_equal(act_pub, pub) {
        t.errorf("got %v, expected %v", act_pub, pub)
    }
}

export function test_marshal_private_key(t: &testing::T) {
    let tests = ([struct { name: string }]) { struct { name: string } { name: "rsa-openssh-format" }, struct { name: string } { name: "ed25519" }, struct { name: string } { name: "p256-openssh-format" }, struct { name: string } { name: "p384-openssh-format" }, struct { name: string } { name: "p521-openssh-format" } }
    for tt in tests {
        t.run(tt.name, function(t_1: &testing::T) {
            let (expected, ok) = test_private_keys[tt.name]
            if not ok {
                t_1.fatalf("cannot find key %s", tt.name)
            }
            let (block, mutable err) = marshal_private_key(expected, "test@golang.org")
            if err != nil {
                t_1.fatalf("cannot marshal %s: %v", tt.name, err)
            }
            let (key, _tmp) = parse_raw_private_key(pem::encode_to_memory(block))
            err = _tmp
            if err != nil {
                t_1.fatalf("cannot parse %s: %v", tt.name, err)
            }
            if not reflect::deep_equal(expected, key) {
                t_1.errorf("unexpected marshaled key %s", tt.name)
            }
        })
    }
}

export function test_marshal_private_key_with_passphrase(t: &testing::T) {
    let tests = ([struct { name: string }]) { struct { name: string } { name: "rsa-openssh-format" }, struct { name: string } { name: "ed25519" }, struct { name: string } { name: "p256-openssh-format" }, struct { name: string } { name: "p384-openssh-format" }, struct { name: string } { name: "p521-openssh-format" } }
    for tt in tests {
        t.run(tt.name, function(t_1: &testing::T) {
            let (expected, ok) = test_private_keys[tt.name]
            if not ok {
                t_1.fatalf("cannot find key %s", tt.name)
            }
            let (block, mutable err) = marshal_private_key_with_passphrase(expected, "test@golang.org", ("test-passphrase" as [byte]))
            if err != nil {
                t_1.fatalf("cannot marshal %s: %v", tt.name, err)
            }
            let (key, _tmp) = parse_raw_private_key_with_passphrase(pem::encode_to_memory(block), ("test-passphrase" as [byte]))
            err = _tmp
            if err != nil {
                t_1.fatalf("cannot parse %s: %v", tt.name, err)
            }
            if not reflect::deep_equal(expected, key) {
                t_1.errorf("unexpected marshaled key %s", tt.name)
            }
        })
    }
}

struct TestAuthResult {
    pub_key: PublicKey,
    options: [string],
    comments: string,
    rest: string,
    ok: boolean,
}

function test_authorized_keys(t: &testing::T, auth_keys: [byte], expected: [TestAuthResult]) {
    let mutable rest = auth_keys
    let mutable values: [TestAuthResult] = nil
    while rest.length() > 0 {
        let mutable r: TestAuthResult = TestAuthResult {}
        let mutable err: Error = nil
        (r.pub_key, r.comments, r.options, rest, err) = parse_authorized_key(rest)
        r.ok = (err == nil)
        t.log(err)
        r.rest = (rest as string)
        values = values.appending(r)
    }
    if not reflect::deep_equal(values, expected) {
        t.errorf("got %#v, expected %#v", values, expected)
    }
}

export function test_authorized_key_basic(t: &testing::T) {
    let (pub, pub_serialized) = get_test_key()
    let line = "ssh-rsa " + pub_serialized + " user@host"
    test_authorized_keys(t, (line as [byte]), ([TestAuthResult]) { TestAuthResult { pub_key: pub, options: nil, comments: "user@host", rest: "", ok: true } })
}

export function test_auth(t: &testing::T) {
    let (pub, pub_serialized) = get_test_key()
    let auth_with_options = ([string]) { "# comments to ignore before any keys...", "", "env=\"HOME=/home/root\",no-port-forwarding ssh-rsa " + pub_serialized + " user@host", "# comments to ignore, along with a blank line", "", "env=\"HOME=/home/root2\" ssh-rsa " + pub_serialized + " user2@host2", "", "# more comments, plus a invalid entry", "ssh-rsa data-that-will-not-parse user@host3" }
    for eol in ([string]) { "\n", "\r\n" } {
        let auth_options = strings::join(auth_with_options, eol)
        let rest2 = strings::join(auth_with_options[3..], eol)
        let rest3 = strings::join(auth_with_options[6..], eol)
        test_authorized_keys(t, (auth_options as [byte]), ([TestAuthResult]) { TestAuthResult { pub_key: pub, options: ([string]) { "env=\"HOME=/home/root\"", "no-port-forwarding" }, comments: "user@host", rest: rest2, ok: true }, TestAuthResult { pub_key: pub, options: ([string]) { "env=\"HOME=/home/root2\"" }, comments: "user2@host2", rest: rest3, ok: true }, TestAuthResult { pub_key: nil, options: nil, comments: "", rest: "", ok: false } })
    }
}

export function test_auth_with_quoted_space_in_env(t: &testing::T) {
    let (pub, pub_serialized) = get_test_key()
    let auth_with_quoted_space_in_env = (("env=\"HOME=/home/root dir\",no-port-forwarding ssh-rsa " + pub_serialized + " user@host") as [byte])
    test_authorized_keys(t, (auth_with_quoted_space_in_env as [byte]), ([TestAuthResult]) { TestAuthResult { pub_key: pub, options: ([string]) { "env=\"HOME=/home/root dir\"", "no-port-forwarding" }, comments: "user@host", rest: "", ok: true } })
}

export function test_auth_with_quoted_comma_in_env(t: &testing::T) {
    let (pub, pub_serialized) = get_test_key()
    let auth_with_quoted_comma_in_env = (("env=\"HOME=/home/root,dir\",no-port-forwarding ssh-rsa " + pub_serialized + "   user@host") as [byte])
    test_authorized_keys(t, (auth_with_quoted_comma_in_env as [byte]), ([TestAuthResult]) { TestAuthResult { pub_key: pub, options: ([string]) { "env=\"HOME=/home/root,dir\"", "no-port-forwarding" }, comments: "user@host", rest: "", ok: true } })
}

export function test_auth_with_quoted_quote_in_env(t: &testing::T) {
    let (pub, pub_serialized) = get_test_key()
    let auth_with_quoted_quote_in_env = (("env=\"HOME=/home/\\\"root dir\",no-port-forwarding" + "\t" + "ssh-rsa" + "\t" + pub_serialized + "   user@host") as [byte])
    let auth_with_double_quoted_quote = (("no-port-forwarding,env=\"HOME=/home/ \\\"root dir\\\"\" ssh-rsa " + pub_serialized + "\t" + "user@host") as [byte])
    test_authorized_keys(t, (auth_with_quoted_quote_in_env as [byte]), ([TestAuthResult]) { TestAuthResult { pub_key: pub, options: ([string]) { "env=\"HOME=/home/\\\"root dir\"", "no-port-forwarding" }, comments: "user@host", rest: "", ok: true } })
    test_authorized_keys(t, (auth_with_double_quoted_quote as [byte]), ([TestAuthResult]) { TestAuthResult { pub_key: pub, options: ([string]) { "no-port-forwarding", "env=\"HOME=/home/ \\\"root dir\\\"\"" }, comments: "user@host", rest: "", ok: true } })
}

export function test_auth_with_invalid_space(t: &testing::T) {
    let (_, pub_serialized) = get_test_key()
    let auth_with_invalid_space = (("env=\"HOME=/home/root dir\", no-port-forwarding ssh-rsa " + pub_serialized + " user@host\n#more to follow but still no valid keys") as [byte])
    test_authorized_keys(t, (auth_with_invalid_space as [byte]), ([TestAuthResult]) { TestAuthResult { pub_key: nil, options: nil, comments: "", rest: "", ok: false } })
}

export function test_auth_with_missing_quote(t: &testing::T) {
    let (pub, pub_serialized) = get_test_key()
    let auth_with_missing_quote = (("env=\"HOME=/home/root,no-port-forwarding ssh-rsa " + pub_serialized + " user@host\nenv=\"HOME=/home/root\",shared-control ssh-rsa " + pub_serialized + " user@host") as [byte])
    test_authorized_keys(t, (auth_with_missing_quote as [byte]), ([TestAuthResult]) { TestAuthResult { pub_key: pub, options: ([string]) { "env=\"HOME=/home/root\"", "shared-control" }, comments: "user@host", rest: "", ok: true } })
}

export function test_invalid_entry(t: &testing::T) {
    let auth_invalid = ("ssh-rsa" as [byte])
    let (_, _, _, _, err) = parse_authorized_key(auth_invalid)
    if err == nil {
        t.errorf("got valid entry for %q", auth_invalid)
    }
}

export function test_authorized_key_option_without_key_type(t: &testing::T) {
    let (_, pub_serialized) = get_test_key()
    for opt in ([string]) { "restrict", "no-pty", "no-port-forwarding", "no-agent-forwarding" } {
        let line = opt + " " + pub_serialized
        test_authorized_keys(t, (line as [byte]), ([TestAuthResult]) { TestAuthResult { pub_key: nil, options: nil, comments: "", rest: "", ok: false } })
    }
}

export function test_authorized_key_type_mismatch(t: &testing::T) {
    let (_, pub_serialized) = get_test_key()
    let lines = ([string]) { "ssh-ed25519 " + pub_serialized + " user@host", "restrict ssh-ed25519 " + pub_serialized + " user@host", "rsa-sha2-512 " + pub_serialized + " user@host" }
    for line in lines {
        test_authorized_keys(t, (line as [byte]), ([TestAuthResult]) { TestAuthResult { pub_key: nil, options: nil, comments: "", rest: "", ok: false } })
    }
}

export function test_authorized_key_certificate(t: &testing::T) {
    let cert_line = testdata::ssh_certificates["rsa-user-testcertificate"]
    let (mutable key, _, mutable options, _, mutable err) = parse_authorized_key(cert_line)
    if err != nil {
        t.fatalf("ParseAuthorizedKey on certificate: %v", err)
    }
    {
        let (_, ok) = try_as<&Certificate>(key)
        if not ok {
            t.fatalf("got %T, want *Certificate", key)
        }
    }
    if options.length() != 0 {
        t.errorf("got options %v, want none", options)
    }
    (key, _, options, _, err) = parse_authorized_key(("cert-authority " as [byte]).extend(cert_line))
    if err != nil {
        t.fatalf("ParseAuthorizedKey on cert-authority certificate: %v", err)
    }
    {
        let (_, ok_1) = try_as<&Certificate>(key)
        if not ok_1 {
            t.fatalf("got %T, want *Certificate", key)
        }
    }
    if not reflect::deep_equal(options, ([string]) { "cert-authority" }) {
        t.errorf("got options %v, want [cert-authority]", options)
    }
}

export function test_authorized_key_non_ascii_whitespace(t: &testing::T) {
    let (pub, pub_serialized) = get_test_key()
    for line in ([string]) { "\u00a0ssh-rsa " + pub_serialized + " user@host", "\vssh-rsa " + pub_serialized + " user@host", "ssh-rsa " + pub_serialized + "\u00a0" } {
        test_authorized_keys(t, (line as [byte]), ([TestAuthResult]) { TestAuthResult { pub_key: nil, options: nil, comments: "", rest: "", ok: false } })
    }
    test_authorized_keys(t, ((" \tssh-rsa " + pub_serialized + " user@host \t") as [byte]), ([TestAuthResult]) { TestAuthResult { pub_key: pub, options: nil, comments: "user@host", rest: "", ok: true } })
}

export function test_authorized_key_carriage_return(t: &testing::T) {
    let (pub, pub_serialized) = get_test_key()
    test_authorized_keys(t, (("ssh-rsa " + pub_serialized + " user@host\r\n") as [byte]), ([TestAuthResult]) { TestAuthResult { pub_key: pub, options: nil, comments: "user@host", rest: "", ok: true } })
    test_authorized_keys(t, (("ssh-rsa " + pub_serialized + " com\rment") as [byte]), ([TestAuthResult]) { TestAuthResult { pub_key: pub, options: nil, comments: "com\rment", rest: "", ok: true } })
}

export function test_authorized_key_option_with_key_type(t: &testing::T) {
    let (pub, pub_serialized) = get_test_key()
    let line = "restrict ssh-rsa " + pub_serialized + " user@host"
    test_authorized_keys(t, (line as [byte]), ([TestAuthResult]) { TestAuthResult { pub_key: pub, options: ([string]) { "restrict" }, comments: "user@host", rest: "", ok: true } })
}

let known_hosts_parse_tests = ([struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string }]) { struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string } { input: "", err: "EOF", marker: "", comment: "", hosts: nil, rest: "" }, struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string } { input: "# Just a comment", err: "EOF", marker: "", comment: "", hosts: nil, rest: "" }, struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string } { input: "   \t   ", err: "EOF", marker: "", comment: "", hosts: nil, rest: "" }, struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string } { input: "localhost ssh-rsa {RSAPUB}", err: "", marker: "", comment: "", hosts: ([string]) { "localhost" }, rest: "" }, struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string } { input: "localhost\tssh-rsa {RSAPUB}", err: "", marker: "", comment: "", hosts: ([string]) { "localhost" }, rest: "" }, struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string } { input: "localhost\tssh-rsa {RSAPUB}\tcomment comment", err: "", marker: "", comment: "comment comment", hosts: ([string]) { "localhost" }, rest: "" }, struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string } { input: "localhost\tssh-rsa {RSAPUB}\tcomment comment\n", err: "", marker: "", comment: "comment comment", hosts: ([string]) { "localhost" }, rest: "" }, struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string } { input: "localhost\tssh-rsa {RSAPUB}\tcomment comment\r\n", err: "", marker: "", comment: "comment comment", hosts: ([string]) { "localhost" }, rest: "" }, struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string } { input: "localhost\tssh-rsa {RSAPUB}\tcomment comment\r\nnext line", err: "", marker: "", comment: "comment comment", hosts: ([string]) { "localhost" }, rest: "next line" }, struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string } { input: "localhost,[host2:123]\tssh-rsa {RSAPUB}\tcomment comment", err: "", marker: "", comment: "comment comment", hosts: ([string]) { "localhost", "[host2:123]" }, rest: "" }, struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string } { input: "@marker \tlocalhost,[host2:123]\tssh-rsa {RSAPUB}", err: "", marker: "marker", comment: "", hosts: ([string]) { "localhost", "[host2:123]" }, rest: "" }, struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string } { input: "@marker \tlocalhost,[host2:123]\tssh-rsa aabbccdd", err: "short read", marker: "", comment: "", hosts: nil, rest: "" }, struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string } { input: "localhost ssh-rsa aabbccdd\nnext line", err: "short read", marker: "", comment: "", hosts: nil, rest: "next line" }, struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string } { input: "localhost ssh-ed25519 {RSAPUB}\nnext line", err: "key type mismatch", marker: "", comment: "", hosts: nil, rest: "next line" }, struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string } { input: "localhost ssh-rsa\nnext line", err: "invalid entry", marker: "", comment: "", hosts: nil, rest: "next line" }, struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string } { input: "localhost ssh-ed25519 {RSAPUB}", err: "key type mismatch", marker: "", comment: "", hosts: nil, rest: "" }, struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string } { input: "localhost ssh-rsa {RSAPUB} a comment with several words", err: "", marker: "", comment: "a comment with several words", hosts: ([string]) { "localhost" }, rest: "" }, struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string } { input: "@cert-authority localhost ssh-rsa {RSAPUB} a comment with several words", err: "", marker: "cert-authority", comment: "a comment with several words", hosts: ([string]) { "localhost" }, rest: "" }, struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string } { input: "host\rname ssh-rsa {RSAPUB}", err: "", marker: "", comment: "", hosts: ([string]) { "host\rname" }, rest: "" }, struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string } { input: "localhost ssh-rsa {RSAPUB} com\rment", err: "", marker: "", comment: "com\rment", hosts: ([string]) { "localhost" }, rest: "" }, struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string } { input: "local\vhost ssh-rsa {RSAPUB}", err: "", marker: "", comment: "", hosts: ([string]) { "local\vhost" }, rest: "" }, struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string } { input: "\vlocalhost ssh-rsa {RSAPUB}", err: "", marker: "", comment: "", hosts: ([string]) { "\vlocalhost" }, rest: "" }, struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string } { input: "\u00a0#localhost ssh-rsa {RSAPUB}", err: "", marker: "", comment: "", hosts: ([string]) { "\u00a0#localhost" }, rest: "" }, struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string } { input: "localhost ssh-rsa {RSAPUB}\v", err: "illegal base64 data", marker: "", comment: "", hosts: nil, rest: "" }, struct { input: string, err: string, marker: string, comment: string, hosts: [string], rest: string } { input: "localhost ssh-rsa \v{RSAPUB}", err: "illegal base64 data", marker: "", comment: "", hosts: nil, rest: "" } }

export function test_known_hosts_parsing(t: &testing::T) {
    let (rsa_pub, rsa_pub_serialized) = get_test_key()
    for (i, test) in known_hosts_parse_tests {
        let mutable expected_key: PublicKey = nil
        const RSA_KEY_TOKEN = "{RSAPUB}"
        let mutable input = test.input
        if strings::contains(input, RSA_KEY_TOKEN) {
            expected_key = rsa_pub
            input = strings::replace_all(test.input, RSA_KEY_TOKEN, rsa_pub_serialized)
        }
        let (marker, hosts, pub_key, comment, rest, err) = parse_known_hosts((input as [byte]))
        if err != nil {
            if test.err.length() == 0 {
                t.errorf("#%d: unexpectedly failed with %q", i, err)
            } else if not strings::contains(err.error(), test.err) {
                t.errorf("#%d: expected error containing %q, but got %q", i, test.err, err)
            }
            {
                let rest_1 = (rest as string)
                if rest_1 != test.rest {
                    t.errorf("#%d: expected remaining input to be %q, but got %q", i, test.rest, rest_1)
                }
            }
            continue
        } else if test.err.length() != 0 {
            t.errorf("#%d: succeeded but expected error including %q", i, test.err)
            continue
        }
        if not reflect::deep_equal(expected_key, pub_key) {
            t.errorf("#%d: expected key %#v, but got %#v", i, expected_key, pub_key)
        }
        if marker != test.marker {
            t.errorf("#%d: expected marker %q, but got %q", i, test.marker, marker)
        }
        if comment != test.comment {
            t.errorf("#%d: expected comment %q, but got %q", i, test.comment, comment)
        }
        if not reflect::deep_equal(test.hosts, hosts) {
            t.errorf("#%d: expected hosts %#v, but got %#v", i, test.hosts, hosts)
        }
        {
            let rest_2 = (rest as string)
            if rest_2 != test.rest {
                t.errorf("#%d: expected remaining input to be %q, but got %q", i, test.rest, rest_2)
            }
        }
    }
}

export function test_fingerprint_legacy_md5(t: &testing::T) {
    let (pub, _) = get_test_key()
    let fingerprint = fingerprint_legacy_md5(pub)
    let want = "b7:ef:d3:d5:89:29:52:96:9f:df:47:41:4d:15:37:f4"
    if fingerprint != want {
        t.errorf("got fingerprint %q want %q", fingerprint, want)
    }
}

export function test_fingerprint_sha256(t: &testing::T) {
    let (pub, _) = get_test_key()
    let fingerprint = fingerprint_sha256(pub)
    let want = "SHA256:fi5+D7UmDZDE9Q2sAVvvlpcQSIakN4DERdINgXd2AnE"
    if fingerprint != want {
        t.errorf("got fingerprint %q want %q", fingerprint, want)
    }
}

export function test_invalid_keys(t: &testing::T) {
    let key_types = ([string]) { "RSA PRIVATE KEY", "PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY", "OPENSSH PRIVATE KEY" }
    for key_type in key_types {
        for data_len in ([integer]) { 0, 1, 2, 5, 10, 20 } {
            let data = ([byte])::with_length(data_len)
            {
                let (_, err) = io::read_full(rand::reader, data)
                if err != nil {
                    t.fatal(err)
                }
            }
            let buf: bytes::Buffer = bytes::Buffer {}
            pem::encode(&buf, &pem::Block { type: key_type, bytes: data })
            parse_raw_private_key(buf.bytes())
        }
    }
}

export function test_sk_keys(t: &testing::T) {
    for d in testdata::sk_data {
        let (pk, _, _, _, err) = parse_authorized_key(d.pub_key)
        if err != nil {
            t.fatalf("parseAuthorizedKey returned error: %v", err)
        }
        let sig_buf = ([byte])::with_length(hex::decoded_len(d.hex_signature.length()))
        {
            let (_, err_1) = hex::decode(sig_buf, d.hex_signature)
            if err_1 != nil {
                t.fatalf("hex.Decode() failed: %v", err_1)
            }
        }
        let data_buf = ([byte])::with_length(hex::decoded_len(d.hex_data.length()))
        {
            let (_, err_2) = hex::decode(data_buf, d.hex_data)
            if err_2 != nil {
                t.fatalf("hex.Decode() failed: %v", err_2)
            }
        }
        let (mutable sig, _, ok) = parse_signature(sig_buf)
        if not ok {
            t.fatalf("parseSignature(%v) failed", sig_buf)
        }
        {
            let err_3 = pk.verify(data_buf, sig)
            if err_3 != nil {
                t.errorf("%s: PublicKey.Verify(%v, %v) failed: %v", d.name, data_buf, sig, err_3)
            }
        }
        let invalid_data = ("INVALID DATA" as [byte])
        {
            let err_4 = pk.verify(invalid_data, sig)
            if err_4 == nil {
                t.errorf("%s with invalid data: PublicKey.Verify(%v, %v) passed unexpectedly", d.name, invalid_data, sig)
            }
        }
        sig.blob[5] = ('A' as byte)
        {
            let err_5 = pk.verify(data_buf, sig)
            if err_5 == nil {
                t.errorf("%s with corrupted signature: PublicKey.Verify(%v, %v) passed unexpectedly", d.name, data_buf, sig)
            }
        }
    }
}

// skTestHarness builds SK-formatted signatures over a fixed payload
// using a caller-supplied signing function, letting tests vary the UP
// flag byte without duplicating the wire-format scaffolding.
struct SkTestHarness {
    format: string,
    application: string,
    data: [byte],
    sign_digest: (digest: [byte]) -> [byte],
    sign_blob: (blob: [byte]) -> [byte],
}

function (h: SkTestHarness).sign_1(t: &testing::T, flags: byte) -> &Signature {
    t.helper()
    let hsh = sha256::new()
    hsh.write((h.application as [byte]))
    let app_digest = hsh.sum(nil)
    hsh.reset()
    hsh.write(h.data)
    let data_digest = hsh.sum(nil)
    let counter: uint32 = 1
    let blob = struct { export application_digest: [byte] `ssh:"rest" json:"ApplicationDigest" xml:"ApplicationDigest,xdefault"`, export flags: byte `json:"Flags" xml:"Flags,xdefault"`, export counter: uint32 `json:"Counter" xml:"Counter,xdefault"`, export message_digest: [byte] `ssh:"rest" json:"MessageDigest" xml:"MessageDigest,xdefault"` } { application_digest: app_digest, flags: flags, counter: counter, message_digest: data_digest }
    let marshalled = marshal(blob)
    let mutable sig_blob: [byte] = nil
    if h.sign_digest != nil {
        hsh.reset()
        hsh.write(marshalled)
        sig_blob = h.sign_digest(hsh.sum(nil))
    } else {
        sig_blob = h.sign_blob(marshalled)
    }
    return &Signature { format: h.format, blob: sig_blob, rest: marshal(struct { export flags: byte `json:"Flags" xml:"Flags,xdefault"`, export counter: uint32 `json:"Counter" xml:"Counter,xdefault"` } { flags: flags, counter: counter }) }
}

export function test_sk_user_presence(t: &testing::T) {
    let (ec_key, err) = ecdsa::generate_key(elliptic::p256(), rand::reader)
    if err != nil {
        t.fatal(err)
    }
    let h = SkTestHarness { format: "sk-ecdsa-sha2-nistp256@openssh.com", application: "ssh:", data: ("test data" as [byte]), sign_digest: function(digest: [byte]) -> [byte] {
        let (r, s, err_1) = ecdsa::sign(rand::reader, ec_key, digest)
        if err_1 != nil {
            t.fatal(err_1)
        }
        return marshal(struct { export r: &big::Int `json:"R" xml:"R,xdefault"`, export s: &big::Int `json:"S" xml:"S,xdefault"` } { r: r, s: s })
    } }
    let mutable pk = &SkECDSAPublicKey { application: h.application, PublicKey: ec_key.public_key }
    {
        let err_2 = pk.verify(h.data, h.sign_1(t, FLAG_USER_PRESENCE))
        if err_2 != nil {
            t.errorf("Verify failed with UP=1: %v", err_2)
        }
    }
    let sig_no_up = h.sign_1(t, 0)
    {
        let err_3 = pk.verify(h.data, sig_no_up)
        if not errors::is(err_3, err_sk_missing_user_presence) {
            t.errorf("expected errSKMissingUserPresence, got: %v", err_3)
        }
    }
    {
        let err_4 = pk.verify(h.data, h.sign_1(t, 0x04))
        if not errors::is(err_4, err_sk_missing_user_presence) {
            t.errorf("UV-only (flags=0x04): expected errSKMissingUserPresence, got: %v", err_4)
        }
    }
    pk.no_touch_required = true
    {
        let err_5 = pk.verify(h.data, sig_no_up)
        if err_5 != nil {
            t.errorf("Verify with noTouchRequired failed: %v", err_5)
        }
    }
    {
        let err_6 = pk.verify(h.data, h.sign_1(t, FLAG_USER_PRESENCE | 0x04))
        if err_6 != nil {
            t.errorf("Verify UP|UV with noTouchRequired failed: %v", err_6)
        }
    }
}

export function test_sk_key_without_up(t: &testing::T) {
    let (ec_key, mutable err) = ecdsa::generate_key(elliptic::p256(), rand::reader)
    if err != nil {
        t.fatal(err)
    }
    let (ed_pub, _, _tmp) = ed25519::generate_key(rand::reader)
    err = _tmp
    if err != nil {
        t.fatal(err)
    }
    let sk_ec = &SkECDSAPublicKey { PublicKey: ec_key.public_key }
    let sk_ed = &SkEd25519PublicKey { PublicKey: ed_pub }
    let cert_ec = &Certificate { key: &SkECDSAPublicKey { PublicKey: ec_key.public_key } }
    let cert_ed = &Certificate { key: &SkEd25519PublicKey { PublicKey: ed_pub } }
    let (rsa_key, _tmp_1) = rsa::generate_key(rand::reader, 2048)
    err = _tmp_1
    if err != nil {
        t.fatal(err)
    }
    let (rsa_pub, _tmp_2) = new_public_key(&rsa_key.public_key)
    err = _tmp_2
    if err != nil {
        t.fatal(err)
    }
    let cert_rsa = &Certificate { key: rsa_pub }
    let got_ec = sk_key_without_up(sk_ec)
    if got_ec == sk_ec {
        t.error("skECDSAPublicKey: expected a clone, got the original pointer")
    }
    if not assert_as<&SkECDSAPublicKey>(got_ec).no_touch_required {
        t.error("skECDSAPublicKey clone: noTouchRequired not set")
    }
    if sk_ec.no_touch_required {
        t.error("skECDSAPublicKey: original mutated")
    }
    let got_ed = sk_key_without_up(sk_ed)
    if got_ed == sk_ed {
        t.error("skEd25519PublicKey: expected a clone, got the original pointer")
    }
    if not assert_as<&SkEd25519PublicKey>(got_ed).no_touch_required {
        t.error("skEd25519PublicKey clone: noTouchRequired not set")
    }
    if sk_ed.no_touch_required {
        t.error("skEd25519PublicKey: original mutated")
    }
    let original_inner_ec = cert_ec.key
    let got_cert_ec = sk_key_without_up(cert_ec)
    if got_cert_ec == cert_ec {
        t.error("*Certificate(SK ecdsa): expected a clone, got the original pointer")
    }
    {
        let got = assert_as<&SkECDSAPublicKey>(assert_as<&Certificate>(got_cert_ec).key)
        if not got.no_touch_required {
            t.error("*Certificate(SK ecdsa): inner clone missing noTouchRequired")
        }
    }
    if cert_ec.key != original_inner_ec {
        t.error("*Certificate(SK ecdsa): original cert's Key pointer mutated")
    }
    if assert_as<&SkECDSAPublicKey>(original_inner_ec).no_touch_required {
        t.error("*Certificate(SK ecdsa): original inner key mutated")
    }
    let got_cert_ed = sk_key_without_up(cert_ed)
    if got_cert_ed == cert_ed {
        t.error("*Certificate(SK ed25519): expected a clone, got the original pointer")
    }
    {
        let got_1 = assert_as<&SkEd25519PublicKey>(assert_as<&Certificate>(got_cert_ed).key)
        if not got_1.no_touch_required {
            t.error("*Certificate(SK ed25519): inner clone missing noTouchRequired")
        }
    }
    {
        let got_2 = sk_key_without_up(cert_rsa)
        if got_2 != cert_rsa {
            t.error("*Certificate(RSA): expected the original pointer back")
        }
    }
    {
        let got_3 = sk_key_without_up(rsa_pub)
        if got_3 != rsa_pub {
            t.error("rsaPublicKey: expected the original pointer back")
        }
    }
    let nested_cert = &Certificate { key: &Certificate { key: sk_ec } }
    {
        let got_4 = sk_key_without_up(nested_cert)
        if got_4 != nested_cert {
            t.error("*Certificate wrapping *Certificate: expected the original pointer back")
        }
    }
    let mutable self_cycle = &Certificate {}
    self_cycle.key = self_cycle
    {
        let got_5 = sk_key_without_up(self_cycle)
        if got_5 != self_cycle {
            t.error("self-referential *Certificate: expected the original pointer back")
        }
    }
}

export function test_no_touch_allowed(t: &testing::T) {
    let (ec_key, err) = ecdsa::generate_key(elliptic::p256(), rand::reader)
    if err != nil {
        t.fatal(err)
    }
    let sk = &SkECDSAPublicKey { PublicKey: ec_key.public_key }
    let cert_no_ext = &Certificate { key: sk }
    let cert_opt_out = &Certificate { key: sk, Permissions: Permissions { extensions: ({string: string}) { "no-touch-required": "" } } }
    let cert_opt_out_non_empty = &Certificate { key: sk, Permissions: Permissions { extensions: ({string: string}) { "no-touch-required": "yes" } } }
    let cert_crit_only = &Certificate { key: sk, Permissions: Permissions { critical_options: ({string: string}) { "no-touch-required": "" } } }
    let perms_empty = &Permissions {}
    let perms_opt_out = &Permissions { extensions: ({string: string}) { "no-touch-required": "" } }
    let perms_crit_only = &Permissions { critical_options: ({string: string}) { "no-touch-required": "" } }
    let cases = ([struct { name: string, pub: PublicKey, perms: &Permissions, want: boolean }]) { struct { name: string, pub: PublicKey, perms: &Permissions, want: boolean } { name: "nil perms, no cert", pub: sk, perms: nil, want: false }, struct { name: string, pub: PublicKey, perms: &Permissions, want: boolean } { name: "empty perms, no cert", pub: sk, perms: perms_empty, want: false }, struct { name: string, pub: PublicKey, perms: &Permissions, want: boolean } { name: "perms opt-out, raw key", pub: sk, perms: perms_opt_out, want: true }, struct { name: string, pub: PublicKey, perms: &Permissions, want: boolean } { name: "nil perms, cert opt-out", pub: cert_opt_out, perms: nil, want: true }, struct { name: string, pub: PublicKey, perms: &Permissions, want: boolean } { name: "nil perms, cert opt-out non-empty value", pub: cert_opt_out_non_empty, perms: nil, want: true }, struct { name: string, pub: PublicKey, perms: &Permissions, want: boolean } { name: "nil perms, cert no ext", pub: cert_no_ext, perms: nil, want: false }, struct { name: string, pub: PublicKey, perms: &Permissions, want: boolean } { name: "perms opt-out, cert no ext", pub: cert_no_ext, perms: perms_opt_out, want: true }, struct { name: string, pub: PublicKey, perms: &Permissions, want: boolean } { name: "empty perms, cert opt-out", pub: cert_opt_out, perms: perms_empty, want: true }, struct { name: string, pub: PublicKey, perms: &Permissions, want: boolean } { name: "critical-options only, raw key", pub: sk, perms: perms_crit_only, want: false }, struct { name: string, pub: PublicKey, perms: &Permissions, want: boolean } { name: "critical-options only, cert", pub: cert_crit_only, perms: nil, want: false } }
    for tc in cases {
        t.run(tc.name, function(t_1: &testing::T) {
            {
                let got = no_touch_allowed(tc.pub, tc.perms)
                if got != tc.want {
                    t_1.errorf("noTouchAllowed = %v, want %v", got, tc.want)
                }
            }
        })
    }
}

export function test_sk_user_presence_ed25519(t: &testing::T) {
    let (pub, priv, err) = ed25519::generate_key(rand::reader)
    if err != nil {
        t.fatal(err)
    }
    let h = SkTestHarness { format: "sk-ssh-ed25519@openssh.com", application: "ssh:", data: ("test data" as [byte]), sign_blob: function(blob: [byte]) -> [byte] {
        return ed25519::sign(priv, blob)
    } }
    let mutable pk = &SkEd25519PublicKey { application: h.application, PublicKey: pub }
    {
        let err_1 = pk.verify(h.data, h.sign_1(t, FLAG_USER_PRESENCE))
        if err_1 != nil {
            t.errorf("Verify failed with UP=1: %v", err_1)
        }
    }
    let sig_no_up = h.sign_1(t, 0)
    {
        let err_2 = pk.verify(h.data, sig_no_up)
        if not errors::is(err_2, err_sk_missing_user_presence) {
            t.errorf("expected errSKMissingUserPresence, got: %v", err_2)
        }
    }
    pk.no_touch_required = true
    {
        let err_3 = pk.verify(h.data, sig_no_up)
        if err_3 != nil {
            t.errorf("Verify with noTouchRequired failed: %v", err_3)
        }
    }
}

export function test_new_signer_with_algos(t: &testing::T) {
    let (algorith_signer, ok) = try_as<AlgorithmSigner>(test_signers["rsa"])
    if not ok {
        t.fatal("rsa test signer does not implement the AlgorithmSigner interface")
    }
    let (_, mutable err) = new_signer_with_algorithms(algorith_signer, nil)
    if err == nil {
        t.error("signer with algos created with no algorithms")
    }
    (_, err) = new_signer_with_algorithms(algorith_signer, ([string]) { KEY_ALGO_ED25519 })
    if err == nil {
        t.error("signer with algos created with invalid algorithms")
    }
    (_, err) = new_signer_with_algorithms(algorith_signer, ([string]) { CERT_ALGO_RSASHA256V01 })
    if err == nil {
        t.error("signer with algos created with certificate algorithms")
    }
    let (mas, _tmp) = new_signer_with_algorithms(algorith_signer, ([string]) { KEY_ALGO_RSASHA256, KEY_ALGO_RSASHA512 })
    err = _tmp
    if err != nil {
        t.errorf("unable to create signer with valid algorithms: %v", err)
    }
    (_, err) = new_signer_with_algorithms(mas, ([string]) { KEY_ALGO_RSA })
    if err == nil {
        t.error("signer with algos created with restricted algorithms")
    }
}

export function test_crypto_public_key(t: &testing::T) {
    for (_, priv) in test_signers {
        let p1 = priv.public_key()
        let (key, ok) = try_as<CryptoPublicKey>(p1)
        if not ok {
            continue
        }
        let (mutable p2, err) = new_public_key(key.crypto_public_key())
        if err != nil {
            t.fatalf("NewPublicKey(CryptoPublicKey) failed for %s, got: %v", p1.type(), err)
        }
        if not reflect::deep_equal(p1, p2) {
            t.errorf("got %#v in NewPublicKey, want %#v", p2, p1)
        }
    }
    for d in testdata::sk_data {
        let (p1_1, _, _, _, err_1) = parse_authorized_key(d.pub_key)
        if err_1 != nil {
            t.fatalf("parseAuthorizedKey returned error: %v", err_1)
        }
        let (k1, ok_1) = try_as<CryptoPublicKey>(p1_1)
        if not ok_1 {
            t.fatalf("%T does not implement CryptoPublicKey", p1_1)
        }
        let mutable p2_1: PublicKey = nil
        when k1.crypto_public_key() is {
            &ecdsa::PublicKey as pub => {
                p2_1 = &SkECDSAPublicKey { application: "ssh:", PublicKey: *pub }
            }
            ed25519::PublicKey as pub => {
                p2_1 = &SkEd25519PublicKey { application: "ssh:", PublicKey: pub }
            }
            _ => {
                let pub = k1.crypto_public_key()
                t.fatalf("unexpected type %T from CryptoPublicKey()", pub)
            }
        }
        if not reflect::deep_equal(p1_1, p2_1) {
            t.errorf("got %#v, want %#v", p2_1, p1_1)
        }
    }
}

export function test_parse_cert_with_cert_signature_key(t: &testing::T) {
    let cert_bytes = ("-----BEGIN SSH CERTIFICATE-----\nAAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIPSp27hvNSB0\nIotJnVhjC4zxNgNS8BHlUCxD0VJi4D/eAAAAIIJMi1e5qfx+IFuKD/p/Ssqcb3os\nCpOw/4wBs1pQ53zwAAAAAAAAAAEAAAACAAAAAAAAABMAAAAPZm9vLmV4YW1wbGUu\nY29tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAT0AAAAgc3NoLWVkMjU1\nMTktY2VydC12MDFAb3BlbnNzaC5jb20AAAAg+sNYhCO35mQT1UBMpmMk8ey+culd\nIU8vBlPEl4B07swAAAAggiv+RLnboS4znGCVl/n1jDg2uD0h15tW4s/04eS2mLQA\nAAAAAAAAAQAAAAIAAAAAAAAAEwAAAA9mb28uZXhhbXBsZS5jb20AAAAAAAAAAAAA\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAMwAAAAtzc2gtZWQyNTUxOQAAACCV2wETgLKL\nKt0bRl3YUnd/ZYSlq0xJMbn4Jj3cdPWykQAAAFMAAAALc3NoLWVkMjU1MTkAAABA\nWOdbRGEzyRAhiIK227CLUQD5caXYMV8FvSIB7toEE2M/8HnWdG9H3Rsg/v3unruQ\nJrQldnuPJNe7KOP2+zvUDgAAAFMAAAALc3NoLWVkMjU1MTkAAABAm3bIPp85ZpIe\nD+izJcUqlcAOri7HO8bULFNHT6LVegvB06xQ5TLwMlrxWUF4cafl1tSe8JQck4a6\ncLYUOHfQDw==\n-----END SSH CERTIFICATE-----\n\t" as [byte])
    let (block, _) = pem::decode(cert_bytes)
    if block == nil {
        t.fatal("invalid test certificate")
    }
    {
        let (_, err) = parse_public_key(block.bytes)
        if err == nil {
            t.fatal("parsing an SSH certificate using another certificate as signature key succeeded; expected failure")
        }
    }
}

export function test_parse_ecdsa_algorithm_mismatch(t: &testing::T) {
    let cases = ([struct { key_name: string, native_algo: string, asked_algo: string }]) { struct { key_name: string, native_algo: string, asked_algo: string } { key_name: "ecdsap256", native_algo: "ecdsa-sha2-nistp256", asked_algo: "ecdsa-sha2-nistp384" }, struct { key_name: string, native_algo: string, asked_algo: string } { key_name: "ecdsap256", native_algo: "ecdsa-sha2-nistp256", asked_algo: "ecdsa-sha2-nistp521" }, struct { key_name: string, native_algo: string, asked_algo: string } { key_name: "ecdsap384", native_algo: "ecdsa-sha2-nistp384", asked_algo: "ecdsa-sha2-nistp256" }, struct { key_name: string, native_algo: string, asked_algo: string } { key_name: "ecdsap384", native_algo: "ecdsa-sha2-nistp384", asked_algo: "ecdsa-sha2-nistp521" }, struct { key_name: string, native_algo: string, asked_algo: string } { key_name: "ecdsap521", native_algo: "ecdsa-sha2-nistp521", asked_algo: "ecdsa-sha2-nistp256" }, struct { key_name: string, native_algo: string, asked_algo: string } { key_name: "ecdsap521", native_algo: "ecdsa-sha2-nistp521", asked_algo: "ecdsa-sha2-nistp384" } }
    for tc in cases {
        t.run(tc.native_algo + "_as_" + tc.asked_algo, function(t_1: &testing::T) {
            let pub_key = test_public_keys[tc.key_name]
            let (algo, in, ok) = parse_string(pub_key.marshal())
            if not ok {
                t_1.fatal("unable to parse public key wire format")
            }
            if (algo as string) != tc.native_algo {
                t_1.fatalf("test setup failed: expected %q, got %q", tc.native_algo, algo)
            }
            let (_, _, err) = parse_pub_key(in, tc.asked_algo)
            if err == nil {
                t_1.fatal("expected error due to algorithm mismatch, but got nil")
            }
            if not strings::contains(err.error(), "algorithm type mismatch") {
                t_1.fatalf("unexpected error message: %v", err)
            }
        })
    }
}
