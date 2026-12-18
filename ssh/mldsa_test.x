// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build go1.27 && !fips140v1.0

module ssh

import bytes
import crypto
import crypto.ed25519
import crypto.mldsa
import crypto.rand
import crypto.x509
import encoding.base64
import encoding.binary
import encoding.pem
import errors
import net
import slices
import strings
import testing
import time
import "golang.org/x/crypto/ssh/testdata"

let mldsa_algorithms = ([string]) { KEY_ALGO_MLDSA44, KEY_ALGO_MLDSA65, KEY_ALGO_MLDSA87 }

function mldsa_test_key(t: &testing::T, algo: string) -> &mldsa::PrivateKey {
    t.helper()
    let (params, mutable err) = mldsa_parameters(algo)
    if err != nil {
        t.fatalf("mldsaParameters(%q): %v", algo, err)
    }
    let (key, _tmp) = mldsa::generate_key(params)
    err = _tmp
    if err != nil {
        t.fatalf("GenerateKey(%s): %v", params, err)
    }
    return key
}

function mldsa_test_signer(t: &testing::T, algo: string) -> Signer {
    t.helper()
    let (signer, err) = new_signer_from_key(mldsa_test_key(t, algo))
    if err != nil {
        t.fatalf("NewSignerFromKey(%s): %v", algo, err)
    }
    return signer
}

export function test_mldsa_public_key_round_trip(t: &testing::T) {
    for algo in mldsa_algorithms {
        t.run(algo, function(t_1: &testing::T) {
            let (params, mutable err) = mldsa_parameters(algo)
            if err != nil {
                t_1.fatal(err)
            }
            let signer = mldsa_test_signer(t_1, algo)
            let pub = signer.public_key()
            if pub.type() != algo {
                t_1.errorf("Type() = %q, want %q", pub.type(), algo)
            }
            let blob = pub.marshal()
            {
                let want = 4 + algo.length() + 4 + params.public_key_size()
                if blob.length() != want {
                    t_1.errorf("marshaled key is %d bytes, want %d", blob.length(), want)
                }
            }
            let (mutable parsed, _tmp) = parse_public_key(blob)
            err = _tmp
            if err != nil {
                t_1.fatalf("ParsePublicKey: %v", err)
            }
            if parsed.type() != algo {
                t_1.errorf("parsed Type() = %q, want %q", parsed.type(), algo)
            }
            if not bytes::equal(parsed.marshal(), blob) {
                t_1.error("marshaled parsed key differs from the original")
            }
            let authorized = marshal_authorized_key(pub)
            (parsed, _, _, _, err) = parse_authorized_key(authorized)
            if err != nil {
                t_1.fatalf("ParseAuthorizedKey: %v", err)
            }
            if not bytes::equal(parsed.marshal(), blob) {
                t_1.error("authorized_keys round trip changed the key")
            }
            let (crypto_pub, mutable ok) = try_as<CryptoPublicKey>(pub)
            if not ok {
                t_1.fatal("public key doesn't implement CryptoPublicKey")
            }
            let (mldsa_pub, _tmp_1) = try_as<&mldsa::PublicKey>(crypto_pub.crypto_public_key())
            ok = _tmp_1
            if not ok {
                t_1.fatalf("CryptoPublicKey returned %T, want *mldsa.PublicKey", crypto_pub.crypto_public_key())
            }
            let (ssh_pub, _tmp_2) = new_public_key(mldsa_pub)
            err = _tmp_2
            if err != nil {
                t_1.fatalf("NewPublicKey: %v", err)
            }
            if not bytes::equal(ssh_pub.marshal(), blob) {
                t_1.error("NewPublicKey round trip changed the key")
            }
            {
                let algos = assert_as<MultiAlgorithmSigner>(signer).algorithms()
                if not slices::equal(algos, ([string]) { algo }) {
                    t_1.errorf("Algorithms() = %v, want [%s]", algos, algo)
                }
            }
        })
    }
}

export function test_mldsa_sign_and_verify(t: &testing::T) {
    for algo in mldsa_algorithms {
        t.run(algo, function(t_1: &testing::T) {
            let (params, mutable err) = mldsa_parameters(algo)
            if err != nil {
                t_1.fatal(err)
            }
            let signer = mldsa_test_signer(t_1, algo)
            let data = ("sign me" as [byte])
            let (sig, _tmp) = signer.sign(rand::reader, data)
            err = _tmp
            if err != nil {
                t_1.fatalf("Sign: %v", err)
            }
            if sig.format != algo {
                t_1.errorf("signature format = %q, want %q", sig.format, algo)
            }
            if sig.blob.length() != params.signature_size() {
                t_1.errorf("signature is %d bytes, want %d", sig.blob.length(), params.signature_size())
            }
            {
                let mutable err_1 = signer.public_key().verify(data, sig)
                if err_1 != nil {
                    t_1.errorf("Verify: %v", err_1)
                }
            }
            let (pub, _tmp_1) = parse_public_key(signer.public_key().marshal())
            err = _tmp_1
            if err != nil {
                t_1.fatal(err)
            }
            {
                let mutable err_2 = pub.verify(data, sig)
                if err_2 != nil {
                    t_1.errorf("Verify after round trip: %v", err_2)
                }
            }
        })
    }
}

export function test_mldsa_verify_rejects_bad_signatures(t: &testing::T) {
    const ALGO = KEY_ALGO_MLDSA65
    let signer = mldsa_test_signer(t, ALGO)
    let pub = signer.public_key()
    let data = ("sign me" as [byte])
    let (sig, mutable err) = signer.sign(rand::reader, data)
    if err != nil {
        t.fatalf("Sign: %v", err)
    }
    let short_sig = slices::clone(sig.blob)[..<sig.blob.length() - 1]
    let long_sig = slices::clone(sig.blob).appending(0)
    let (smaller_sig, _tmp) = mldsa_test_signer(t, KEY_ALGO_MLDSA44).sign(rand::reader, data)
    err = _tmp
    if err != nil {
        t.fatalf("Sign: %v", err)
    }
    for tt in ([struct { name: string, sig: &Signature, want_err: string }]) { struct { name: string, sig: &Signature, want_err: string } { name: "wrong format", sig: &Signature { format: KEY_ALGO_ED25519, blob: sig.blob }, want_err: "signature type" }, struct { name: string, sig: &Signature, want_err: string } { name: "other parameter set format", sig: &Signature { format: KEY_ALGO_MLDSA44, blob: sig.blob }, want_err: "signature type" }, struct { name: string, sig: &Signature, want_err: string } { name: "signature from another parameter set", sig: smaller_sig, want_err: "signature type" }, struct { name: string, sig: &Signature, want_err: string } { name: "control characters in format", sig: &Signature { format: "evil\x1b[31m\r\n", blob: sig.blob }, want_err: "\"evil\\x1b[31m\\r\\n\"" }, struct { name: string, sig: &Signature, want_err: string } { name: "truncated signature", sig: &Signature { format: ALGO, blob: short_sig }, want_err: "did not verify" }, struct { name: string, sig: &Signature, want_err: string } { name: "extended signature", sig: &Signature { format: ALGO, blob: long_sig }, want_err: "did not verify" }, struct { name: string, sig: &Signature, want_err: string } { name: "empty signature", sig: &Signature { format: ALGO, blob: nil }, want_err: "did not verify" } } {
        t.run(tt.name, function(t_1: &testing::T) {
            let err_1 = pub.verify(data, tt.sig)
            if err_1 == nil {
                t_1.fatal("Verify accepted an invalid signature")
            }
            if not strings::contains(err_1.error(), tt.want_err) {
                t_1.errorf("Verify: %v, want an error containing %q", err_1, tt.want_err)
            }
        })
    }
}

export function test_mldsa_parse_public_key_rejects_invalid(t: &testing::T) {
    const ALGO = KEY_ALGO_MLDSA65
    let (params, err) = mldsa_parameters(ALGO)
    if err != nil {
        t.fatal(err)
    }
    let key = mldsa_test_key(t, ALGO)
    let pub = key.public_key().bytes()
    let marshal_1 = function(algo: string, key_1: [byte]) -> [byte] {
        return marshal(struct { export name: string `json:"Name" xml:"Name,xdefault"`, export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"` } { name: algo, key_bytes: key_1 })
    }
    for tt in ([struct { name: string, blob: [byte], want_err: string }]) { struct { name: string, blob: [byte], want_err: string } { name: "truncated key", blob: marshal_1(ALGO, pub[..<pub.length() - 1]), want_err: "invalid ML-DSA" }, struct { name: string, blob: [byte], want_err: string } { name: "extended key", blob: marshal_1(ALGO, slices::clone(pub).appending(0)), want_err: "invalid ML-DSA" }, struct { name: string, blob: [byte], want_err: string } { name: "empty key", blob: marshal_1(ALGO, nil), want_err: "invalid ML-DSA" }, struct { name: string, blob: [byte], want_err: string } { name: "key of another parameter set", blob: marshal_1(KEY_ALGO_MLDSA87, pub), want_err: "invalid ML-DSA" }, struct { name: string, blob: [byte], want_err: string } { name: "trailing junk", blob: marshal_1(ALGO, pub).appending('x'), want_err: "trailing junk" }, struct { name: string, blob: [byte], want_err: string } { name: "truncated blob", blob: marshal_1(ALGO, pub)[..<marshal_1(ALGO, pub).length() - 1], want_err: "" } } {
        t.run(tt.name, function(t_1: &testing::T) {
            let (_, err_1) = parse_public_key(tt.blob)
            if err_1 == nil {
                t_1.fatal("ParsePublicKey accepted an invalid key")
            }
            if not strings::contains(err_1.error(), tt.want_err) {
                t_1.errorf("ParsePublicKey: %v, want an error containing %q", err_1, tt.want_err)
            }
        })
    }
    {
        let (_, err_2) = parse_public_key(marshal_1(ALGO, pub))
        if err_2 != nil {
            t.errorf("ParsePublicKey rejected a valid %s key: %v", params, err_2)
        }
    }
}

export function test_mldsa_client_server(t: &testing::T) {
    for algo in ([string]) { KEY_ALGO_MLDSA65 } {
        t.run(algo, function(t_1: &testing::T) {
            let host_signer = mldsa_test_signer(t_1, algo)
            let client_signer = mldsa_test_signer(t_1, algo)
            let (c1, c2, mutable err) = net_pipe()
            if err != nil {
                t_1.fatalf("netPipe: %v", err)
            }
            defer c1.close()
            defer c2.close()
            let server_conf = &ServerConfig { public_key_auth_algorithms: ([string]) { algo }, public_key_callback: function(conn: ConnMetadata, key: PublicKey) -> (&Permissions, Error) {
                if key.type() != algo {
                    return (nil, errors::new("unexpected key type"))
                }
                if not bytes::equal(key.marshal(), client_signer.public_key().marshal()) {
                    return (nil, errors::new("unknown public key"))
                }
                return (nil, nil)
            } }
            server_conf.add_host_key(host_signer)
            let mutable server_err = Channel<Error>::new(1)
            concurrently { function() {
                let (_, _, _, err_1) = new_server_conn(c1, server_conf)
                server_err.send(err_1)
            }() }
            let client_conf = &ClientConfig { user: "testuser", auth: ([AuthMethod]) { public_keys(client_signer) }, host_key_algorithms: ([string]) { algo }, host_key_callback: fixed_host_key(host_signer.public_key()) }
            let (conn_1, _, _, _tmp) = new_client_conn(c2, "", client_conf)
            err = _tmp
            if err != nil {
                t_1.fatalf("client handshake: %v (server: %v)", err, server_err.receive())
            }
            defer conn_1.close()
            {
                let mutable err_2 = server_err.receive()
                if err_2 != nil {
                    t_1.errorf("server handshake: %v", err_2)
                }
            }
        })
    }
}

export function test_mldsa_invalid_key_values(t: &testing::T) {
    for tt in ([struct { name: string, fn: () -> Error }]) { struct { name: string, fn: () -> Error } { name: "NewPublicKey zero", fn: function() -> Error {
        let (_, err) = new_public_key(&mldsa::PublicKey {})
        return err
    } }, struct { name: string, fn: () -> Error } { name: "NewPublicKey nil", fn: function() -> Error {
        let (_, err_1) = new_public_key((nil as (&mldsa::PublicKey)))
        return err_1
    } }, struct { name: string, fn: () -> Error } { name: "NewSignerFromKey zero", fn: function() -> Error {
        let (_, err_2) = new_signer_from_key(&mldsa::PrivateKey {})
        return err_2
    } }, struct { name: string, fn: () -> Error } { name: "NewPublicKey composite zero", fn: function() -> Error {
        let (_, err_3) = new_public_key(&CompositePublicKey {})
        return err_3
    } }, struct { name: string, fn: () -> Error } { name: "NewPublicKey composite nil", fn: function() -> Error {
        let (_, err_4) = new_public_key((nil as (&CompositePublicKey)))
        return err_4
    } }, struct { name: string, fn: () -> Error } { name: "NewSignerFromKey composite zero", fn: function() -> Error {
        let (_, err_5) = new_signer_from_key(&CompositePrivateKey {})
        return err_5
    } }, struct { name: string, fn: () -> Error } { name: "MarshalPrivateKey composite zero", fn: function() -> Error {
        let (_, err_6) = marshal_private_key(&CompositePrivateKey {}, "")
        return err_6
    } }, struct { name: string, fn: () -> Error } { name: "MarshalPrivateKey composite nil", fn: function() -> Error {
        let (_, err_7) = marshal_private_key((nil as (&CompositePrivateKey)), "")
        return err_7
    } }, struct { name: string, fn: () -> Error } { name: "Sign composite zero", fn: function() -> Error {
        let (_, err_8) = (&CompositePrivateKey {}).sign(nil, ("data" as [byte]), nil)
        return err_8
    } } } {
        t.run(tt.name, function(t_1: &testing::T) {
            defer function() {
                {
                    let r = recover()
                    if r != nil {
                        t_1.fatalf("panicked instead of returning an error: %v", r)
                    }
                }
            }()
            {
                let err_9 = tt.fn()
                if err_9 == nil {
                    t_1.error("accepted an invalid ML-DSA key")
                }
            }
        })
    }
    {
        let (_, err_10) = new_public_key("not a key")
        if (err_10 == nil) or not strings::contains(err_10.error(), "unsupported key type") {
            t.errorf("NewPublicKey of an unsupported type: %v", err_10)
        }
    }
    {
        let (_, err_11) = marshal_private_key("not a key", "comment")
        if (err_11 == nil) or not strings::contains(err_11.error(), "unsupported key type") {
            t.errorf("MarshalPrivateKey of an unsupported type: %v", err_11)
        }
    }
    {
        let (_, err_12) = marshal_private_key(mldsa_test_key(t, KEY_ALGO_MLDSA65), "comment")
        if (err_12 == nil) or not strings::contains(err_12.error(), "unsupported key type") {
            t.errorf("MarshalPrivateKey of an ML-DSA key: %v", err_12)
        }
    }
}

export function test_mldsa_default(t: &testing::T) {
    for tt in ([struct { name: string, algos: [string] }]) { struct { name: string, algos: [string] } { name: "supportedHostKeyAlgos", algos: supported_host_key_algos }, struct { name: string, algos: [string] } { name: "defaultHostKeyAlgos", algos: default_host_key_algos } } {
        let certs = slices::index_func(tt.algos, function(algo: string) -> boolean {
            let (_, is_cert) = cert_key_algo_names[algo]
            return not is_cert
        })
        {
            let got = tt.algos[certs - mldsa_cert_algos.length()..<certs]
            if not slices::equal(got, mldsa_cert_algos) {
                t.errorf("%s: the last certificate algorithms are %v, want %v", tt.name, got, mldsa_cert_algos)
            }
        }
        {
            let tail = tt.algos[tt.algos.length() - mldsa_key_algos.length()..]
            if not slices::equal(tail, mldsa_key_algos) {
                t.errorf("%s ends with %v, want %v", tt.name, tail, mldsa_key_algos)
            }
        }
    }
    for tt_1 in ([struct { name: string, algos: [string] }]) { struct { name: string, algos: [string] } { name: "supportedPubKeyAuthAlgos", algos: supported_pub_key_auth_algos }, struct { name: string, algos: [string] } { name: "defaultPubKeyAuthAlgos", algos: default_pub_key_auth_algos } } {
        {
            let tail_1 = tt_1.algos[tt_1.algos.length() - mldsa_key_algos.length()..]
            if not slices::equal(tail_1, mldsa_key_algos) {
                t.errorf("%s ends with %v, want %v", tt_1.name, tail_1, mldsa_key_algos)
            }
        }
    }
    t.run("host key", function(t_1: &testing::T) {
        let (c1, c2, mutable err) = net_pipe()
        if err != nil {
            t_1.fatalf("netPipe: %v", err)
        }
        defer c1.close()
        defer c2.close()
        let host_signer = mldsa_test_signer(t_1, KEY_ALGO_MLDSA65)
        let server_conf = &ServerConfig { no_client_auth: true }
        server_conf.add_host_key(host_signer)
        concurrently { new_server_conn(c1, server_conf) }
        let mutable host_key: PublicKey = nil
        let (conn, _, _, _tmp) = new_client_conn(c2, "", &ClientConfig { user: "testuser", host_key_callback: function(_: string, _: net::Addr, key: PublicKey) -> Error {
            host_key = key
            return nil
        } })
        err = _tmp
        if err != nil {
            t_1.fatalf("client handshake: %v", err)
        }
        defer conn.close()
        if host_key.type() != KEY_ALGO_MLDSA65 {
            t_1.errorf("negotiated host key type %q, want %q", host_key.type(), KEY_ALGO_MLDSA65)
        }
    })
    t.run("public key auth", function(t_2: &testing::T) {
        let (c1_1, c2_1, mutable err_1) = net_pipe()
        if err_1 != nil {
            t_2.fatalf("netPipe: %v", err_1)
        }
        defer c1_1.close()
        defer c2_1.close()
        let client_signer = mldsa_test_signer(t_2, KEY_ALGO_MLDSA65)
        let server_conf_1 = &ServerConfig { public_key_callback: function(conn_1: ConnMetadata, key_1: PublicKey) -> (&Permissions, Error) {
            if key_1.type() != KEY_ALGO_MLDSA65 {
                return (nil, errors::new("unexpected key type"))
            }
            return (nil, nil)
        } }
        server_conf_1.add_host_key(test_signers["ed25519"])
        let mutable server_err = Channel<Error>::new(1)
        concurrently { function() {
            let (_, _, _, err_2) = new_server_conn(c1_1, server_conf_1)
            server_err.send(err_2)
        }() }
        let (conn_2, _, _, _tmp_1) = new_client_conn(c2_1, "", &ClientConfig { user: "testuser", auth: ([AuthMethod]) { public_keys(client_signer) }, host_key_callback: insecure_ignore_host_key() })
        err_1 = _tmp_1
        if err_1 != nil {
            t_2.fatalf("client handshake: %v (server: %v)", err_1, server_err.receive())
        }
        defer conn_2.close()
        {
            let mutable err_3 = server_err.receive()
            if err_3 != nil {
                t_2.errorf("server handshake: %v", err_3)
            }
        }
    })
}

export function test_mldsa_certificate_authority(t: &testing::T) {
    let authority = mldsa_test_signer(t, KEY_ALGO_MLDSA65)
    let (subject, err) = new_signer_from_key(test_private_keys["ed25519"])
    if err != nil {
        t.fatal(err)
    }
    let mutable cert = &Certificate { key: subject.public_key(), cert_type: USER_CERT, key_id: "testuser", valid_principals: ([string]) { "testuser" }, valid_before: CERT_TIME_INFINITY }
    {
        let err_1 = cert.sign_cert(rand::reader, authority)
        if err_1 != nil {
            t.fatalf("SignCert with an ML-DSA authority: %v", err_1)
        }
    }
    if cert.signature.format != KEY_ALGO_MLDSA65 {
        t.errorf("certificate signature format = %q, want %q", cert.signature.format, KEY_ALGO_MLDSA65)
    }
    let checker = &CertChecker { is_user_authority: function(k: PublicKey) -> boolean {
        return bytes::equal(k.marshal(), authority.public_key().marshal())
    } }
    {
        let err_2 = checker.check_cert("testuser", cert)
        if err_2 != nil {
            t.errorf("CheckCert: %v", err_2)
        }
    }
    cert.signature.blob[0] ^= 0x01
    {
        let err_3 = checker.check_cert("testuser", cert)
        if err_3 == nil {
            t.error("CheckCert accepted a certificate with a corrupted signature")
        }
    }
}

// The ML-DSA-65 test key of PKIX-SSH, generated with OpenSSL, and its
// fingerprint as printed by its ssh-keygen.
const PKIXSSH_MLDSA65_PUBLIC_KEY = "ssh-mldsa-65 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"
const PKIXSSH_MLDSA65_FINGERPRINT = "SHA256:c3jQNlq1/hwElvQy4QnJom72rW3rRoUSU97F0d2tvyw"

export function test_mldsapkixssh_public_key(t: &testing::T) {
    let (pub, _, _, _, err) = parse_authorized_key((PKIXSSH_MLDSA65_PUBLIC_KEY as [byte]))
    if err != nil {
        t.fatalf("ParseAuthorizedKey: %v", err)
    }
    if pub.type() != KEY_ALGO_MLDSA65 {
        t.errorf("Type() = %q, want %q", pub.type(), KEY_ALGO_MLDSA65)
    }
    {
        let got = (marshal_authorized_key(pub) as string)
        if got != (PKIXSSH_MLDSA65_PUBLIC_KEY + "\n") {
            t.error("MarshalAuthorizedKey differs from the original")
        }
    }
    {
        let got_1 = fingerprint_sha256(pub)
        if got_1 != PKIXSSH_MLDSA65_FINGERPRINT {
            t.errorf("FingerprintSHA256 = %q, want %q", got_1, PKIXSSH_MLDSA65_FINGERPRINT)
        }
    }
}

export function test_mldsapkcs8_private_key(t: &testing::T) {
    for algo in mldsa_algorithms {
        t.run(algo, function(t_1: &testing::T) {
            let key = mldsa_test_key(t_1, algo)
            let (der, mutable err) = x509::marshal_pkcs8_private_key(key)
            if err != nil {
                t_1.fatalf("MarshalPKCS8PrivateKey: %v", err)
            }
            let pem_bytes = pem::encode_to_memory(&pem::Block { type: "PRIVATE KEY", bytes: der })
            let (raw, _tmp) = parse_raw_private_key(pem_bytes)
            err = _tmp
            if err != nil {
                t_1.fatalf("ParseRawPrivateKey: %v", err)
            }
            let (parsed, ok) = try_as<&mldsa::PrivateKey>(raw)
            if not ok {
                t_1.fatalf("ParseRawPrivateKey returned %T, want *mldsa.PrivateKey", raw)
            }
            if not parsed.equal(key) {
                t_1.error("parsed private key differs from the original")
            }
            let (signer, _tmp_1) = parse_private_key(pem_bytes)
            err = _tmp_1
            if err != nil {
                t_1.fatalf("ParsePrivateKey: %v", err)
            }
            if signer.public_key().type() != algo {
                t_1.errorf("signer key type = %q, want %q", signer.public_key().type(), algo)
            }
            let data = ("sign me" as [byte])
            let (sig, _tmp_2) = signer.sign(rand::reader, data)
            err = _tmp_2
            if err != nil {
                t_1.fatalf("Sign: %v", err)
            }
            let (pub, _tmp_3) = new_public_key(key.public_key())
            err = _tmp_3
            if err != nil {
                t_1.fatal(err)
            }
            {
                let mutable err_1 = pub.verify(data, sig)
                if err_1 != nil {
                    t_1.errorf("Verify: %v", err_1)
                }
            }
        })
    }
}

export function test_mldsa_certificate(t: &testing::T) {
    let (authority, mutable err) = new_signer_from_key(test_private_keys["ed25519"])
    if err != nil {
        t.fatal(err)
    }
    for algo in mldsa_algorithms {
        t.run(algo, function(t_1: &testing::T) {
            let (cert_algo, mutable ok) = certificate_algo(algo)
            if not ok {
                t_1.fatalf("no certificate algorithm for %s", algo)
            }
            if not slices::contains(mldsa_cert_algos, cert_algo) {
                t_1.errorf("%s is not in mldsaCertAlgos", cert_algo)
            }
            {
                let supported = supported_algorithms()
                if not slices::contains(supported.host_keys, cert_algo) or slices::contains(supported.public_key_auths, cert_algo) {
                    t_1.errorf("%s misplaced in SupportedAlgorithms", cert_algo)
                }
            }
            let subject = mldsa_test_signer(t_1, algo)
            let cert = &Certificate { key: subject.public_key(), cert_type: USER_CERT, key_id: "testuser", valid_principals: ([string]) { "testuser" }, valid_before: CERT_TIME_INFINITY }
            {
                let mutable err_1 = cert.sign_cert(rand::reader, authority)
                if err_1 != nil {
                    t_1.fatalf("SignCert: %v", err_1)
                }
            }
            if cert.type() != cert_algo {
                t_1.errorf("Type() = %q, want %q", cert.type(), cert_algo)
            }
            let blob = cert.marshal()
            let (name, mutable rest, _) = parse_string(blob)
            (_, rest, _) = parse_string(rest)
            let (key_bytes, _tmp, _tmp_1) = parse_string(rest)
            rest = _tmp
            ok = _tmp_1
            if not ok {
                t_1.fatal("malformed certificate")
            }
            let (_, plain, _) = parse_string(subject.public_key().marshal())
            let (want_key, _, _) = parse_string(plain)
            if ((name as string) != cert_algo) or not bytes::equal(key_bytes, want_key) {
                t_1.error("unexpected certificate public key fields")
            }
            if (rest.length() < 8) or (binary::big_endian.uint64(rest) != cert.serial) {
                t_1.error("serial number doesn't follow the public key")
            }
            let (mutable parsed, mutable err_2) = parse_public_key(blob)
            if err_2 != nil {
                t_1.fatalf("ParsePublicKey: %v", err_2)
            }
            let (parsed_cert, _tmp_2) = try_as<&Certificate>(parsed)
            ok = _tmp_2
            if not ok {
                t_1.fatalf("ParsePublicKey returned %T, want *Certificate", parsed)
            }
            if (parsed_cert.key.type() != algo) or not bytes::equal(parsed_cert.marshal(), blob) {
                t_1.error("certificate round trip changed the certificate")
            }
            let authorized = marshal_authorized_key(cert)
            {
                (parsed, _, _, _, err_2) = parse_authorized_key(authorized)
                if err_2 != nil {
                    t_1.fatalf("ParseAuthorizedKey: %v", err_2)
                }
            }
            if not bytes::equal(parsed.marshal(), blob) {
                t_1.error("authorized_keys round trip changed the certificate")
            }
            let checker = &CertChecker { is_user_authority: function(k: PublicKey) -> boolean {
                return bytes::equal(k.marshal(), authority.public_key().marshal())
            } }
            {
                let mutable err_3 = checker.check_cert("testuser", parsed_cert)
                if err_3 != nil {
                    t_1.errorf("CheckCert: %v", err_3)
                }
            }
            let (cert_signer, _tmp_3) = new_cert_signer(cert, subject)
            err_2 = _tmp_3
            if err_2 != nil {
                t_1.fatalf("NewCertSigner: %v", err_2)
            }
            if cert_signer.public_key().type() != cert_algo {
                t_1.errorf("cert signer type = %q, want %q", cert_signer.public_key().type(), cert_algo)
            }
            let data = ("sign me" as [byte])
            let (sig, _tmp_4) = cert_signer.sign(rand::reader, data)
            err_2 = _tmp_4
            if err_2 != nil {
                t_1.fatalf("Sign: %v", err_2)
            }
            if sig.format != algo {
                t_1.errorf("signature format = %q, want %q", sig.format, algo)
            }
            {
                let mutable err_4 = parsed_cert.verify(data, sig)
                if err_4 != nil {
                    t_1.errorf("Verify: %v", err_4)
                }
            }
        })
    }
}

export function test_mldsa_certificate_client_server(t: &testing::T) {
    const ALGO = KEY_ALGO_MLDSA65
    const CERT_ALGO = CERT_ALGO_MLDSA65V01_GO
    let authority = mldsa_test_signer(t, ALGO)
    let is_authority = function(k: PublicKey) -> boolean {
        return bytes::equal(k.marshal(), authority.public_key().marshal())
    }
    let cert_signer = function(cert_type: uint32, principal: string) -> Signer {
        let key = mldsa_test_signer(t, ALGO)
        let cert = &Certificate { key: key.public_key(), cert_type: cert_type, valid_principals: ([string]) { principal }, valid_before: CERT_TIME_INFINITY }
        {
            let err = cert.sign_cert(rand::reader, authority)
            if err != nil {
                t.fatalf("SignCert: %v", err)
            }
        }
        let (signer, err_1) = new_cert_signer(cert, key)
        if err_1 != nil {
            t.fatalf("NewCertSigner: %v", err_1)
        }
        return signer
    }
    let host_signer = cert_signer(HOST_CERT, "hostname")
    let user_signer = cert_signer(USER_CERT, "testuser")
    let (c1, c2, mutable err_2) = net_pipe()
    if err_2 != nil {
        t.fatalf("netPipe: %v", err_2)
    }
    defer c1.close()
    defer c2.close()
    let checker = &CertChecker { is_user_authority: is_authority, is_host_authority: function(k_1: PublicKey, addr: string) -> boolean {
        return is_authority(k_1)
    } }
    let server_conf = &ServerConfig { public_key_auth_algorithms: ([string]) { ALGO }, public_key_callback: checker.authenticate }
    server_conf.add_host_key(host_signer)
    let mutable server_err = Channel<Error>::new(1)
    concurrently { function() {
        let (_, _, _, err_3) = new_server_conn(c1, server_conf)
        server_err.send(err_3)
    }() }
    let client_conf = &ClientConfig { user: "testuser", auth: ([AuthMethod]) { public_keys(user_signer) }, host_key_algorithms: ([string]) { CERT_ALGO }, host_key_callback: checker.check_host_key }
    let (conn, _, _, _tmp) = new_client_conn(c2, "hostname:22", client_conf)
    err_2 = _tmp
    if err_2 != nil {
        t.fatalf("client handshake: %v (server: %v)", err_2, server_err.receive())
    }
    defer conn.close()
    {
        let mutable err_4 = server_err.receive()
        if err_4 != nil {
            t.errorf("server handshake: %v", err_4)
        }
    }
}

let mldsa44_ed25519_params = composite_algos[KEY_ALGO_MLDSA44_ED25519]

function composite_test_signer(t: &testing::T) -> Signer {
    t.helper()
    let (key, mutable err) = generate_composite_key(KEY_ALGO_MLDSA44_ED25519)
    if err != nil {
        t.fatalf("GenerateCompositeKey: %v", err)
    }
    let (signer, _tmp) = new_signer_from_key(key)
    err = _tmp
    if err != nil {
        t.fatalf("NewSignerFromKey: %v", err)
    }
    return signer
}

function decode_test_vector(t: &testing::T, s: string) -> [byte] {
    t.helper()
    let (b, err) = base64::std_encoding.decode_string(s)
    if err != nil {
        t.fatal(err)
    }
    return b
}

export function test_composite_test_vector(t: &testing::T) {
    let tv = testdata::mldsa44_ed25519_test_vector
    let m = decode_test_vector(t, tv.m)
    let ctx = decode_test_vector(t, tv.ctx)
    let pk = decode_test_vector(t, tv.pk)
    let sk = decode_test_vector(t, tv.sk)
    let s = decode_test_vector(t, tv.s)
    let s_with_context = decode_test_vector(t, tv.s_with_context)
    let (priv, mutable err) = new_composite_private_key(KEY_ALGO_MLDSA44_ED25519, sk)
    if err != nil {
        t.fatalf("NewCompositePrivateKey: %v", err)
    }
    if not bytes::equal(priv.bytes(), sk) {
        t.error("Bytes() differs from the seed")
    }
    if not bytes::equal(priv.public_key_1().bytes_1(), pk) {
        t.error("derived public key differs from the test vector")
    }
    let (pub, _tmp) = new_composite_public_key(KEY_ALGO_MLDSA44_ED25519, pk)
    err = _tmp
    if err != nil {
        t.fatalf("newCompositePublicKey: %v", err)
    }
    if not pub.equal(priv.public()) {
        t.error("public keys are not Equal")
    }
    {
        let mutable err_1 = pub.verify_1(m, nil, s)
        if err_1 != nil {
            t.errorf("verify(s): %v", err_1)
        }
    }
    {
        let mutable err_2 = pub.verify_1(m, ctx, s_with_context)
        if err_2 != nil {
            t.errorf("verify(sWithContext): %v", err_2)
        }
    }
    {
        let mutable err_3 = pub.verify_1(m, nil, s_with_context)
        if err_3 == nil {
            t.error("sWithContext verified without the context")
        }
    }
    {
        let mutable err_4 = pub.verify_1(m, ctx, s)
        if err_4 == nil {
            t.error("s verified with a context")
        }
    }
    for c in ([[byte]]) { nil, ctx } {
        let (sig, mutable err_5) = priv.sign_1(m, c)
        if err_5 != nil {
            t.fatalf("sign: %v", err_5)
        }
        if sig.length() != mldsa44_ed25519_params.signature_size() {
            t.errorf("signature is %d bytes, want %d", sig.length(), mldsa44_ed25519_params.signature_size())
        }
        {
            let mutable err_6 = pub.verify_1(m, c, sig)
            if err_6 != nil {
                t.errorf("verify: %v", err_6)
            }
        }
    }
    for i in ([integer]) { 0, mldsa44_ed25519_params.signature_size() - 1 } {
        let mutable bad = bytes::clone(s)
        bad[i] ^= 1
        {
            let mutable err_7 = pub.verify_1(m, nil, bad)
            if err_7 == nil {
                t.errorf("signature with byte %d modified verified", i)
            }
        }
    }
    {
        let mutable err_8 = pub.verify_1(m, nil, s[..<s.length() - 1])
        if err_8 == nil {
            t.error("truncated signature verified")
        }
    }
    {
        let (_, mutable err_9) = priv.sign_1(m, ([byte])::with_length(256))
        if err_9 == nil {
            t.error("sign accepted a context longer than 255 bytes")
        }
    }
}

export function test_composite_sign_and_verify(t: &testing::T) {
    let signer = composite_test_signer(t)
    let pub = signer.public_key()
    if pub.type() != KEY_ALGO_MLDSA44_ED25519 {
        t.errorf("Type() = %q, want %q", pub.type(), KEY_ALGO_MLDSA44_ED25519)
    }
    {
        let algos = assert_as<MultiAlgorithmSigner>(assert_as<AlgorithmSigner>(signer)).algorithms()
        if not slices::equal(algos, ([string]) { KEY_ALGO_MLDSA44_ED25519 }) {
            t.errorf("Algorithms() = %v", algos)
        }
    }
    let blob = pub.marshal()
    {
        let want = 4 + KEY_ALGO_MLDSA44_ED25519.length() + 4 + mldsa44_ed25519_params.public_key_size()
        if blob.length() != want {
            t.errorf("marshaled key is %d bytes, want %d", blob.length(), want)
        }
    }
    let (parsed, mutable err) = parse_public_key(blob)
    if err != nil {
        t.fatalf("ParsePublicKey: %v", err)
    }
    if not bytes::equal(parsed.marshal(), blob) {
        t.error("marshaled parsed key differs from the original")
    }
    let data = ("sign me" as [byte])
    let (sig, _tmp) = signer.sign(rand::reader, data)
    err = _tmp
    if err != nil {
        t.fatalf("Sign: %v", err)
    }
    if (sig.format != KEY_ALGO_MLDSA44_ED25519) or (sig.blob.length() != mldsa44_ed25519_params.signature_size()) {
        t.errorf("signature format %q, %d bytes", sig.format, sig.blob.length())
    }
    {
        let mutable err_1 = parsed.verify(data, sig)
        if err_1 != nil {
            t.errorf("Verify: %v", err_1)
        }
    }
    {
        let mutable err_2 = parsed.verify(("other data" as [byte]), sig)
        if err_2 == nil {
            t.error("Verify accepted a signature of different data")
        }
    }
    {
        let mutable err_3 = parsed.verify(data, &Signature { format: KEY_ALGO_ED25519, blob: sig.blob })
        if err_3 == nil {
            t.error("Verify accepted a signature with a different format")
        }
    }
    {
        let (_, mutable err_4) = assert_as<AlgorithmSigner>(signer).sign_with_algorithm(rand::reader, data, KEY_ALGO_MLDSA44)
        if err_4 == nil {
            t.error("SignWithAlgorithm accepted an ML-DSA-44 signature")
        }
    }
    let key = assert_as<CryptoPublicKey>(parsed).crypto_public_key()
    {
        let (_, ok) = try_as<&CompositePublicKey>(key)
        if not ok {
            t.fatalf("CryptoPublicKey returned %T", key)
        }
    }
    {
        let (pub2, mutable err_5) = new_public_key(key)
        if (err_5 != nil) or not bytes::equal(pub2.marshal(), blob) {
            t.errorf("NewPublicKey: %v", err_5)
        }
    }
    let (priv, _tmp_1) = generate_composite_key(KEY_ALGO_MLDSA44_ED25519)
    err = _tmp_1
    if err != nil {
        t.fatal(err)
    }
    {
        let (_, mutable err_6) = priv.sign(rand::reader, data, crypto::SHA512)
        if err_6 == nil {
            t.error("Sign accepted a hashed message")
        }
    }
    {
        let (_, mutable err_7) = priv.sign(rand::reader, data, &mldsa::Options { context: "context" })
        if err_7 == nil {
            t.error("Sign accepted an ML-DSA context")
        }
    }
    {
        let (_, mutable err_8) = priv.sign(rand::reader, data, &ed25519::Options { context: "context" })
        if err_8 == nil {
            t.error("Sign accepted an Ed25519 context")
        }
    }
    {
        let (_, mutable err_9) = priv.sign(rand::reader, data, &mldsa::Options {})
        if err_9 != nil {
            t.errorf("Sign with empty options: %v", err_9)
        }
    }
    if not priv.equal(priv) or priv.equal(key) or priv.equal((nil as (&CompositePrivateKey))) or priv.equal(&CompositePrivateKey {}) {
        t.error("unexpected private key Equal result")
    }
    if not priv.public_key_1().equal(priv.public()) or priv.public_key_1().equal((nil as (&CompositePublicKey))) or priv.public_key_1().equal(&CompositePublicKey {}) {
        t.error("unexpected public key Equal result")
    }
}

export function test_composite_algorithm(t: &testing::T) {
    let (priv, err) = generate_composite_key(KEY_ALGO_MLDSA44_ED25519)
    if err != nil {
        t.fatal(err)
    }
    {
        let got = priv.algorithm()
        if got != KEY_ALGO_MLDSA44_ED25519 {
            t.errorf("private key Algorithm() = %q, want %q", got, KEY_ALGO_MLDSA44_ED25519)
        }
    }
    {
        let got_1 = assert_as<&CompositePublicKey>(priv.public()).algorithm()
        if got_1 != KEY_ALGO_MLDSA44_ED25519 {
            t.errorf("public key Algorithm() = %q, want %q", got_1, KEY_ALGO_MLDSA44_ED25519)
        }
    }
    {
        let got_2 = (&CompositePrivateKey {}).algorithm()
        if got_2 != "" {
            t.errorf("zero private key Algorithm() = %q", got_2)
        }
    }
    {
        let got_3 = (&CompositePublicKey {}).algorithm()
        if got_3 != "" {
            t.errorf("zero public key Algorithm() = %q", got_3)
        }
    }
    for algo in ([string]) { "", KEY_ALGO_ED25519, KEY_ALGO_MLDSA44, CERT_ALGO_MLDSA44_ED25519 } {
        {
            let (_, err_1) = generate_composite_key(algo)
            if not errors::is(err_1, errors::err_unsupported) {
                t.errorf("GenerateCompositeKey(%q): got %v, want %v", algo, err_1, errors::err_unsupported)
            }
        }
        {
            let (_, err_2) = new_composite_private_key(algo, priv.bytes())
            if not errors::is(err_2, errors::err_unsupported) {
                t.errorf("NewCompositePrivateKey(%q): got %v, want %v", algo, err_2, errors::err_unsupported)
            }
        }
    }
}

export function test_composite_parse_public_key_rejects_invalid(t: &testing::T) {
    for n in ([integer]) { 0, mldsa44_ed25519_params.public_key_size() - 1, mldsa44_ed25519_params.public_key_size() + 1 } {
        let blob = marshal(struct { export name: string `json:"Name" xml:"Name,xdefault"`, export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"` } { name: KEY_ALGO_MLDSA44_ED25519, key_bytes: ([byte])::with_length(n) })
        {
            let (_, err) = parse_public_key(blob)
            if err == nil {
                t.errorf("ParsePublicKey accepted a %d bytes key", n)
            }
        }
    }
    {
        let (_, err_1) = new_composite_private_key(KEY_ALGO_MLDSA44_ED25519, ([byte])::with_length(mldsa44_ed25519_params.private_key_size() - 1))
        if err_1 == nil {
            t.error("NewCompositePrivateKey accepted a short key")
        }
    }
}

export function test_composite_open_ssh_keys(t: &testing::T) {
    let (pub, comment, _, _, mutable err) = parse_authorized_key((testdata::mldsa44_ed25519_open_ssh_key.public_key as [byte]))
    if err != nil {
        t.fatalf("ParseAuthorizedKey: %v", err)
    }
    if (pub.type() != KEY_ALGO_MLDSA44_ED25519) or (comment != "MLDSA44-ED25519 test key #1") {
        t.errorf("unexpected key type %q or comment %q", pub.type(), comment)
    }
    {
        let got = fingerprint_sha256(pub)
        if got != testdata::mldsa44_ed25519_open_ssh_key.fingerprint {
            t.errorf("FingerprintSHA256 = %q, want %q", got, testdata::mldsa44_ed25519_open_ssh_key.fingerprint)
        }
    }
    {
        let (got_1, want) = ((marshal_authorized_key(pub) as string), strings::join(strings::fields(testdata::mldsa44_ed25519_open_ssh_key.public_key)[..<2], " ") + "\n")
        if got_1 != want {
            t.error("MarshalAuthorizedKey differs from the original")
        }
    }
    let check = function(t_1: &testing::T, raw: any) -> &CompositePrivateKey {
        t_1.helper()
        let (key, ok) = try_as<&CompositePrivateKey>(raw)
        if not ok {
            t_1.fatalf("got %T, want *CompositePrivateKey", raw)
        }
        let (signer, mutable err_1) = new_signer_from_key(key)
        if err_1 != nil {
            t_1.fatal(err_1)
        }
        if not bytes::equal(signer.public_key().marshal(), pub.marshal()) {
            t_1.fatal("private key doesn't match the public key")
        }
        let data = ("sign me" as [byte])
        let (sig, _tmp) = signer.sign(rand::reader, data)
        err_1 = _tmp
        if err_1 != nil {
            t_1.fatal(err_1)
        }
        {
            let mutable err_2 = pub.verify(data, sig)
            if err_2 != nil {
                t_1.errorf("Verify: %v", err_2)
            }
        }
        return key
    }
    let (mutable raw_1, _tmp_1) = parse_raw_private_key((testdata::mldsa44_ed25519_open_ssh_key.private_key as [byte]))
    err = _tmp_1
    if err != nil {
        t.fatalf("ParseRawPrivateKey: %v", err)
    }
    let key_1 = check(t, raw_1)
    {
        let (_, mutable err_3) = parse_raw_private_key((testdata::mldsa44_ed25519_open_ssh_key.encrypted_private_key as [byte]))
        if not errors::as(err_3, (function() -> &&PassphraseMissingError { let mutable v: &PassphraseMissingError = nil; return &v })()) {
            t.errorf("ParseRawPrivateKey of an encrypted key: %v", err_3)
        }
    }
    (raw_1, err) = parse_raw_private_key_with_passphrase((testdata::mldsa44_ed25519_open_ssh_key.encrypted_private_key as [byte]), (testdata::mldsa44_ed25519_open_ssh_key.passphrase as [byte]))
    if err != nil {
        t.fatalf("ParseRawPrivateKeyWithPassphrase: %v", err)
    }
    if not check(t, raw_1).equal(key_1) {
        t.error("the encrypted key differs from the unencrypted one")
    }
    let (mutable block, _tmp_2) = marshal_private_key(key_1, "MLDSA44-ED25519 test key #1")
    err = _tmp_2
    if err != nil {
        t.fatalf("MarshalPrivateKey: %v", err)
    }
    (raw_1, err) = parse_raw_private_key(pem::encode_to_memory(block))
    if err != nil {
        t.fatalf("ParseRawPrivateKey: %v", err)
    }
    if not check(t, raw_1).equal(key_1) {
        t.error("MarshalPrivateKey round trip changed the key")
    }
    let (orig, _) = pem::decode((testdata::mldsa44_ed25519_open_ssh_key.private_key as [byte]))
    if orig.bytes.length() != block.bytes.length() {
        t.errorf("marshaled key is %d bytes, want %d", block.bytes.length(), orig.bytes.length())
    }
    (block, err) = marshal_private_key_with_passphrase(key_1, "", ("passphrase" as [byte]))
    if err != nil {
        t.fatalf("MarshalPrivateKeyWithPassphrase: %v", err)
    }
    (raw_1, err) = parse_raw_private_key_with_passphrase(pem::encode_to_memory(block), ("passphrase" as [byte]))
    if err != nil {
        t.fatalf("ParseRawPrivateKeyWithPassphrase: %v", err)
    }
    if not check(t, raw_1).equal(key_1) {
        t.error("MarshalPrivateKeyWithPassphrase round trip changed the key")
    }
    let (other, _tmp_3) = generate_composite_key(KEY_ALGO_MLDSA44_ED25519)
    err = _tmp_3
    if err != nil {
        t.fatal(err)
    }
    let (_, _, rest, _tmp_4) = marshal_open_ssh_composite_private_key(key_1, "")
    err = _tmp_4
    if err != nil {
        t.fatal(err)
    }
    let mutable fields: OpenSSHCompositePrivateKey = OpenSSHCompositePrivateKey {}
    {
        let mutable err_4 = unmarshal(rest, &fields)
        if err_4 != nil {
            t.fatal(err_4)
        }
    }
    fields.pub = other.public_key_1().bytes_1()
    {
        let (_, mutable err_5) = parse_open_ssh_composite_private_key(KEY_ALGO_MLDSA44_ED25519, marshal(fields))
        if err_5 == nil {
            t.error("parsed a private key with a mismatched public key")
        }
    }
}

export function test_composite_open_ssh_certificate(t: &testing::T) {
    let (pub, _, _, _, mutable err) = parse_authorized_key((testdata::mldsa44_ed25519_open_ssh_key.public_key as [byte]))
    if err != nil {
        t.fatal(err)
    }
    let (parsed, _, _, _, _tmp) = parse_authorized_key((testdata::mldsa44_ed25519_open_ssh_key.certificate as [byte]))
    err = _tmp
    if err != nil {
        t.fatalf("ParseAuthorizedKey: %v", err)
    }
    let (mutable cert, ok) = try_as<&Certificate>(parsed)
    if not ok {
        t.fatalf("got %T, want *Certificate", parsed)
    }
    if cert.type() != CERT_ALGO_MLDSA44_ED25519 {
        t.errorf("Type() = %q, want %q", cert.type(), CERT_ALGO_MLDSA44_ED25519)
    }
    if not bytes::equal(cert.key.marshal(), pub.marshal()) {
        t.error("certified key differs from the public key")
    }
    if (cert.cert_type != HOST_CERT) or (cert.key_id != "julius") or (cert.serial != 8) or not slices::equal(cert.valid_principals, ([string]) { "host1", "host2" }) {
        t.errorf("unexpected certificate fields: %+v", cert)
    }
    {
        let (got, want) = (strings::fields((marshal_authorized_key(cert) as string))[1], strings::fields(testdata::mldsa44_ed25519_open_ssh_key.certificate)[1])
        if got != want {
            t.error("MarshalAuthorizedKey changed the certificate")
        }
    }
    let checker = &CertChecker { is_host_authority: function(k: PublicKey, _: string) -> boolean {
        return bytes::equal(k.marshal(), cert.signature_key.marshal())
    }, clock: function() -> time::Time {
        return time::date(2005, 1, 1, 0, 0, 0, 0, time::utc)
    } }
    {
        let mutable err_1 = checker.check_cert("host1", cert)
        if err_1 != nil {
            t.errorf("CheckCert: %v", err_1)
        }
    }
    cert.serial += 1
    {
        let mutable err_2 = checker.check_cert("host1", cert)
        if err_2 == nil {
            t.error("CheckCert accepted a modified certificate")
        }
    }
}

export function test_composite_certificate(t: &testing::T) {
    {
        let (cert_algo, ok) = certificate_algo(KEY_ALGO_MLDSA44_ED25519)
        if not ok or (cert_algo != CERT_ALGO_MLDSA44_ED25519) {
            t.errorf("certificateAlgo = %q, %v", cert_algo, ok)
        }
    }
    let authority = composite_test_signer(t)
    let subject = composite_test_signer(t)
    let cert = &Certificate { key: subject.public_key(), cert_type: USER_CERT, key_id: "testuser", valid_principals: ([string]) { "testuser" }, valid_before: CERT_TIME_INFINITY }
    {
        let err = cert.sign_cert(rand::reader, authority)
        if err != nil {
            t.fatalf("SignCert: %v", err)
        }
    }
    if (cert.type() != CERT_ALGO_MLDSA44_ED25519) or (cert.signature.format != KEY_ALGO_MLDSA44_ED25519) {
        t.errorf("Type() = %q, signature format %q", cert.type(), cert.signature.format)
    }
    let (parsed, err_1) = parse_public_key(cert.marshal())
    if err_1 != nil {
        t.fatalf("ParsePublicKey: %v", err_1)
    }
    if not bytes::equal(parsed.marshal(), cert.marshal()) {
        t.error("certificate round trip changed the certificate")
    }
    let checker = &CertChecker { is_user_authority: function(k: PublicKey) -> boolean {
        return bytes::equal(k.marshal(), authority.public_key().marshal())
    } }
    {
        let err_2 = checker.check_cert("testuser", assert_as<&Certificate>(parsed))
        if err_2 != nil {
            t.errorf("CheckCert: %v", err_2)
        }
    }
}

export function test_composite_client_server(t: &testing::T) {
    let authority = composite_test_signer(t)
    let is_authority = function(k: PublicKey) -> boolean {
        return bytes::equal(k.marshal(), authority.public_key().marshal())
    }
    let cert_signer = function(cert_type: uint32, principal: string) -> Signer {
        let key = composite_test_signer(t)
        let cert = &Certificate { key: key.public_key(), cert_type: cert_type, valid_principals: ([string]) { principal }, valid_before: CERT_TIME_INFINITY }
        {
            let err = cert.sign_cert(rand::reader, authority)
            if err != nil {
                t.fatalf("SignCert: %v", err)
            }
        }
        let (signer, err_1) = new_cert_signer(cert, key)
        if err_1 != nil {
            t.fatalf("NewCertSigner: %v", err_1)
        }
        return signer
    }
    for tt in ([struct { name: string, host_signer: Signer, user_signer: Signer, host_key_algos: [string], host_algo: string }]) { struct { name: string, host_signer: Signer, user_signer: Signer, host_key_algos: [string], host_algo: string } { name: "plain", host_signer: composite_test_signer(t), user_signer: composite_test_signer(t), host_key_algos: ([string]) { KEY_ALGO_MLDSA44_ED25519 }, host_algo: KEY_ALGO_MLDSA44_ED25519 }, struct { name: string, host_signer: Signer, user_signer: Signer, host_key_algos: [string], host_algo: string } { name: "certificate", host_signer: cert_signer(HOST_CERT, "hostname"), user_signer: cert_signer(USER_CERT, "testuser"), host_key_algos: nil, host_algo: CERT_ALGO_MLDSA44_ED25519 } } {
        t.run(tt.name, function(t_1: &testing::T) {
            let (c1, c2, mutable err_2) = net_pipe()
            if err_2 != nil {
                t_1.fatalf("netPipe: %v", err_2)
            }
            defer c1.close()
            defer c2.close()
            let checker = &CertChecker { is_user_authority: is_authority, is_host_authority: function(k_1: PublicKey, addr: string) -> boolean {
                return is_authority(k_1)
            }, user_key_fallback: function(conn: ConnMetadata, key_1: PublicKey) -> (&Permissions, Error) {
                if not bytes::equal(key_1.marshal(), tt.user_signer.public_key().marshal()) {
                    return (nil, errors::new("unknown key"))
                }
                return (nil, nil)
            }, host_key_fallback: function(_: string, _: net::Addr, key_2: PublicKey) -> Error {
                if not bytes::equal(key_2.marshal(), tt.host_signer.public_key().marshal()) {
                    return errors::new("unknown host key")
                }
                return nil
            } }
            let server_conf = &ServerConfig { public_key_callback: checker.authenticate }
            server_conf.add_host_key(test_signers["ed25519"])
            server_conf.add_host_key(tt.host_signer)
            let mutable server_err = Channel<Error>::new(1)
            concurrently { function() {
                let (_, _, _, err_3) = new_server_conn(c1, server_conf)
                server_err.send(err_3)
            }() }
            let mutable host_key: PublicKey = nil
            let (conn_1, _, _, _tmp) = new_client_conn(c2, "hostname:22", &ClientConfig { user: "testuser", auth: ([AuthMethod]) { public_keys(tt.user_signer) }, host_key_algorithms: tt.host_key_algos, host_key_callback: function(hostname: string, remote: net::Addr, key_3: PublicKey) -> Error {
                host_key = key_3
                return checker.check_host_key(hostname, remote, key_3)
            } })
            err_2 = _tmp
            if err_2 != nil {
                t_1.fatalf("client handshake: %v (server: %v)", err_2, server_err.receive())
            }
            defer conn_1.close()
            {
                let mutable err_4 = server_err.receive()
                if err_4 != nil {
                    t_1.errorf("server handshake: %v", err_4)
                }
            }
            if host_key.type() != tt.host_algo {
                t_1.errorf("host key type %q, want %q", host_key.type(), tt.host_algo)
            }
        })
    }
}
