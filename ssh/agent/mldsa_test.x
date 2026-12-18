// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build go1.27 && !fips140v1.0

module agent

import bytes
import crypto
import crypto.mldsa
import crypto.rand
import errors
import strings
import testing
import "golang.org/x/crypto/ssh"

export function test_mldsa_keys(t: &testing::T) {
    let (key, mutable err) = mldsa::generate_key(mldsa::mldsa65())
    if err != nil {
        t.fatal(err)
    }
    let (cert_key, _tmp) = mldsa::generate_key(mldsa::mldsa65())
    err = _tmp
    if err != nil {
        t.fatal(err)
    }
    test_mldsa_keys_1(t, key, cert_key, ssh::KEY_ALGO_MLDSA65, ssh::CERT_ALGO_MLDSA65V01_GO, ssh::KEY_ALGO_MLDSA44, false)
}

export function test_composite_keys(t: &testing::T) {
    let (key, mutable err) = ssh::generate_composite_key(ssh::KEY_ALGO_MLDSA44_ED25519)
    if err != nil {
        t.fatal(err)
    }
    let (cert_key, _tmp) = ssh::generate_composite_key(ssh::KEY_ALGO_MLDSA44_ED25519)
    err = _tmp
    if err != nil {
        t.fatal(err)
    }
    test_mldsa_keys_1(t, key, cert_key, ssh::KEY_ALGO_MLDSA44_ED25519, ssh::CERT_ALGO_MLDSA44_ED25519, ssh::KEY_ALGO_MLDSA44, true)
}

function test_mldsa_keys_1(t: &testing::T, key: crypto::Signer, cert_key: crypto::Signer, algo: string, cert_algo: string, other_algo: string, addable: boolean) {
    let (cert_signer, mutable err) = ssh::new_signer_from_key(cert_key)
    if err != nil {
        t.fatal(err)
    }
    let cert = &ssh::Certificate { key: cert_signer.public_key(), cert_type: ssh::USER_CERT, valid_principals: ([string]) { "testuser" }, valid_before: ssh::CERT_TIME_INFINITY }
    {
        let mutable err_1 = cert.sign_cert(rand::reader, test_signers["ed25519"])
        if err_1 != nil {
            t.fatalf("SignCert: %v", err_1)
        }
    }
    let keyring = new_keyring()
    let (agent, cleanup) = start_agent(t, keyring)
    defer cleanup()
    for k in ([AddedKey]) { AddedKey { private_key: key, comment: "key" }, AddedKey { private_key: cert_key, certificate: cert, comment: "cert", lifetime_secs: 3600 } } {
        let mutable err_2 = agent.add(k)
        if addable {
            if err_2 != nil {
                t.fatalf("Add over the protocol: %v", err_2)
            }
            continue
        }
        if (err_2 == nil) or not strings::contains(err_2.error(), "unsupported key type") {
            t.errorf("Add over the protocol: %v, want an unsupported key type error", err_2)
        }
        {
            let mutable err_3 = keyring.add(k)
            if err_3 != nil {
                t.fatalf("Keyring.Add: %v", err_3)
            }
        }
    }
    let (keys, _tmp) = agent.list()
    err = _tmp
    if err != nil {
        t.fatalf("List: %v", err)
    }
    if (keys.length() != 2) or (keys[0].type() != algo) or (keys[1].type() != cert_algo) or (keys[0].comment != "key") or (keys[1].comment != "cert") {
        t.fatalf("List returned %v", keys)
    }
    let data = ("sign me" as [byte])
    for k_1 in keys {
        let (sig, mutable err_4) = agent.sign(k_1, data)
        if err_4 != nil {
            t.fatalf("Sign(%s): %v", k_1.type(), err_4)
        }
        let (pub, _tmp_1) = ssh::parse_public_key(k_1.marshal())
        err_4 = _tmp_1
        if err_4 != nil {
            t.fatal(err_4)
        }
        {
            let mutable err_5 = pub.verify(data, sig)
            if err_5 != nil {
                t.errorf("Verify(%s): %v", k_1.type(), err_5)
            }
        }
    }
    let (signers, _tmp_2) = agent.signers()
    err = _tmp_2
    if err != nil {
        t.fatalf("Signers: %v", err)
    }
    let as_ = assert_as<ssh::AlgorithmSigner>(signers[1])
    {
        let (_, mutable err_6) = as_.sign_with_algorithm(rand::reader, data, algo)
        if err_6 != nil {
            t.errorf("SignWithAlgorithm(%s): %v", algo, err_6)
        }
    }
    {
        let (_, mutable err_7) = as_.sign_with_algorithm(rand::reader, data, other_algo)
        if err_7 == nil {
            t.errorf("SignWithAlgorithm(%s) accepted the wrong algorithm", other_algo)
        }
    }
    let checker = &ssh::CertChecker { is_user_authority: function(k_2: ssh::PublicKey) -> boolean {
        return bytes::equal(k_2.marshal(), test_public_keys["ed25519"].marshal())
    } }
    for tt in ([struct { name: string, signer: ssh::Signer, accept: (ssh::ConnMetadata, ssh::PublicKey) -> (&ssh::Permissions, Error) }]) { struct { name: string, signer: ssh::Signer, accept: (ssh::ConnMetadata, ssh::PublicKey) -> (&ssh::Permissions, Error) } { name: "key", signer: signers[0], accept: function(_: ssh::ConnMetadata, k_3: ssh::PublicKey) -> (&ssh::Permissions, Error) {
        if not bytes::equal(k_3.marshal(), keys[0].marshal()) {
            return (nil, errors::new("pubkey rejected"))
        }
        return (nil, nil)
    } }, struct { name: string, signer: ssh::Signer, accept: (ssh::ConnMetadata, ssh::PublicKey) -> (&ssh::Permissions, Error) } { name: "cert", signer: signers[1], accept: checker.authenticate } } {
        t.run(tt.name, function(t_1: &testing::T) {
            let (a, b, mutable err_8) = net_pipe()
            if err_8 != nil {
                t_1.fatalf("netPipe: %v", err_8)
            }
            defer a.close()
            defer b.close()
            let server_conf = &ssh::ServerConfig { public_key_auth_algorithms: ([string]) { algo }, public_key_callback: tt.accept }
            server_conf.add_host_key(test_signers["ed25519"])
            let mutable server_err = Channel<Error>::new(1)
            concurrently { function() {
                let (_, _, _, err_9) = ssh::new_server_conn(a, server_conf)
                server_err.send(err_9)
            }() }
            let (conn, _, _, _tmp_3) = ssh::new_client_conn(b, "", &ssh::ClientConfig { user: "testuser", auth: ([ssh::AuthMethod]) { ssh::public_keys(tt.signer) }, host_key_callback: ssh::insecure_ignore_host_key() })
            err_8 = _tmp_3
            if err_8 != nil {
                t_1.fatalf("NewClientConn: %v (server: %v)", err_8, server_err.receive())
            }
            defer conn.close()
            {
                let mutable err_10 = server_err.receive()
                if err_10 != nil {
                    t_1.errorf("NewServerConn: %v", err_10)
                }
            }
        })
    }
}
