// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build go1.27 && !fips140v1.0

module agent

import bytes
import crypto.rand
import fmt
import os.exec
import path.filepath
import slices
import strings
import testing
import "golang.org/x/crypto/ssh"
import "golang.org/x/crypto/ssh/testdata"

export function test_composite_add_identity_format(t: &testing::T) {
    let (raw, mutable err) = ssh::parse_raw_private_key((testdata::mldsa44_ed25519_open_ssh_key.private_key as [byte]))
    if err != nil {
        t.fatal(err)
    }
    let (priv, mutable ok) = try_as<&ssh::CompositePrivateKey>(raw)
    if not ok {
        t.fatalf("got %T, want *ssh.CompositePrivateKey", raw)
    }
    let (pub, _, _, _, _tmp) = ssh::parse_authorized_key((testdata::mldsa44_ed25519_open_ssh_key.certificate as [byte]))
    err = _tmp
    if err != nil {
        t.fatal(err)
    }
    let (cert, _tmp_1) = try_as<&ssh::Certificate>(pub)
    ok = _tmp_1
    if not ok {
        t.fatalf("got %T, want *ssh.Certificate", pub)
    }
    let key_blob: struct { export name: string `json:"Name" xml:"Name,xdefault"`, export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"` } = struct { export name: string `json:"Name" xml:"Name,xdefault"`, export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"` } {}
    {
        let mutable err_1 = ssh::unmarshal(cert.key.marshal(), &key_blob)
        if err_1 != nil {
            t.fatal(err_1)
        }
    }
    for lifetime in ([uint32]) { 0, 60 } {
        t.run(fmt::sprintf("lifetime=%d", lifetime), function(t_1: &testing::T) {
            let mutable msg_type = (AGENT_ADD_IDENTITY as byte)
            let mutable constraints: [byte] = nil
            if lifetime != 0 {
                msg_type = AGENT_ADD_ID_CONSTRAINED
                constraints = ssh::marshal(ConstrainLifetimeAgentMsg { lifetime_secs: lifetime })
            }
            let mutable key_msg = ([byte]) { msg_type }.extend(ssh::marshal(struct { export name: string `json:"Name" xml:"Name,xdefault"`, export pub: [byte] `json:"Pub" xml:"Pub,xdefault"`, export priv: [byte] `json:"Priv" xml:"Priv,xdefault"`, export comment: string `json:"Comment" xml:"Comment,xdefault"` } { name: ssh::KEY_ALGO_MLDSA44_ED25519, pub: key_blob.key_bytes, priv: priv.bytes(), comment: "key" }))
            key_msg = key_msg.extend(constraints)
            let mutable cert_msg = ([byte]) { msg_type }.extend(ssh::marshal(struct { export name: string `json:"Name" xml:"Name,xdefault"`, export cert_bytes: [byte] `json:"CertBytes" xml:"CertBytes,xdefault"`, export priv: [byte] `json:"Priv" xml:"Priv,xdefault"`, export comment: string `json:"Comment" xml:"Comment,xdefault"` } { name: ssh::CERT_ALGO_MLDSA44_ED25519, cert_bytes: cert.marshal(), priv: priv.bytes(), comment: "cert" }))
            cert_msg = cert_msg.extend(constraints)
            let (mutable got, mutable err_2) = marshal_composite_key(priv, "key", constraints)
            if err_2 == nil {
                got[0] = msg_type
            }
            if (err_2 != nil) or not bytes::equal(got, key_msg) {
                t_1.errorf("marshalCompositeKey: %v, message differs: %v", err_2, not bytes::equal(got, key_msg))
            }
            (got, err_2) = marshal_composite_cert(priv, cert, "cert", constraints)
            if err_2 == nil {
                got[0] = msg_type
            }
            if (err_2 != nil) or not bytes::equal(got, cert_msg) {
                t_1.errorf("marshalCompositeCert: %v, message differs: %v", err_2, not bytes::equal(got, cert_msg))
            }
            {
                let (k, mutable err_3) = parse_composite_key(key_msg)
                if err_3 != nil {
                    t_1.errorf("parseCompositeKey: %v", err_3)
                } else if k.lifetime_secs != lifetime {
                    t_1.errorf("parseCompositeKey: lifetime %d, want %d", k.lifetime_secs, lifetime)
                }
            }
            {
                let (k_1, mutable err_4) = parse_composite_cert(cert_msg)
                if err_4 != nil {
                    t_1.errorf("parseCompositeCert: %v", err_4)
                } else if k_1.lifetime_secs != lifetime {
                    t_1.errorf("parseCompositeCert: lifetime %d, want %d", k_1.lifetime_secs, lifetime)
                }
            }
            let keyring = new_keyring()
            let s = &Server { agent: keyring }
            for req in ([[byte]]) { key_msg, cert_msg } {
                {
                    let mutable err_5 = s.insert_identity(req)
                    if err_5 != nil {
                        t_1.fatalf("insertIdentity: %v", err_5)
                    }
                }
            }
            let (keys, _tmp_2) = keyring.list()
            err_2 = _tmp_2
            if err_2 != nil {
                t_1.fatal(err_2)
            }
            if (keys.length() != 2) or not bytes::equal(keys[0].blob, cert.key.marshal()) or not bytes::equal(keys[1].blob, cert.marshal()) or (keys[0].comment != "key") or (keys[1].comment != "cert") {
                t_1.fatalf("List returned %v", keys)
            }
            let data = ("sign me" as [byte])
            for k_2 in keys {
                let (sig, mutable err_6) = keyring.sign(k_2, data)
                if err_6 != nil {
                    t_1.fatalf("Sign(%s): %v", k_2.type(), err_6)
                }
                {
                    let mutable err_7 = k_2.verify(data, sig)
                    if err_7 != nil {
                        t_1.errorf("Verify(%s): %v", k_2.type(), err_7)
                    }
                }
            }
        })
    }
}

export function test_composite_agent(t: &testing::T) {
    let (key, mutable err) = ssh::parse_raw_private_key((testdata::mldsa44_ed25519_open_ssh_key.private_key as [byte]))
    if err != nil {
        t.fatal(err)
    }
    let (signer, _tmp) = ssh::new_signer_from_key(key)
    err = _tmp
    if err != nil {
        t.fatal(err)
    }
    let cert = &ssh::Certificate { key: signer.public_key(), valid_principals: ([string]) { "gopher1" }, valid_before: ssh::CERT_TIME_INFINITY, cert_type: ssh::USER_CERT }
    {
        let mutable err_1 = cert.sign_cert(rand::reader, test_signers["ed25519"])
        if err_1 != nil {
            t.fatal(err_1)
        }
    }
    test_keyring_agent(t, key, nil, 0)
    test_keyring_agent(t, key, cert, 0)
    let (bin, _tmp_1) = exec::look_path("ssh-agent")
    err = _tmp_1
    if err != nil {
        t.skip("could not find ssh-agent")
    }
    let (out, _tmp_2) = exec::command(filepath::join(filepath::dir(bin), "ssh"), "-Q", "key").output()
    err = _tmp_2
    if (err != nil) or not slices::contains(strings::fields((out as string)), ssh::KEY_ALGO_MLDSA44_ED25519) {
        t.skipf("%s doesn't support %s", bin, ssh::KEY_ALGO_MLDSA44_ED25519)
    }
    test_open_ssh_agent(t, key, nil, 0)
    test_open_ssh_agent(t, key, cert, 0)
}

export function test_composite_add_invalid(t: &testing::T) {
    let (key, mutable err) = ssh::generate_composite_key(ssh::KEY_ALGO_MLDSA44_ED25519)
    if err != nil {
        t.fatal(err)
    }
    let (other, _tmp) = ssh::generate_composite_key(ssh::KEY_ALGO_MLDSA44_ED25519)
    err = _tmp
    if err != nil {
        t.fatal(err)
    }
    let (other_signer, _tmp_1) = ssh::new_signer_from_key(other)
    err = _tmp_1
    if err != nil {
        t.fatal(err)
    }
    let cert = &ssh::Certificate { key: other_signer.public_key(), cert_type: ssh::USER_CERT, valid_principals: ([string]) { "testuser" }, valid_before: ssh::CERT_TIME_INFINITY }
    {
        let mutable err_1 = cert.sign_cert(rand::reader, test_signers["ed25519"])
        if err_1 != nil {
            t.fatal(err_1)
        }
    }
    let (agent, cleanup) = start_agent(t, new_keyring())
    defer cleanup()
    for tt in ([struct { name: string, key: AddedKey }]) { struct { name: string, key: AddedKey } { name: "zero key", key: AddedKey { private_key: &ssh::CompositePrivateKey {} } }, struct { name: string, key: AddedKey } { name: "nil key", key: AddedKey { private_key: (nil as (&ssh::CompositePrivateKey)) } }, struct { name: string, key: AddedKey } { name: "zero key with certificate", key: AddedKey { private_key: &ssh::CompositePrivateKey {}, certificate: cert } }, struct { name: string, key: AddedKey } { name: "certificate for another key", key: AddedKey { private_key: key, certificate: cert } } } {
        t.run(tt.name, function(t_1: &testing::T) {
            {
                let err_2 = agent.add(tt.key)
                if err_2 == nil {
                    t_1.error("Add succeeded")
                }
            }
        })
    }
    let ed25519_cert = &ssh::Certificate { key: test_public_keys["ed25519"], cert_type: ssh::USER_CERT, valid_principals: ([string]) { "testuser" }, valid_before: ssh::CERT_TIME_INFINITY }
    {
        let mutable err_3 = ed25519_cert.sign_cert(rand::reader, test_signers["ed25519"])
        if err_3 != nil {
            t.fatal(err_3)
        }
    }
    let (key_pub, _tmp_2) = composite_public_key(key)
    err = _tmp_2
    if err != nil {
        t.fatal(err)
    }
    let (other_pub, _tmp_3) = composite_public_key(other)
    err = _tmp_3
    if err != nil {
        t.fatal(err)
    }
    let key_msg = function(pub: [byte], priv: [byte]) -> [byte] {
        return ([byte]) { AGENT_ADD_IDENTITY }.extend(ssh::marshal(struct { export name: string `json:"Name" xml:"Name,xdefault"`, export pub: [byte] `json:"Pub" xml:"Pub,xdefault"`, export priv: [byte] `json:"Priv" xml:"Priv,xdefault"`, export comment: string `json:"Comment" xml:"Comment,xdefault"` } { name: ssh::KEY_ALGO_MLDSA44_ED25519, pub: pub, priv: priv, comment: "" }))
    }
    let cert_msg = function(blob: [byte], priv_1: [byte]) -> [byte] {
        return ([byte]) { AGENT_ADD_IDENTITY }.extend(ssh::marshal(struct { export name: string `json:"Name" xml:"Name,xdefault"`, export cert_bytes: [byte] `json:"CertBytes" xml:"CertBytes,xdefault"`, export priv: [byte] `json:"Priv" xml:"Priv,xdefault"`, export comment: string `json:"Comment" xml:"Comment,xdefault"` } { name: ssh::CERT_ALGO_MLDSA44_ED25519, cert_bytes: blob, priv: priv_1, comment: "" }))
    }
    let s = &Server { agent: new_keyring() }
    for tt_1 in ([struct { name: string, req: [byte], want: string }]) { struct { name: string, req: [byte], want: string } { name: "short seed", req: key_msg(key_pub, key.bytes()[..<63]), want: "private key size" }, struct { name: string, req: [byte], want: string } { name: "public key of another key", req: key_msg(other_pub, key.bytes()), want: "public key does not match" }, struct { name: string, req: [byte], want: string } { name: "empty public key", req: key_msg(nil, key.bytes()), want: "public key does not match" }, struct { name: string, req: [byte], want: string } { name: "certificate with a short seed", req: cert_msg(cert.marshal(), other.bytes()[..<63]), want: "private key size" }, struct { name: string, req: [byte], want: string } { name: "certificate blob that is not a certificate", req: cert_msg(other_signer.public_key().marshal(), other.bytes()), want: "bad composite certificate" }, struct { name: string, req: [byte], want: string } { name: "certificate of another key type", req: cert_msg(ed25519_cert.marshal(), other.bytes()), want: "certificate type does not match" }, struct { name: string, req: [byte], want: string } { name: "certificate with another private key", req: cert_msg(cert.marshal(), key.bytes()), want: "certificate does not match private key" } } {
        t.run(tt_1.name, function(t_2: &testing::T) {
            {
                let err_4 = s.insert_identity(tt_1.req)
                if (err_4 == nil) or not strings::contains(err_4.error(), tt_1.want) {
                    t_2.errorf("insertIdentity: got %v, want an error containing %q", err_4, tt_1.want)
                }
            }
        })
    }
}
