// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import crypto
import crypto.mlkem
import crypto.sha256
import errors
import fmt
import io
import "golang.org/x/crypto/curve25519"

// mlkem768WithCurve25519sha256 implements the hybrid ML-KEM768 with
// curve25519-sha256 key exchange method, as described by
// draft-kampanakis-curdle-ssh-pq-ke-05 section 2.3.3.
struct Mlkem768WithCurve25519sha256 {
}

export function (kex: &Mlkem768WithCurve25519sha256).client(c: PacketConn, rand: io::Reader, magics: &HandshakeMagics) -> (&KexResult, Error) {
    let c25519kp: Curve25519KeyPair = Curve25519KeyPair {}
    {
        let mutable err = c25519kp.generate_1(rand)
        if err != nil {
            return (nil, err)
        }
    }
    let seed = ([byte])::with_length(mlkem::SEED_SIZE)
    {
        let (_, mutable err_1) = io::read_full(rand, seed)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    let (mlkem_dk, mutable err_2) = mlkem::new_decapsulation_key768(seed)
    if err_2 != nil {
        return (nil, err_2)
    }
    let hybrid_key = mlkem_dk.encapsulation_key().bytes().extend(c25519kp.pub[..])
    {
        let mutable err_3 = c.write_packet(marshal(&KexECDHInitMsg { client_pub_key: hybrid_key }))
        if err_3 != nil {
            return (nil, err_3)
        }
    }
    let (packet, _tmp) = c.read_packet()
    err_2 = _tmp
    if err_2 != nil {
        return (nil, err_2)
    }
    let reply: KexECDHReplyMsg = KexECDHReplyMsg {}
    {
        err_2 = unmarshal(packet, &reply)
        if err_2 != nil {
            return (nil, err_2)
        }
    }
    if reply.ephemeral_pub_key.length() != (mlkem::CIPHERTEXT_SIZE768 + 32) {
        return (nil, errors::new("ssh: peer's mlkem768x25519 public value has wrong length"))
    }
    let (mlkem768_secret, _tmp_1) = mlkem_dk.decapsulate(reply.ephemeral_pub_key[..<mlkem::CIPHERTEXT_SIZE768])
    err_2 = _tmp_1
    if err_2 != nil {
        return (nil, err_2)
    }
    let (c25519_secret, _tmp_2) = curve25519::x25519(c25519kp.priv[..], reply.ephemeral_pub_key[mlkem::CIPHERTEXT_SIZE768..])
    err_2 = _tmp_2
    if err_2 != nil {
        return (nil, fmt::errorf("ssh: peer's mlkem768x25519 public value is not valid: %w", err_2))
    }
    let h = sha256::new()
    h.write(mlkem768_secret)
    h.write(c25519_secret)
    let secret = h.sum(nil)
    h.reset()
    magics.write_1(h)
    write_string(h, reply.host_key)
    write_string(h, hybrid_key)
    write_string(h, reply.ephemeral_pub_key)
    let k = ([byte])::with_length(string_length(secret.length()))
    marshal_string(k, secret)
    h.write(k)
    return (&KexResult { h: h.sum(nil), k: k, host_key: reply.host_key, signature: reply.signature, hash: crypto::SHA256 }, nil)
}

export function (kex: &Mlkem768WithCurve25519sha256).server(c: PacketConn, rand: io::Reader, magics: &HandshakeMagics, priv: AlgorithmSigner, algo: string) -> (&KexResult, Error) {
    let (packet, mutable err) = c.read_packet()
    if err != nil {
        return (nil, err)
    }
    let kex_init_1: KexECDHInitMsg = KexECDHInitMsg {}
    {
        err = unmarshal(packet, &kex_init_1)
        if err != nil {
            return (nil, err)
        }
    }
    if kex_init_1.client_pub_key.length() != (mlkem::ENCAPSULATION_KEY_SIZE768 + 32) {
        return (nil, errors::new("ssh: peer's ML-KEM768/curve25519 public value has wrong length"))
    }
    let (encapsulation_key, _tmp) = mlkem::new_encapsulation_key768(kex_init_1.client_pub_key[..<mlkem::ENCAPSULATION_KEY_SIZE768])
    err = _tmp
    if err != nil {
        return (nil, fmt::errorf("ssh: peer's ML-KEM768 encapsulation key is not valid: %w", err))
    }
    let (mlkem768_secret, mlkem768_ciphertext) = encapsulation_key.encapsulate()
    let c25519kp: Curve25519KeyPair = Curve25519KeyPair {}
    {
        let mutable err_1 = c25519kp.generate_1(rand)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    let (c25519_secret, _tmp_1) = curve25519::x25519(c25519kp.priv[..], kex_init_1.client_pub_key[mlkem::ENCAPSULATION_KEY_SIZE768..])
    err = _tmp_1
    if err != nil {
        return (nil, fmt::errorf("ssh: peer's ML-KEM768/curve25519 public value is not valid: %w", err))
    }
    let hybrid_key = mlkem768_ciphertext.extend(c25519kp.pub[..])
    let h = sha256::new()
    h.write(mlkem768_secret)
    h.write(c25519_secret)
    let secret = h.sum(nil)
    let host_key_bytes = priv.public_key().marshal()
    h.reset()
    magics.write_1(h)
    write_string(h, host_key_bytes)
    write_string(h, kex_init_1.client_pub_key)
    write_string(h, hybrid_key)
    let k = ([byte])::with_length(string_length(secret.length()))
    marshal_string(k, secret)
    h.write(k)
    let h_1 = h.sum(nil)
    let (sig, _tmp_2) = sign_and_marshal(priv, rand, h_1, algo)
    err = _tmp_2
    if err != nil {
        return (nil, err)
    }
    let reply = KexECDHReplyMsg { ephemeral_pub_key: hybrid_key, host_key: host_key_bytes, signature: sig }
    {
        let mutable err_2 = c.write_packet(marshal(&reply))
        if err_2 != nil {
            return (nil, err_2)
        }
    }
    return (&KexResult { h: h_1, k: k, host_key: host_key_bytes, signature: sig, hash: crypto::SHA256 }, nil)
}
