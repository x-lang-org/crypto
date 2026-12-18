// Copyright 2013 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import crypto
import crypto.ecdsa
import crypto.elliptic
import crypto.fips140
import crypto.rand
import encoding.binary
import errors
import fmt
import io
import math.big
import slices
import sync
import "golang.org/x/crypto/curve25519"

// This is the group called diffie-hellman-group1-sha1 in RFC 4253 and
// Oakley Group 2 in RFC 2409.
const OAKLEY_GROUP2 = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF"
// This is the group called diffie-hellman-group14-sha1 in RFC 4253 and
// Oakley Group 14 in RFC 3526.
const OAKLEY_GROUP14 = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"
// This is the group called diffie-hellman-group15-sha512 in RFC 8268 and
// Oakley Group 15 in RFC 3526.
const OAKLEY_GROUP15 = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"
// This is the group called diffie-hellman-group16-sha512 in RFC 8268 and
// Oakley Group 16 in RFC 3526.
const OAKLEY_GROUP16 = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D788719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA993B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF"

// kexResult captures the outcome of a key exchange.
struct KexResult {
    export h: [byte] `json:"H" xml:"H,xdefault"`,
    export k: [byte] `json:"K" xml:"K,xdefault"`,
    export host_key: [byte] `json:"HostKey" xml:"HostKey,xdefault"`,
    export signature: [byte] `json:"Signature" xml:"Signature,xdefault"`,
    export hash: crypto::Hash `json:"Hash" xml:"Hash,xdefault"`,
    export session_id: [byte] `json:"SessionID" xml:"SessionID,xdefault"`,
}

// handshakeMagics contains data that is always included in the
// session hash.
struct HandshakeMagics {
    client_version: [byte],
    server_version: [byte],
    client_kex_init: [byte],
    server_kex_init: [byte],
}

function (m: &HandshakeMagics).write_1(w: io::Writer) {
    write_string(w, m.client_version)
    write_string(w, m.server_version)
    write_string(w, m.client_kex_init)
    write_string(w, m.server_kex_init)
}

// kexAlgorithm abstracts different key exchange algorithms.
interface KexAlgorithm {
    function server(p: PacketConn, rand: io::Reader, magics: &HandshakeMagics, s: AlgorithmSigner, algo: string) -> (&KexResult, Error)
    function client(p: PacketConn, rand: io::Reader, magics: &HandshakeMagics) -> (&KexResult, Error)
}

// dhGroup is a multiplicative group suitable for implementing Diffie-Hellman key agreement.
struct DhGroup {
    g: &big::Int,
    p: &big::Int,
    p_minus1: &big::Int,
    hash_func: crypto::Hash,
}

function (group: &DhGroup).diffie_hellman(their_public: &big::Int, my_private: &big::Int) -> (&big::Int, Error) {
    if (their_public.cmp(big_one) <= 0) or (their_public.cmp(group.p_minus1) >= 0) {
        return (nil, errors::new("ssh: DH parameter out of bounds"))
    }
    return ((&big::Int {}).exp(their_public, my_private, group.p), nil)
}

export function (group: &DhGroup).client(c: PacketConn, rand_source: io::Reader, magics: &HandshakeMagics) -> (&KexResult, Error) {
    let mutable x: &big::Int = nil
    loop {
        let mutable err: Error = nil
        {
            (x, err) = rand::int_val(rand_source, group.p_minus1)
            if err != nil {
                return (nil, err)
            }
        }
        if x.sign() > 0 {
            break
        }
    }
    let x_1 = (&big::Int {}).exp(group.g, x, group.p)
    let kex_dh_init_1 = KexDHInitMsg { x: x_1 }
    {
        let mutable err_1 = c.write_packet(marshal(&kex_dh_init_1))
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    let (packet, mutable err_2) = c.read_packet()
    if err_2 != nil {
        return (nil, err_2)
    }
    let kex_dh_reply: KexDHReplyMsg = KexDHReplyMsg {}
    {
        err_2 = unmarshal(packet, &kex_dh_reply)
        if err_2 != nil {
            return (nil, err_2)
        }
    }
    let (ki, _tmp) = group.diffie_hellman(kex_dh_reply.y, x)
    err_2 = _tmp
    if err_2 != nil {
        return (nil, err_2)
    }
    let h = group.hash_func.new()
    magics.write_1(h)
    write_string(h, kex_dh_reply.host_key)
    write_int(h, x_1)
    write_int(h, kex_dh_reply.y)
    let k = ([byte])::with_length(int_length(ki))
    marshal_int(k, ki)
    h.write(k)
    return (&KexResult { h: h.sum(nil), k: k, host_key: kex_dh_reply.host_key, signature: kex_dh_reply.signature, hash: group.hash_func }, nil)
}

export function (group: &DhGroup).server(c: PacketConn, rand_source: io::Reader, magics: &HandshakeMagics, priv: AlgorithmSigner, algo: string) -> (&KexResult, Error) {
    let mutable err: Error = nil
    _ = err
    let (mutable packet, _tmp) = c.read_packet()
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    let kex_dh_init_1: KexDHInitMsg = KexDHInitMsg {}
    {
        err = unmarshal(packet, &kex_dh_init_1)
        if err != nil {
            return (nil, err)
        }
    }
    let mutable y: &big::Int = nil
    loop {
        {
            (y, err) = rand::int_val(rand_source, group.p_minus1)
            if err != nil {
                return (nil, err)
            }
        }
        if y.sign() > 0 {
            break
        }
    }
    let y_1 = (&big::Int {}).exp(group.g, y, group.p)
    let (ki, _tmp_1) = group.diffie_hellman(kex_dh_init_1.x, y)
    err = _tmp_1
    if err != nil {
        return (nil, err)
    }
    let host_key_bytes = priv.public_key().marshal()
    let h = group.hash_func.new()
    magics.write_1(h)
    write_string(h, host_key_bytes)
    write_int(h, kex_dh_init_1.x)
    write_int(h, y_1)
    let k = ([byte])::with_length(int_length(ki))
    marshal_int(k, ki)
    h.write(k)
    let h_1 = h.sum(nil)
    let (sig, _tmp_2) = sign_and_marshal(priv, rand_source, h_1, algo)
    err = _tmp_2
    if err != nil {
        return (nil, err)
    }
    let kex_dh_reply = KexDHReplyMsg { host_key: host_key_bytes, y: y_1, signature: sig }
    packet = marshal(&kex_dh_reply)
    err = c.write_packet(packet)
    return (&KexResult { h: h_1, k: k, host_key: host_key_bytes, signature: sig, hash: group.hash_func }, err)
}

// ecdh performs Elliptic Curve Diffie-Hellman key exchange as
// described in RFC 5656, section 4.
struct Ecdh {
    curve: elliptic::Curve,
}

export function (kex: &Ecdh).client(c: PacketConn, rand_1: io::Reader, magics: &HandshakeMagics) -> (&KexResult, Error) {
    let (eph_key, mutable err) = ecdsa::generate_key(kex.curve, rand_1)
    if err != nil {
        return (nil, err)
    }
    let kex_init_1 = KexECDHInitMsg { client_pub_key: elliptic::marshal(kex.curve, eph_key.public_key.x, eph_key.public_key.y) }
    let serialized = marshal(&kex_init_1)
    {
        let mutable err_1 = c.write_packet(serialized)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    let (packet, _tmp) = c.read_packet()
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    let reply: KexECDHReplyMsg = KexECDHReplyMsg {}
    {
        err = unmarshal(packet, &reply)
        if err != nil {
            return (nil, err)
        }
    }
    let (x, y, _tmp_1) = unmarshal_ec_key(kex.curve, reply.ephemeral_pub_key)
    err = _tmp_1
    if err != nil {
        return (nil, err)
    }
    let (secret, _) = kex.curve.scalar_mult(x, y, eph_key.d.bytes())
    let h = ec_hash(kex.curve).new()
    magics.write_1(h)
    write_string(h, reply.host_key)
    write_string(h, kex_init_1.client_pub_key)
    write_string(h, reply.ephemeral_pub_key)
    let k = ([byte])::with_length(int_length(secret))
    marshal_int(k, secret)
    h.write(k)
    return (&KexResult { h: h.sum(nil), k: k, host_key: reply.host_key, signature: reply.signature, hash: ec_hash(kex.curve) }, nil)
}

// unmarshalECKey parses and checks an EC key.
function unmarshal_ec_key(curve: elliptic::Curve, pubkey: [byte]) -> (&big::Int, &big::Int, Error) {
    let mutable x: &big::Int = nil
    _ = x
    let mutable y: &big::Int = nil
    _ = y
    (x, y) = elliptic::unmarshal(curve, pubkey)
    if x == nil {
        return (nil, nil, errors::new("ssh: elliptic.Unmarshal failure"))
    }
    if not validate_ec_public_key(curve, x, y) {
        return (nil, nil, errors::new("ssh: public key not on curve"))
    }
    return (x, y, nil)
}

// validateECPublicKey checks that the point is a valid public key for
// the given curve. See [SEC1], 3.2.2
function validate_ec_public_key(curve: elliptic::Curve, x: &big::Int, y: &big::Int) -> boolean {
    if (x.sign() == 0) and (y.sign() == 0) {
        return false
    }
    if x.cmp(curve.params().p) >= 0 {
        return false
    }
    if y.cmp(curve.params().p) >= 0 {
        return false
    }
    if not curve.is_on_curve(x, y) {
        return false
    }
    return true
}

export function (kex: &Ecdh).server(c: PacketConn, rand_1: io::Reader, magics: &HandshakeMagics, priv: AlgorithmSigner, algo: string) -> (&KexResult, Error) {
    let mutable err: Error = nil
    _ = err
    let (packet, _tmp) = c.read_packet()
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    let kex_ecdh_init: KexECDHInitMsg = KexECDHInitMsg {}
    {
        err = unmarshal(packet, &kex_ecdh_init)
        if err != nil {
            return (nil, err)
        }
    }
    let (client_x, client_y, _tmp_1) = unmarshal_ec_key(kex.curve, kex_ecdh_init.client_pub_key)
    err = _tmp_1
    if err != nil {
        return (nil, err)
    }
    let (eph_key, _tmp_2) = ecdsa::generate_key(kex.curve, rand_1)
    err = _tmp_2
    if err != nil {
        return (nil, err)
    }
    let host_key_bytes = priv.public_key().marshal()
    let serialized_eph_key = elliptic::marshal(kex.curve, eph_key.public_key.x, eph_key.public_key.y)
    let (secret, _) = kex.curve.scalar_mult(client_x, client_y, eph_key.d.bytes())
    let h = ec_hash(kex.curve).new()
    magics.write_1(h)
    write_string(h, host_key_bytes)
    write_string(h, kex_ecdh_init.client_pub_key)
    write_string(h, serialized_eph_key)
    let k = ([byte])::with_length(int_length(secret))
    marshal_int(k, secret)
    h.write(k)
    let h_1 = h.sum(nil)
    let (sig, _tmp_3) = sign_and_marshal(priv, rand_1, h_1, algo)
    err = _tmp_3
    if err != nil {
        return (nil, err)
    }
    let reply = KexECDHReplyMsg { ephemeral_pub_key: serialized_eph_key, host_key: host_key_bytes, signature: sig }
    let serialized = marshal(&reply)
    {
        let mutable err_1 = c.write_packet(serialized)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    return (&KexResult { h: h_1, k: k, host_key: reply.host_key, signature: sig, hash: ec_hash(kex.curve) }, nil)
}

// ecHash returns the hash to match the given elliptic curve, see RFC
// 5656, section 6.2.1
function ec_hash(curve: elliptic::Curve) -> crypto::Hash {
    let bit_size = curve.params().bit_size
    when {
        (bit_size <= 256) => {
            return crypto::SHA256
        }
        (bit_size <= 384) => {
            return crypto::SHA384
        }
    }
    return crypto::SHA512
}

// kexAlgoMap defines the supported KEXs. KEXs not included are not supported
// and will not be negotiated, even if explicitly configured. When FIPS mode is
// enabled, only FIPS-approved algorithms are included.
let mutable kex_algo_map = ({string: KexAlgorithm})::new()

function init() {
    kex_algo_map[KEY_EXCHANGE_MLKEM768_X25519] = &Mlkem768WithCurve25519sha256 {}
    kex_algo_map[KEY_EXCHANGE_ECDHP521] = &Ecdh { curve: elliptic::p521() }
    kex_algo_map[KEY_EXCHANGE_ECDHP384] = &Ecdh { curve: elliptic::p384() }
    kex_algo_map[KEY_EXCHANGE_ECDHP256] = &Ecdh { curve: elliptic::p256() }
    if fips140::enabled() {
        default_kex_algos = slices::delete_func(default_kex_algos, function(algo: string) -> boolean {
            let (_, ok) = kex_algo_map[algo]
            return not ok
        })
        return
    }
    let (mutable p, _) = (&big::Int {}).set_string(OAKLEY_GROUP2, 16)
    kex_algo_map[INSECURE_KEY_EXCHANGE_DH1_SHA1] = &DhGroup { g: (&big::Int {}).set_int64(2), p: p, p_minus1: (&big::Int {}).sub(p, big_one), hash_func: crypto::SHA1 }
    (p, _) = (&big::Int {}).set_string(OAKLEY_GROUP14, 16)
    let group14 = &DhGroup { g: (&big::Int {}).set_int64(2), p: p, p_minus1: (&big::Int {}).sub(p, big_one) }
    kex_algo_map[INSECURE_KEY_EXCHANGE_DH14_SHA1] = &DhGroup { g: group14.g, p: group14.p, p_minus1: group14.p_minus1, hash_func: crypto::SHA1 }
    kex_algo_map[KEY_EXCHANGE_DH14_SHA256] = &DhGroup { g: group14.g, p: group14.p, p_minus1: group14.p_minus1, hash_func: crypto::SHA256 }
    (p, _) = (&big::Int {}).set_string(OAKLEY_GROUP16, 16)
    kex_algo_map[KEY_EXCHANGE_DH16_SHA512] = &DhGroup { g: (&big::Int {}).set_int64(2), p: p, p_minus1: (&big::Int {}).sub(p, big_one), hash_func: crypto::SHA512 }
    kex_algo_map[KEY_EXCHANGE_CURVE25519] = &Curve25519sha256 {}
    kex_algo_map[KEY_EXCHANGE_CURVE25519_LIB_SSH] = &Curve25519sha256 {}
    kex_algo_map[INSECURE_KEY_EXCHANGE_DHGEXSHA1] = &DhGEXSHA { hash_func: crypto::SHA1 }
    kex_algo_map[KEY_EXCHANGE_DHGEXSHA256] = &DhGEXSHA { hash_func: crypto::SHA256 }
}

// curve25519sha256 implements the curve25519-sha256 (formerly known as
// curve25519-sha256@libssh.org) key exchange method, as described in RFC 8731.
struct Curve25519sha256 {
}

struct Curve25519KeyPair {
    priv: [byte; 32],
    pub: [byte; 32],
}

function (kp: &Curve25519KeyPair).generate_1(rand_1: io::Reader) -> Error {
    {
        let (_, err) = io::read_full(rand_1, kp.priv[..])
        if err != nil {
            return err
        }
    }
    let (p, err_1) = curve25519::x25519(kp.priv[..], curve25519::basepoint)
    if err_1 != nil {
        return fmt::errorf("curve25519: %w", err_1)
    }
    if p.length() != 32 {
        return fmt::errorf("curve25519: internal error: X25519 returned %d bytes, expected 32", p.length())
    }
    kp.pub[..].copy_from(p)
    return nil
}

export function (kex: &Curve25519sha256).client(c: PacketConn, rand_1: io::Reader, magics: &HandshakeMagics) -> (&KexResult, Error) {
    let kp: Curve25519KeyPair = Curve25519KeyPair {}
    {
        let mutable err = kp.generate_1(rand_1)
        if err != nil {
            return (nil, err)
        }
    }
    {
        let mutable err_1 = c.write_packet(marshal(&KexECDHInitMsg { client_pub_key: kp.pub[..] }))
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    let (packet, mutable err_2) = c.read_packet()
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
    if reply.ephemeral_pub_key.length() != 32 {
        return (nil, errors::new("ssh: peer's curve25519 public value has wrong length"))
    }
    let (secret, _tmp) = curve25519::x25519(kp.priv[..], reply.ephemeral_pub_key)
    err_2 = _tmp
    if err_2 != nil {
        return (nil, fmt::errorf("ssh: peer's curve25519 public value is not valid: %w", err_2))
    }
    let h = crypto::SHA256.new()
    magics.write_1(h)
    write_string(h, reply.host_key)
    write_string(h, kp.pub[..])
    write_string(h, reply.ephemeral_pub_key)
    let ki = (&big::Int {}).set_bytes(secret[..])
    let k = ([byte])::with_length(int_length(ki))
    marshal_int(k, ki)
    h.write(k)
    return (&KexResult { h: h.sum(nil), k: k, host_key: reply.host_key, signature: reply.signature, hash: crypto::SHA256 }, nil)
}

export function (kex: &Curve25519sha256).server(c: PacketConn, rand_1: io::Reader, magics: &HandshakeMagics, priv: AlgorithmSigner, algo: string) -> (&KexResult, Error) {
    let mutable err: Error = nil
    _ = err
    let (packet, _tmp) = c.read_packet()
    err = _tmp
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
    if kex_init_1.client_pub_key.length() != 32 {
        return (nil, errors::new("ssh: peer's curve25519 public value has wrong length"))
    }
    let kp: Curve25519KeyPair = Curve25519KeyPair {}
    {
        let mutable err_1 = kp.generate_1(rand_1)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    let (secret, _tmp_1) = curve25519::x25519(kp.priv[..], kex_init_1.client_pub_key)
    err = _tmp_1
    if err != nil {
        return (nil, fmt::errorf("ssh: peer's curve25519 public value is not valid: %w", err))
    }
    let host_key_bytes = priv.public_key().marshal()
    let h = crypto::SHA256.new()
    magics.write_1(h)
    write_string(h, host_key_bytes)
    write_string(h, kex_init_1.client_pub_key)
    write_string(h, kp.pub[..])
    let ki = (&big::Int {}).set_bytes(secret[..])
    let k = ([byte])::with_length(int_length(ki))
    marshal_int(k, ki)
    h.write(k)
    let h_1 = h.sum(nil)
    let (sig, _tmp_2) = sign_and_marshal(priv, rand_1, h_1, algo)
    err = _tmp_2
    if err != nil {
        return (nil, err)
    }
    let reply = KexECDHReplyMsg { ephemeral_pub_key: kp.pub[..], host_key: host_key_bytes, signature: sig }
    {
        let mutable err_2 = c.write_packet(marshal(&reply))
        if err_2 != nil {
            return (nil, err_2)
        }
    }
    return (&KexResult { h: h_1, k: k, host_key: host_key_bytes, signature: sig, hash: crypto::SHA256 }, nil)
}

// dhGEXSHA implements the diffie-hellman-group-exchange-sha1 and
// diffie-hellman-group-exchange-sha256 key agreement protocols,
// as described in RFC 4419
struct DhGEXSHA {
    hash_func: crypto::Hash,
}

const DH_GROUP_EXCHANGE_MINIMUM_BITS = 2048
const DH_GROUP_EXCHANGE_PREFERRED_BITS = 2048
const DH_GROUP_EXCHANGE_MAXIMUM_BITS = 8192

export function (gex: &DhGEXSHA).client(c: PacketConn, rand_source: io::Reader, magics: &HandshakeMagics) -> (&KexResult, Error) {
    let kex_dh_gex_request = KexDHGexRequestMsg { min_bits: DH_GROUP_EXCHANGE_MINIMUM_BITS, preferred_bits: DH_GROUP_EXCHANGE_PREFERRED_BITS, max_bits: DH_GROUP_EXCHANGE_MAXIMUM_BITS }
    {
        let mutable err = c.write_packet(marshal(&kex_dh_gex_request))
        if err != nil {
            return (nil, err)
        }
    }
    let (mutable packet, mutable err_1) = c.read_packet()
    if err_1 != nil {
        return (nil, err_1)
    }
    let msg: KexDHGexGroupMsg = KexDHGexGroupMsg {}
    {
        err_1 = unmarshal(packet, &msg)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    if (msg.p.bit_len() < DH_GROUP_EXCHANGE_MINIMUM_BITS) or (msg.p.bit_len() > DH_GROUP_EXCHANGE_MAXIMUM_BITS) {
        return (nil, fmt::errorf("ssh: server-generated gex p is out of range (%d bits)", msg.p.bit_len()))
    }
    let p_minus_one = (&big::Int {}).sub(msg.p, big_one)
    if (msg.g.cmp(big_one) <= 0) or (msg.g.cmp(p_minus_one) >= 0) {
        return (nil, fmt::errorf("ssh: server provided gex g is not safe"))
    }
    let p_half = (&big::Int {}).rsh(msg.p, 1)
    let (x, _tmp) = rand::int_val(rand_source, p_half)
    err_1 = _tmp
    if err_1 != nil {
        return (nil, err_1)
    }
    let x_1 = (&big::Int {}).exp(msg.g, x, msg.p)
    let kex_dh_gex_init = KexDHGexInitMsg { x: x_1 }
    {
        let mutable err_2 = c.write_packet(marshal(&kex_dh_gex_init))
        if err_2 != nil {
            return (nil, err_2)
        }
    }
    (packet, err_1) = c.read_packet()
    if err_1 != nil {
        return (nil, err_1)
    }
    let kex_dh_gex_reply: KexDHGexReplyMsg = KexDHGexReplyMsg {}
    {
        err_1 = unmarshal(packet, &kex_dh_gex_reply)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    if (kex_dh_gex_reply.y.cmp(big_one) <= 0) or (kex_dh_gex_reply.y.cmp(p_minus_one) >= 0) {
        return (nil, errors::new("ssh: DH parameter out of bounds"))
    }
    let k_int = (&big::Int {}).exp(kex_dh_gex_reply.y, x, msg.p)
    if (k_int.cmp(big_one) <= 0) or (k_int.cmp(p_minus_one) >= 0) {
        return (nil, fmt::errorf("ssh: derived k is not safe"))
    }
    let h = gex.hash_func.new()
    magics.write_1(h)
    write_string(h, kex_dh_gex_reply.host_key)
    binary::write(h, binary::big_endian, (DH_GROUP_EXCHANGE_MINIMUM_BITS as uint32))
    binary::write(h, binary::big_endian, (DH_GROUP_EXCHANGE_PREFERRED_BITS as uint32))
    binary::write(h, binary::big_endian, (DH_GROUP_EXCHANGE_MAXIMUM_BITS as uint32))
    write_int(h, msg.p)
    write_int(h, msg.g)
    write_int(h, x_1)
    write_int(h, kex_dh_gex_reply.y)
    let k = ([byte])::with_length(int_length(k_int))
    marshal_int(k, k_int)
    h.write(k)
    return (&KexResult { h: h.sum(nil), k: k, host_key: kex_dh_gex_reply.host_key, signature: kex_dh_gex_reply.signature, hash: gex.hash_func }, nil)
}

// Server half implementation of the Diffie Hellman Key Exchange with SHA1 and SHA256.
export function (gex: &DhGEXSHA).server(c: PacketConn, rand_source: io::Reader, magics: &HandshakeMagics, priv: AlgorithmSigner, algo: string) -> (&KexResult, Error) {
    let mutable err: Error = nil
    _ = err
    let (mutable packet, _tmp) = c.read_packet()
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    let kex_dh_gex_request: KexDHGexRequestMsg = KexDHGexRequestMsg {}
    {
        err = unmarshal(packet, &kex_dh_gex_request)
        if err != nil {
            return (nil, err)
        }
    }
    if (kex_dh_gex_request.max_bits < kex_dh_gex_request.min_bits) or (kex_dh_gex_request.preferred_bits < kex_dh_gex_request.min_bits) or (kex_dh_gex_request.max_bits < kex_dh_gex_request.preferred_bits) or (kex_dh_gex_request.max_bits < DH_GROUP_EXCHANGE_MINIMUM_BITS) or (kex_dh_gex_request.min_bits > 4096) {
        return (nil, fmt::errorf("ssh: DH GEX request out of range, min: %d, max: %d, preferred: %d", kex_dh_gex_request.min_bits, kex_dh_gex_request.max_bits, kex_dh_gex_request.preferred_bits))
    }
    let (p, _tmp_1) = choose_dh(kex_dh_gex_request)
    err = _tmp_1
    if err != nil {
        return (nil, err)
    }
    let g = big::new_int(2)
    let msg = &KexDHGexGroupMsg { p: p, g: g }
    {
        let mutable err_1 = c.write_packet(marshal(msg))
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    (packet, err) = c.read_packet()
    if err != nil {
        return (nil, err)
    }
    let kex_dh_gex_init: KexDHGexInitMsg = KexDHGexInitMsg {}
    {
        err = unmarshal(packet, &kex_dh_gex_init)
        if err != nil {
            return (nil, err)
        }
    }
    let p_half = (&big::Int {}).rsh(p, 1)
    let (y, _tmp_2) = rand::int_val(rand_source, p_half)
    err = _tmp_2
    if err != nil {
        return (nil, err)
    }
    let y_1 = (&big::Int {}).exp(g, y, p)
    let p_minus_one = (&big::Int {}).sub(p, big_one)
    if (kex_dh_gex_init.x.cmp(big_one) <= 0) or (kex_dh_gex_init.x.cmp(p_minus_one) >= 0) {
        return (nil, errors::new("ssh: DH parameter out of bounds"))
    }
    let k_int = (&big::Int {}).exp(kex_dh_gex_init.x, y, p)
    let host_key_bytes = priv.public_key().marshal()
    let h = gex.hash_func.new()
    magics.write_1(h)
    write_string(h, host_key_bytes)
    binary::write(h, binary::big_endian, kex_dh_gex_request.min_bits)
    binary::write(h, binary::big_endian, kex_dh_gex_request.preferred_bits)
    binary::write(h, binary::big_endian, kex_dh_gex_request.max_bits)
    write_int(h, p)
    write_int(h, g)
    write_int(h, kex_dh_gex_init.x)
    write_int(h, y_1)
    let k = ([byte])::with_length(int_length(k_int))
    marshal_int(k, k_int)
    h.write(k)
    let h_1 = h.sum(nil)
    let (sig, _tmp_3) = sign_and_marshal(priv, rand_source, h_1, algo)
    err = _tmp_3
    if err != nil {
        return (nil, err)
    }
    let kex_dh_gex_reply = KexDHGexReplyMsg { host_key: host_key_bytes, y: y_1, signature: sig }
    packet = marshal(&kex_dh_gex_reply)
    err = c.write_packet(packet)
    return (&KexResult { h: h_1, k: k, host_key: host_key_bytes, signature: sig, hash: gex.hash_func }, err)
}

struct DhKEXGroup {
    size: integer,
    p: &big::Int,
}

// supportedDHKEXGroups returns the DH groups the server is willing to offer
// for diffie-hellman-group-exchange-* key exchanges. The list is built lazily
// on first use to keep the hex-to-big.Int parse out of package initialization.
let supported_dhkex_groups = sync::once_value(function() -> [DhKEXGroup] {
    let specs = ([struct { size: integer, hex: string }]) { struct { size: integer, hex: string } { size: 2048, hex: OAKLEY_GROUP14 }, struct { size: integer, hex: string } { size: 3072, hex: OAKLEY_GROUP15 }, struct { size: integer, hex: string } { size: 4096, hex: OAKLEY_GROUP16 } }
    let mutable out = ([DhKEXGroup])::with_capacity(specs.length())
    for s in specs {
        let (p_1, _) = (&big::Int {}).set_string(s.hex, 16)
        out = out.appending(DhKEXGroup { size: s.size, p: p_1 })
    }
    return out
})

// chooseDH picks a DH group for the given client request, mirroring the
// algorithm used by OpenSSH's choose_dh in dh.c: prefer the smallest known
// group larger than  or equal to the client's PreferredBits, and otherwise pick
// the largest group within the accepted [MinBits, MaxBits] range.
function choose_dh(req: KexDHGexRequestMsg) -> (&big::Int, Error) {
    let mutable best: &big::Int = nil
    let mutable best_size = 0
    let want_bits = (req.preferred_bits as integer)
    for group in supported_dhkex_groups() {
        if ((group.size as uint32) < req.min_bits) or ((group.size as uint32) > req.max_bits) {
            continue
        }
        if best_size == 0 {
            best = group.p
            best_size = group.size
            continue
        }
        let closer_from_above = (group.size >= want_bits) and (group.size < best_size)
        let closer_from_below = (group.size > best_size) and (best_size < want_bits)
        if closer_from_above or closer_from_below {
            best = group.p
            best_size = group.size
        }
    }
    if best_size == 0 {
        return (nil, fmt::errorf("ssh: no suitable DH group found for request min: %d, preferred: %d, max: %d", req.min_bits, req.preferred_bits, req.max_bits))
    }
    return (best, nil)
}
