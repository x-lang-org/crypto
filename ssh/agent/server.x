// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module agent

import crypto.ecdsa
import crypto.ed25519
import crypto.elliptic
import crypto.rsa
import encoding.binary
import errors
import fmt
import io
import log
import math.big
import "golang.org/x/crypto/ssh"

// server wraps an Agent and uses it to implement the agent side of
// the SSH-agent, wire protocol.
struct Server {
    agent: Agent,
}

function (s: &Server).process_request_bytes(req_data: [byte]) -> [byte] {
    let (rep, err) = s.process_request(req_data)
    if err != nil {
        if err != err_locked {
            log::printf("agent %d: %v", req_data[0], err)
        }
        return ([byte]) { AGENT_FAILURE }
    }
    if rep == nil {
        return ([byte]) { AGENT_SUCCESS }
    }
    return ssh::marshal(rep)
}

function marshal_key(k: &Key) -> [byte] {
    let mutable record: struct { export blob: [byte] `json:"Blob" xml:"Blob,xdefault"`, export comment: string `json:"Comment" xml:"Comment,xdefault"` } = struct { export blob: [byte] `json:"Blob" xml:"Blob,xdefault"`, export comment: string `json:"Comment" xml:"Comment,xdefault"` } {}
    record.blob = k.marshal()
    record.comment = k.comment
    return ssh::marshal(&record)
}

// See [PROTOCOL.agent], section 2.5.1.
const AGENT_V1_IDENTITIES_ANSWER = 2

struct AgentV1IdentityMsg {
    export numkeys: uint32 `sshtype:"2" json:"Numkeys" xml:"Numkeys,xdefault"`,
}

struct AgentRemoveIdentityMsg {
    export key_blob: [byte] `sshtype:"18" json:"KeyBlob" xml:"KeyBlob,xdefault"`,
}

struct AgentLockMsg {
    export passphrase: [byte] `sshtype:"22" json:"Passphrase" xml:"Passphrase,xdefault"`,
}

struct AgentUnlockMsg {
    export passphrase: [byte] `sshtype:"23" json:"Passphrase" xml:"Passphrase,xdefault"`,
}

function (s: &Server).process_request(data: [byte]) -> (any, Error) {
    when data[0] is {
        AGENT_REQUEST_V1_IDENTITIES => {
            return (&AgentV1IdentityMsg { numkeys: 0 }, nil)
        }
        AGENT_REMOVE_ALL_V1_IDENTITIES => {
            return (nil, nil)
        }
        AGENT_REMOVE_IDENTITY => {
            let req: AgentRemoveIdentityMsg = AgentRemoveIdentityMsg {}
            {
                let mutable err = ssh::unmarshal(data, &req)
                if err != nil {
                    return (nil, err)
                }
            }
            let wk: WireKey = WireKey {}
            {
                let mutable err_1 = ssh::unmarshal(req.key_blob, &wk)
                if err_1 != nil {
                    return (nil, err_1)
                }
            }
            return (nil, s.agent.remove(&Key { format: wk.format, blob: req.key_blob }))
        }
        AGENT_REMOVE_ALL_IDENTITIES => {
            return (nil, s.agent.remove_all())
        }
        AGENT_LOCK => {
            let req_1: AgentLockMsg = AgentLockMsg {}
            {
                let mutable err_2 = ssh::unmarshal(data, &req_1)
                if err_2 != nil {
                    return (nil, err_2)
                }
            }
            return (nil, s.agent.lock(req_1.passphrase))
        }
        AGENT_UNLOCK => {
            let req_2: AgentUnlockMsg = AgentUnlockMsg {}
            {
                let mutable err_3 = ssh::unmarshal(data, &req_2)
                if err_3 != nil {
                    return (nil, err_3)
                }
            }
            return (nil, s.agent.unlock(req_2.passphrase))
        }
        AGENT_SIGN_REQUEST => {
            let req_3: SignRequestAgentMsg = SignRequestAgentMsg {}
            {
                let mutable err_4 = ssh::unmarshal(data, &req_3)
                if err_4 != nil {
                    return (nil, err_4)
                }
            }
            let wk_1: WireKey = WireKey {}
            {
                let mutable err_5 = ssh::unmarshal(req_3.key_blob, &wk_1)
                if err_5 != nil {
                    return (nil, err_5)
                }
            }
            let k = &Key { format: wk_1.format, blob: req_3.key_blob }
            let mutable sig: &ssh::Signature = nil
            let mutable err_6: Error = nil
            {
                let (extended_agent, ok) = try_as<ExtendedAgent>(s.agent)
                if ok {
                    (sig, err_6) = extended_agent.sign_with_flags(k, req_3.data, (req_3.flags as SignatureFlags))
                } else {
                    (sig, err_6) = s.agent.sign(k, req_3.data)
                }
            }
            if err_6 != nil {
                return (nil, err_6)
            }
            return (&SignResponseAgentMsg { sig_blob: ssh::marshal(sig) }, nil)
        }
        AGENT_REQUEST_IDENTITIES => {
            let (keys, mutable err_7) = s.agent.list()
            if err_7 != nil {
                return (nil, err_7)
            }
            let mutable rep = IdentitiesAnswerAgentMsg { num_keys: (keys.length() as uint32) }
            for k_1 in keys {
                rep.keys = rep.keys.extend(marshal_key(k_1))
            }
            return (rep, nil)
        }
        AGENT_ADD_ID_CONSTRAINED | AGENT_ADD_IDENTITY => {
            return (nil, s.insert_identity(data))
        }
        AGENT_EXTENSION => {
            let mutable response_stub: struct { export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"` } = struct { export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"` } {}
            {
                let (extended_agent_1, ok_1) = try_as<ExtendedAgent>(s.agent)
                if not ok_1 {
                    response_stub.rest = ([byte]) { AGENT_FAILURE }
                } else {
                    let req_4: ExtensionAgentMsg = ExtensionAgentMsg {}
                    {
                        let mutable err_8 = ssh::unmarshal(data, &req_4)
                        if err_8 != nil {
                            return (nil, err_8)
                        }
                    }
                    let (res, mutable err_9) = extended_agent_1.extension(req_4.extension_type, req_4.contents)
                    if err_9 != nil {
                        if err_9 == err_extension_unsupported {
                            response_stub.rest = ([byte]) { AGENT_FAILURE }
                        } else {
                            response_stub.rest = ([byte]) { AGENT_EXTENSION_FAILURE }
                        }
                    } else {
                        if res.length() == 0 {
                            return (nil, nil)
                        }
                        response_stub.rest = res
                    }
                }
            }
            return (response_stub, nil)
        }
    }
    return (nil, fmt::errorf("unknown opcode %d", data[0]))
}

function parse_constraints(mutable constraints: [byte]) -> (uint32, boolean, [ConstraintExtension], Error) {
    let mutable lifetime_secs: uint32 = 0
    _ = lifetime_secs
    let mutable confirm_before_use: boolean = false
    _ = confirm_before_use
    let mutable extensions: [ConstraintExtension] = nil
    _ = extensions
    let mutable err: Error = nil
    _ = err
    while constraints.length() != 0 {
        when constraints[0] is {
            AGENT_CONSTRAIN_LIFETIME => {
                if constraints.length() < 5 {
                    return (0, false, nil, io::err_unexpected_eof)
                }
                lifetime_secs = binary::big_endian.uint32(constraints[1..<5])
                constraints = constraints[5..]
            }
            AGENT_CONSTRAIN_CONFIRM => {
                confirm_before_use = true
                constraints = constraints[1..]
            }
            AGENT_CONSTRAIN_EXTENSION | AGENT_CONSTRAIN_EXTENSION_V00 => {
                let msg: ConstrainExtensionAgentMsg = ConstrainExtensionAgentMsg {}
                {
                    err = ssh::unmarshal(constraints, &msg)
                    if err != nil {
                        return (0, false, nil, err)
                    }
                }
                extensions = extensions.appending(ConstraintExtension { extension_name: msg.extension_name, extension_details: msg.extension_details })
                constraints = msg.rest
            }
            _ => {
                return (0, false, nil, fmt::errorf("unknown constraint type: %d", constraints[0]))
            }
        }
    }
    return (lifetime_secs, confirm_before_use, extensions, err)
}

function set_constraints(mutable key: &AddedKey, constraint_bytes: [byte]) -> Error {
    let (lifetime_secs, confirm_before_use, constraint_extensions, err) = parse_constraints(constraint_bytes)
    if err != nil {
        return err
    }
    key.lifetime_secs = lifetime_secs
    key.confirm_before_use = confirm_before_use
    key.constraint_extensions = constraint_extensions
    return nil
}

// checkRSAKeyParams enforces the same bounds as parseRSA in the ssh
// package, and additionally caps the prime factors. Without this,
// the rsa.PrivateKey built from an Add request would call Precompute()
// on arbitrary inputs; the CRT coefficient recomputation is cubic in
// |p| and can consume excessive CPU on oversized keys.
function check_rsa_key_params(n: &big::Int, e: &big::Int, p: &big::Int, q: &big::Int) -> Error {
    if n.bit_len() > 16384 {
        return errors::new("agent: RSA modulus too large")
    }
    if (p.bit_len() > 8192) or (q.bit_len() > 8192) {
        return errors::new("agent: RSA prime too large")
    }
    if e.bit_len() > 24 {
        return errors::new("agent: RSA public exponent too large")
    }
    let e_1 = e.int64()
    if (e_1 < 3) or ((e_1 & 1) == 0) {
        return errors::new("agent: incorrect RSA public exponent")
    }
    return nil
}

function parse_rsa_key(req: [byte]) -> (&AddedKey, Error) {
    let k: RsaKeyMsg = RsaKeyMsg {}
    {
        let err = ssh::unmarshal(req, &k)
        if err != nil {
            return (nil, err)
        }
    }
    {
        let err_1 = check_rsa_key_params(k.n, k.e, k.p, k.q)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    let priv = &rsa::PrivateKey { public_key: rsa::PublicKey { e: (k.e.int64() as integer), n: k.n }, d: k.d, primes: ([&big::Int]) { k.p, k.q } }
    priv.precompute()
    let added_key = &AddedKey { private_key: priv, comment: k.comments }
    {
        let err_2 = set_constraints(added_key, k.constraints)
        if err_2 != nil {
            return (nil, err_2)
        }
    }
    return (added_key, nil)
}

function parse_ed25519_key(req: [byte]) -> (&AddedKey, Error) {
    let k: Ed25519KeyMsg = Ed25519KeyMsg {}
    {
        let err = ssh::unmarshal(req, &k)
        if err != nil {
            return (nil, err)
        }
    }
    if k.priv.length() != ed25519::PRIVATE_KEY_SIZE {
        return (nil, fmt::errorf("agent: bad ED25519 key size: %d", k.priv.length()))
    }
    let priv = (k.priv as ed25519::PrivateKey)
    let added_key = &AddedKey { private_key: &priv, comment: k.comments }
    {
        let err_1 = set_constraints(added_key, k.constraints)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    return (added_key, nil)
}

function unmarshal_ecdsa(curve_name: string, key_bytes: [byte], priv_scalar: &big::Int) -> (&ecdsa::PrivateKey, Error) {
    let mutable priv: &ecdsa::PrivateKey = nil
    _ = priv
    priv = &ecdsa::PrivateKey { d: priv_scalar }
    when curve_name is {
        "nistp256" => {
            priv.public_key.curve = elliptic::p256()
        }
        "nistp384" => {
            priv.public_key.curve = elliptic::p384()
        }
        "nistp521" => {
            priv.public_key.curve = elliptic::p521()
        }
        _ => {
            return (nil, fmt::errorf("agent: unknown curve %q", curve_name))
        }
    }
    (priv.public_key.x, priv.public_key.y) = elliptic::unmarshal(priv.public_key.curve, key_bytes)
    if (priv.public_key.x == nil) or (priv.public_key.y == nil) {
        return (nil, errors::new("agent: point not on curve"))
    }
    return (priv, nil)
}

function parse_ed25519_cert(req: [byte]) -> (&AddedKey, Error) {
    let k: Ed25519CertMsg = Ed25519CertMsg {}
    {
        let err = ssh::unmarshal(req, &k)
        if err != nil {
            return (nil, err)
        }
    }
    let (pub_key, err_1) = ssh::parse_public_key(k.cert_bytes)
    if err_1 != nil {
        return (nil, err_1)
    }
    if k.priv.length() != ed25519::PRIVATE_KEY_SIZE {
        return (nil, fmt::errorf("agent: bad ED25519 key size: %d", k.priv.length()))
    }
    let priv = (k.priv as ed25519::PrivateKey)
    let (cert, ok) = try_as<&ssh::Certificate>(pub_key)
    if not ok {
        return (nil, errors::new("agent: bad ED25519 certificate"))
    }
    let added_key = &AddedKey { private_key: &priv, certificate: cert, comment: k.comments }
    {
        let err_2 = set_constraints(added_key, k.constraints)
        if err_2 != nil {
            return (nil, err_2)
        }
    }
    return (added_key, nil)
}

function parse_ecdsa_key(req: [byte]) -> (&AddedKey, Error) {
    let k: EcdsaKeyMsg = EcdsaKeyMsg {}
    {
        let err = ssh::unmarshal(req, &k)
        if err != nil {
            return (nil, err)
        }
    }
    let (priv, err_1) = unmarshal_ecdsa(k.curve, k.key_bytes, k.d)
    if err_1 != nil {
        return (nil, err_1)
    }
    let added_key = &AddedKey { private_key: priv, comment: k.comments }
    {
        let err_2 = set_constraints(added_key, k.constraints)
        if err_2 != nil {
            return (nil, err_2)
        }
    }
    return (added_key, nil)
}

function parse_rsa_cert(req: [byte]) -> (&AddedKey, Error) {
    let k: RsaCertMsg = RsaCertMsg {}
    {
        let err = ssh::unmarshal(req, &k)
        if err != nil {
            return (nil, err)
        }
    }
    let (pub_key, err_1) = ssh::parse_public_key(k.cert_bytes)
    if err_1 != nil {
        return (nil, err_1)
    }
    let (cert, ok) = try_as<&ssh::Certificate>(pub_key)
    if not ok {
        return (nil, errors::new("agent: bad RSA certificate"))
    }
    let rsa_pub: struct { export name: string `json:"Name" xml:"Name,xdefault"`, export e: &big::Int `json:"E" xml:"E,xdefault"`, export n: &big::Int `json:"N" xml:"N,xdefault"` } = struct { export name: string `json:"Name" xml:"Name,xdefault"`, export e: &big::Int `json:"E" xml:"E,xdefault"`, export n: &big::Int `json:"N" xml:"N,xdefault"` } {}
    {
        let err_2 = ssh::unmarshal(cert.key.marshal(), &rsa_pub)
        if err_2 != nil {
            return (nil, fmt::errorf("agent: Unmarshal failed to parse public key: %v", err_2))
        }
    }
    {
        let err_3 = check_rsa_key_params(rsa_pub.n, rsa_pub.e, k.p, k.q)
        if err_3 != nil {
            return (nil, err_3)
        }
    }
    let priv = rsa::PrivateKey { public_key: rsa::PublicKey { e: (rsa_pub.e.int64() as integer), n: rsa_pub.n }, d: k.d, primes: ([&big::Int]) { k.q, k.p } }
    priv.precompute()
    let added_key = &AddedKey { private_key: &priv, certificate: cert, comment: k.comments }
    {
        let err_4 = set_constraints(added_key, k.constraints)
        if err_4 != nil {
            return (nil, err_4)
        }
    }
    return (added_key, nil)
}

function parse_ecdsa_cert(req: [byte]) -> (&AddedKey, Error) {
    let k: EcdsaCertMsg = EcdsaCertMsg {}
    {
        let mutable err = ssh::unmarshal(req, &k)
        if err != nil {
            return (nil, err)
        }
    }
    let (pub_key, mutable err_1) = ssh::parse_public_key(k.cert_bytes)
    if err_1 != nil {
        return (nil, err_1)
    }
    let (cert, ok) = try_as<&ssh::Certificate>(pub_key)
    if not ok {
        return (nil, errors::new("agent: bad ECDSA certificate"))
    }
    let ecdsa_pub: struct { export name: string `json:"Name" xml:"Name,xdefault"`, export id: string `json:"ID" xml:"ID,xdefault"`, export key: [byte] `json:"Key" xml:"Key,xdefault"` } = struct { export name: string `json:"Name" xml:"Name,xdefault"`, export id: string `json:"ID" xml:"ID,xdefault"`, export key: [byte] `json:"Key" xml:"Key,xdefault"` } {}
    {
        let mutable err_2 = ssh::unmarshal(cert.key.marshal(), &ecdsa_pub)
        if err_2 != nil {
            return (nil, err_2)
        }
    }
    let (priv, _tmp) = unmarshal_ecdsa(ecdsa_pub.id, ecdsa_pub.key, k.d)
    err_1 = _tmp
    if err_1 != nil {
        return (nil, err_1)
    }
    let added_key = &AddedKey { private_key: priv, certificate: cert, comment: k.comments }
    {
        let mutable err_3 = set_constraints(added_key, k.constraints)
        if err_3 != nil {
            return (nil, err_3)
        }
    }
    return (added_key, nil)
}

function (s: &Server).insert_identity(req: [byte]) -> Error {
    let record: struct { export type: string `sshtype:"17|25" json:"Type" xml:"Type,xdefault"`, export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"` } = struct { export type: string `sshtype:"17|25" json:"Type" xml:"Type,xdefault"`, export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"` } {}
    {
        let mutable err = ssh::unmarshal(req, &record)
        if err != nil {
            return err
        }
    }
    let mutable added_key: &AddedKey = nil
    let mutable err_1: Error = nil
    when record.type is {
        ssh::KEY_ALGO_RSA => {
            (added_key, err_1) = parse_rsa_key(req)
        }
        ssh::KEY_ALGO_ECDSA256 | ssh::KEY_ALGO_ECDSA384 | ssh::KEY_ALGO_ECDSA521 => {
            (added_key, err_1) = parse_ecdsa_key(req)
        }
        ssh::KEY_ALGO_ED25519 => {
            (added_key, err_1) = parse_ed25519_key(req)
        }
        ssh::KEY_ALGO_MLDSA44_ED25519 => {
            (added_key, err_1) = parse_composite_key(req)
        }
        ssh::CERT_ALGO_RS_AV01 => {
            (added_key, err_1) = parse_rsa_cert(req)
        }
        ssh::CERT_ALGO_ECDSA256V01 | ssh::CERT_ALGO_ECDSA384V01 | ssh::CERT_ALGO_ECDSA521V01 => {
            (added_key, err_1) = parse_ecdsa_cert(req)
        }
        ssh::CERT_ALGO_ED25519V01 => {
            (added_key, err_1) = parse_ed25519_cert(req)
        }
        ssh::CERT_ALGO_MLDSA44_ED25519 => {
            (added_key, err_1) = parse_composite_cert(req)
        }
        _ => {
            return fmt::errorf("agent: not implemented: %q", record.type)
        }
    }
    if err_1 != nil {
        return err_1
    }
    return s.agent.add(*added_key)
}

// ServeAgent serves the agent protocol on the given connection. It
// returns when an I/O error occurs.
export function serve_agent(agent: Agent, c: io::ReadWriter) -> Error {
    let s = &Server { agent: agent }
    let length: [byte; 4] = ([byte; 4])::zero()
    loop {
        {
            let (_, err) = io::read_full(c, length[..])
            if err != nil {
                return err
            }
        }
        let l = binary::big_endian.uint32(length[..])
        if l == 0 {
            return fmt::errorf("agent: request size is 0")
        }
        if l > MAX_AGENT_RESPONSE_BYTES {
            return fmt::errorf("agent: request too large: %d", l)
        }
        let req = ([byte])::with_length(l)
        {
            let (_, err_1) = io::read_full(c, req)
            if err_1 != nil {
                return err_1
            }
        }
        let rep_data = s.process_request_bytes(req)
        if rep_data.length() > MAX_AGENT_RESPONSE_BYTES {
            return fmt::errorf("agent: reply too large: %d bytes", rep_data.length())
        }
        binary::big_endian.put_uint32(length[..], (rep_data.length() as uint32))
        {
            let (_, err_2) = c.write(length[..])
            if err_2 != nil {
                return err_2
            }
        }
        {
            let (_, err_3) = c.write(rep_data)
            if err_3 != nil {
                return err_3
            }
        }
    }
}
