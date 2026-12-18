// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package agent implements the ssh-agent protocol ([RFC 9987]), and provides both
// a client and a server. The client can talk to a standard ssh-agent
// that uses UNIX sockets, and one could implement an alternative
// ssh-agent process using the sample server.
//
// # Security Considerations
//
// The agent protocol has no transport security, authentication,
// or operation-level access control. Any client which can reach a
// connection served by [ServeAgent] can access any methods of the [Agent],
// including adding or removing keys or signing arbitrary data.
//
// [ServeAgent] and [NewKeyring] do not disclose private key material to clients.
//
// Denial of service attacks are not in the threat model of this package.
// A crash or excessive resource consumption in the ssh-agent client or server
// caused by a malicious or misbehaving peer may be a bug, but is not considered
// a security bug.
//
// [RFC 9987]: https://www.rfc-editor.org/info/rfc9987/

module agent

import bytes
import crypto.ecdsa
import crypto.ed25519
import crypto.elliptic
import crypto.rsa
import encoding.base64
import encoding.binary
import errors
import fmt
import io
import math.big
import sync
import sync.atomic
import "golang.org/x/crypto/ssh"

// SignatureFlags represent additional flags that can be passed to the signature
// requests an defined in [PROTOCOL.agent] section 4.5.1.
export type SignatureFlags = uint32

// SignatureFlag values as defined in [PROTOCOL.agent] section 5.3.
export const SIGNATURE_FLAG_RESERVED: SignatureFlags = 1 << 0
export const SIGNATURE_FLAG_RSA_SHA256: SignatureFlags = 1 << 1
export const SIGNATURE_FLAG_RSA_SHA512: SignatureFlags = 1 << 2

// Agent represents the capabilities of an ssh-agent.
export interface Agent {
    function list() -> ([&Key], Error)
    function sign(key: ssh::PublicKey, data: [byte]) -> (&ssh::Signature, Error)
    function add(key: AddedKey) -> Error
    function remove(key: ssh::PublicKey) -> Error
    function remove_all() -> Error
    function lock(passphrase: [byte]) -> Error
    function unlock(passphrase: [byte]) -> Error
    function signers() -> ([ssh::Signer], Error)
}

export interface ExtendedAgent extends Agent {
    function sign_with_flags(key: ssh::PublicKey, data: [byte], flags: SignatureFlags) -> (&ssh::Signature, Error)
    function extension(extension_type: string, contents: [byte]) -> ([byte], Error)
}

// ConstraintExtension describes an optional constraint defined by users.
export struct ConstraintExtension {
    export extension_name: string `json:"ExtensionName" xml:"ExtensionName,xdefault"`,
    export extension_details: [byte] `json:"ExtensionDetails" xml:"ExtensionDetails,xdefault"`,
}

// AddedKey describes an SSH key to be added to an Agent.
export struct AddedKey {
    export private_key: any `json:"PrivateKey" xml:"PrivateKey,xdefault"`,
    export certificate: &ssh::Certificate `json:"Certificate" xml:"Certificate,xdefault"`,
    export comment: string `json:"Comment" xml:"Comment,xdefault"`,
    export lifetime_secs: uint32 `json:"LifetimeSecs" xml:"LifetimeSecs,xdefault"`,
    export confirm_before_use: boolean `json:"ConfirmBeforeUse" xml:"ConfirmBeforeUse,xdefault"`,
    export constraint_extensions: [ConstraintExtension] `json:"ConstraintExtensions" xml:"ConstraintExtensions,xdefault"`,
}

// See [PROTOCOL.agent], section 3.
const AGENT_REQUEST_V1_IDENTITIES = 1
const AGENT_REMOVE_ALL_V1_IDENTITIES = 9
// 3.2 Requests from client to agent for protocol 2 key operations
const AGENT_ADD_IDENTITY = 17
const AGENT_REMOVE_IDENTITY = 18
const AGENT_REMOVE_ALL_IDENTITIES = 19
const AGENT_ADD_ID_CONSTRAINED = 25
// 3.3 Key-type independent requests from client to agent
const AGENT_ADD_SMARTCARD_KEY = 20
const AGENT_REMOVE_SMARTCARD_KEY = 21
const AGENT_LOCK = 22
const AGENT_UNLOCK = 23
const AGENT_ADD_SMARTCARD_KEY_CONSTRAINED = 26
// 3.7 Key constraint identifiers
const AGENT_CONSTRAIN_LIFETIME = 1
const AGENT_CONSTRAIN_CONFIRM = 2
// Constraint extension identifier up to version 2 of the protocol. A
// backward incompatible change will be required if we want to add support
// for SSH_AGENT_CONSTRAIN_MAXSIGN which uses the same ID.
const AGENT_CONSTRAIN_EXTENSION_V00 = 3
// Constraint extension identifier in version 3 and later of the protocol.
const AGENT_CONSTRAIN_EXTENSION = 255

// maxAgentResponseBytes is the maximum agent reply size that is accepted. This
// is a sanity check, not a limit in the spec.
const MAX_AGENT_RESPONSE_BYTES = 16 << 20

// 3.4 Generic replies from agent to client
const AGENT_FAILURE = 5

struct FailureAgentMsg {
}

const AGENT_SUCCESS = 6

struct SuccessAgentMsg {
}

// See [PROTOCOL.agent], section 2.5.2.
const AGENT_REQUEST_IDENTITIES = 11

struct RequestIdentitiesAgentMsg {
}

// See [PROTOCOL.agent], section 2.5.2.
const AGENT_IDENTITIES_ANSWER = 12

struct IdentitiesAnswerAgentMsg {
    export num_keys: uint32 `sshtype:"12" json:"NumKeys" xml:"NumKeys,xdefault"`,
    export keys: [byte] `ssh:"rest" json:"Keys" xml:"Keys,xdefault"`,
}

// See [PROTOCOL.agent], section 2.6.2.
const AGENT_SIGN_REQUEST = 13

struct SignRequestAgentMsg {
    export key_blob: [byte] `sshtype:"13" json:"KeyBlob" xml:"KeyBlob,xdefault"`,
    export data: [byte] `json:"Data" xml:"Data,xdefault"`,
    export flags: uint32 `json:"Flags" xml:"Flags,xdefault"`,
}

// 3.6 Replies from agent to client for protocol 2 key operations
const AGENT_SIGN_RESPONSE = 14

struct SignResponseAgentMsg {
    export sig_blob: [byte] `sshtype:"14" json:"SigBlob" xml:"SigBlob,xdefault"`,
}

struct PublicKey {
    export format: string `json:"Format" xml:"Format,xdefault"`,
    export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"`,
}

// 3.7 Key constraint identifiers
struct ConstrainLifetimeAgentMsg {
    export lifetime_secs: uint32 `sshtype:"1" json:"LifetimeSecs" xml:"LifetimeSecs,xdefault"`,
}

struct ConstrainExtensionAgentMsg {
    export extension_name: string `sshtype:"255|3" json:"ExtensionName" xml:"ExtensionName,xdefault"`,
    export extension_details: [byte] `json:"ExtensionDetails" xml:"ExtensionDetails,xdefault"`,
    export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"`,
}

// See [PROTOCOL.agent], section 4.7
const AGENT_EXTENSION = 27

const AGENT_EXTENSION_FAILURE = 28

// ErrExtensionUnsupported indicates that an extension defined in
// [PROTOCOL.agent] section 4.7 is unsupported by the agent. Specifically this
// error indicates that the agent returned a standard SSH_AGENT_FAILURE message
// as the result of a SSH_AGENTC_EXTENSION request. Note that the protocol
// specification (and therefore this error) does not distinguish between a
// specific extension being unsupported and extensions being unsupported entirely.
export let err_extension_unsupported = errors::new("agent: extension unsupported")

struct ExtensionAgentMsg {
    export extension_type: string `sshtype:"27" json:"ExtensionType" xml:"ExtensionType,xdefault"`,
    export contents: [byte] `ssh:"rest" json:"Contents" xml:"Contents,xdefault"`,
}

// Key represents a protocol 2 public key as defined in
// [PROTOCOL.agent], section 2.5.2.
export struct Key {
    export format: string `json:"Format" xml:"Format,xdefault"`,
    export blob: [byte] `json:"Blob" xml:"Blob,xdefault"`,
    export comment: string `json:"Comment" xml:"Comment,xdefault"`,
}

function client_err(err: Error) -> Error {
    return fmt::errorf("agent: client error: %v", err)
}

// String returns the storage form of an agent key with the format, base64
// encoded serialized key, and the comment if it is not empty.
export function (k: &Key).string() -> string {
    let mutable s = (k.format as string) + " " + base64::std_encoding.encode_to_string(k.blob)
    if k.comment != "" {
        s += " " + k.comment
    }
    return s
}

// Type returns the public key type.
export function (k: &Key).type() -> string {
    return k.format
}

// Marshal returns key blob to satisfy the ssh.PublicKey interface.
export function (k: &Key).marshal() -> [byte] {
    return k.blob
}

// Verify satisfies the ssh.PublicKey interface.
export function (k: &Key).verify(data: [byte], sig: &ssh::Signature) -> Error {
    let (pub_key, err) = ssh::parse_public_key(k.blob)
    if err != nil {
        return fmt::errorf("agent: bad public key: %v", err)
    }
    return pub_key.verify(data, sig)
}

struct WireKey {
    export format: string `json:"Format" xml:"Format,xdefault"`,
    export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"`,
}

function parse_key(in: [byte]) -> (&Key, [byte], Error) {
    let record: struct { export blob: [byte] `json:"Blob" xml:"Blob,xdefault"`, export comment: string `json:"Comment" xml:"Comment,xdefault"`, export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"` } = struct { export blob: [byte] `json:"Blob" xml:"Blob,xdefault"`, export comment: string `json:"Comment" xml:"Comment,xdefault"`, export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"` } {}
    {
        let err_1 = ssh::unmarshal(in, &record)
        if err_1 != nil {
            return (nil, nil, err_1)
        }
    }
    let wk: WireKey = WireKey {}
    {
        let err_2 = ssh::unmarshal(record.blob, &wk)
        if err_2 != nil {
            return (nil, nil, err_2)
        }
    }
    return (&Key { format: wk.format, blob: record.blob, comment: record.comment }, record.rest, nil)
}

// pipelineMaxInFlight is the maximum number of outstanding requests the
// client will pipeline to the agent before applying backpressure.
const PIPELINE_MAX_IN_FLIGHT = 32

// client is a client for an ssh-agent process.
//
// Exactly one of pipeline / (mu, conn) is set, chosen by NewClient
// based on whether the underlying transport implements io.Closer.
struct Client {
    pipeline: &Pipeline,
    mu: sync::Mutex,
    conn: io::ReadWriter,
}

// NewClient returns an Agent that talks to an ssh-agent process over
// the given connection.
//
// If rw also implements io.Closer (like *net.UnixConn and ssh.Channel
// do), the returned client pipelines concurrent requests over the
// connection: callers can issue Sign and other operations from
// multiple goroutines and they will be written to the agent as soon
// as the wire is available, rather than waiting for the previous
// responses. The ssh-agent protocol still requires responses to be
// returned in request order, so a slow request delays subsequent
// responses on the same connection (head-of-line blocking).
//
// Pipelining requires io.Closer because, on a Write error, the
// background reader goroutine must be unblocked by closing the
// underlying connection. When rw does not implement io.Closer
// this is not possible, so NewClient falls back to fully
// serializing each request: a single in-flight call at a time.
export function new_client(rw: io::ReadWriter) -> ExtendedAgent {
    {
        let (rwc, ok) = try_as<io::ReadWriteCloser>(rw)
        if ok {
            return &Client { pipeline: new_pipeline(rwc) }
        }
    }
    return &Client { conn: rw }
}

// call sends an RPC to the agent. On success, the reply is
// unmarshaled into reply and replyType is set to the first byte of
// the reply, which contains the type of the message.
function (c: &Client).call(req: [byte]) -> (any, Error) {
    let mutable reply: any = nil
    _ = reply
    let mutable err: Error = nil
    _ = err
    let (buf, _tmp) = c.call_raw(req)
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    (reply, err) = unmarshal(buf)
    if err != nil {
        return (nil, client_err(err))
    }
    return (reply, nil)
}

// callRaw sends an RPC to the agent. On success, the raw
// bytes of the response are returned; no unmarshalling is
// performed on the response.
function (c: &Client).call_raw(req: [byte]) -> ([byte], Error) {
    if c.pipeline != nil {
        return c.pipeline.call(req)
    }
    return c.serial_call(req)
}

// serialCall implements the fully-serialized request/response path
// used when the transport is not an io.Closer. It writes req under mu
// and reads the matching response before returning.
function (c: &Client).serial_call(req: [byte]) -> ([byte], Error) {
    let mutable reply: [byte] = nil
    let mutable err: Error = nil
    function() {
        c.mu.lock()
        defer c.mu.unlock()
        let msg = ([byte])::with_length(4 + req.length())
        binary::big_endian.put_uint32(msg, (req.length() as uint32))
        msg[4..].copy_from(req)
        {
            (_, err) = c.conn.write(msg)
            if err != nil {
                (reply, err) = (nil, client_err(err))
                return
            }
        }
        let resp_size_buf: [byte; 4] = ([byte; 4])::zero()
        {
            (_, err) = io::read_full(c.conn, resp_size_buf[..])
            if err != nil {
                (reply, err) = (nil, client_err(err))
                return
            }
        }
        let resp_size = binary::big_endian.uint32(resp_size_buf[..])
        if resp_size > MAX_AGENT_RESPONSE_BYTES {
            (reply, err) = (nil, client_err(errors::new("response too large")))
            return
        }
        let buf = ([byte])::with_length(resp_size)
        {
            (_, err) = io::read_full(c.conn, buf)
            if err != nil {
                (reply, err) = (nil, client_err(err))
                return
            }
        }
        (reply, err) = (buf, nil)
        return
    }()
    return (reply, err)
}

function (c: &Client).simple_call(req: [byte]) -> Error {
    let (resp, err) = c.call(req)
    if err != nil {
        return err
    }
    {
        let (_, ok) = try_as<&SuccessAgentMsg>(resp)
        if ok {
            return nil
        }
    }
    return errors::new("agent: failure")
}

export function (c: &Client).remove_all() -> Error {
    return c.simple_call(([byte]) { AGENT_REMOVE_ALL_IDENTITIES })
}

export function (c: &Client).remove(key: ssh::PublicKey) -> Error {
    let req = ssh::marshal(&AgentRemoveIdentityMsg { key_blob: key.marshal() })
    return c.simple_call(req)
}

export function (c: &Client).lock(passphrase: [byte]) -> Error {
    let req = ssh::marshal(&AgentLockMsg { passphrase: passphrase })
    return c.simple_call(req)
}

export function (c: &Client).unlock(passphrase: [byte]) -> Error {
    let req = ssh::marshal(&AgentUnlockMsg { passphrase: passphrase })
    return c.simple_call(req)
}

// List returns the identities known to the agent.
export function (c: &Client).list() -> ([&Key], Error) {
    let req = ([byte]) { AGENT_REQUEST_IDENTITIES }
    let (msg, mutable err) = c.call(req)
    if err != nil {
        return (nil, err)
    }
    when msg is {
        &IdentitiesAnswerAgentMsg as msg_1 => {
            if msg_1.num_keys > (MAX_AGENT_RESPONSE_BYTES / 8) {
                return (nil, errors::new("agent: too many keys in agent reply"))
            }
            let mutable keys = ([&Key])::with_length(msg_1.num_keys)
            let mutable data = msg_1.keys
            {
                let mutable i = (0 as uint32)
                while i < msg_1.num_keys {
                    let mutable key: &Key = nil
                    let mutable err_1: Error = nil
                    {
                        (key, data, err_1) = parse_key(data)
                        if err_1 != nil {
                            return (nil, err_1)
                        }
                    }
                    keys[i] = key
                    i += 1
                }
            }
            return (keys, nil)
        }
        &FailureAgentMsg => {
            return (nil, errors::new("agent: failed to list keys"))
        }
        _ => {
            let msg_1 = msg
            return (nil, fmt::errorf("agent: failed to list keys, unexpected message type %T", msg_1))
        }
    }
}

// Sign has the agent sign the data using a protocol 2 key as defined
// in [PROTOCOL.agent] section 2.6.2.
export function (c: &Client).sign(key: ssh::PublicKey, data: [byte]) -> (&ssh::Signature, Error) {
    return c.sign_with_flags(key, data, 0)
}

export function (c: &Client).sign_with_flags(key: ssh::PublicKey, data: [byte], flags: SignatureFlags) -> (&ssh::Signature, Error) {
    let req = ssh::marshal(SignRequestAgentMsg { key_blob: key.marshal(), data: data, flags: (flags as uint32) })
    let (msg, err) = c.call(req)
    if err != nil {
        return (nil, err)
    }
    when msg is {
        &SignResponseAgentMsg as msg_1 => {
            let sig: ssh::Signature = ssh::Signature {}
            {
                let err_1 = ssh::unmarshal(msg_1.sig_blob, &sig)
                if err_1 != nil {
                    return (nil, err_1)
                }
            }
            return (&sig, nil)
        }
        &FailureAgentMsg => {
            return (nil, errors::new("agent: failed to sign challenge"))
        }
        _ => {
            let msg_1 = msg
            return (nil, fmt::errorf("agent: failed to sign challenge, unexpected message type %T", msg_1))
        }
    }
}

// unmarshal parses an agent message in packet, returning the parsed
// form and the message type of packet.
function unmarshal(packet: [byte]) -> (any, Error) {
    if packet.length() < 1 {
        return (nil, errors::new("agent: empty packet"))
    }
    let mutable msg: any = nil
    when packet[0] is {
        AGENT_FAILURE => {
            return (&FailureAgentMsg {}, nil)
        }
        AGENT_SUCCESS => {
            return (&SuccessAgentMsg {}, nil)
        }
        AGENT_IDENTITIES_ANSWER => {
            msg = &IdentitiesAnswerAgentMsg {}
        }
        AGENT_SIGN_RESPONSE => {
            msg = &SignResponseAgentMsg {}
        }
        AGENT_V1_IDENTITIES_ANSWER => {
            msg = &AgentV1IdentityMsg {}
        }
        _ => {
            return (nil, fmt::errorf("agent: unknown type tag %d", packet[0]))
        }
    }
    {
        let err = ssh::unmarshal(packet, msg)
        if err != nil {
            return (nil, err)
        }
    }
    return (msg, nil)
}

struct RsaKeyMsg {
    export type: string `sshtype:"17|25" json:"Type" xml:"Type,xdefault"`,
    export n: &big::Int `json:"N" xml:"N,xdefault"`,
    export e: &big::Int `json:"E" xml:"E,xdefault"`,
    export d: &big::Int `json:"D" xml:"D,xdefault"`,
    export iqmp: &big::Int `json:"Iqmp" xml:"Iqmp,xdefault"`,
    export p: &big::Int `json:"P" xml:"P,xdefault"`,
    export q: &big::Int `json:"Q" xml:"Q,xdefault"`,
    export comments: string `json:"Comments" xml:"Comments,xdefault"`,
    export constraints: [byte] `ssh:"rest" json:"Constraints" xml:"Constraints,xdefault"`,
}

struct EcdsaKeyMsg {
    export type: string `sshtype:"17|25" json:"Type" xml:"Type,xdefault"`,
    export curve: string `json:"Curve" xml:"Curve,xdefault"`,
    export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"`,
    export d: &big::Int `json:"D" xml:"D,xdefault"`,
    export comments: string `json:"Comments" xml:"Comments,xdefault"`,
    export constraints: [byte] `ssh:"rest" json:"Constraints" xml:"Constraints,xdefault"`,
}

struct Ed25519KeyMsg {
    export type: string `sshtype:"17|25" json:"Type" xml:"Type,xdefault"`,
    export pub: [byte] `json:"Pub" xml:"Pub,xdefault"`,
    export priv: [byte] `json:"Priv" xml:"Priv,xdefault"`,
    export comments: string `json:"Comments" xml:"Comments,xdefault"`,
    export constraints: [byte] `ssh:"rest" json:"Constraints" xml:"Constraints,xdefault"`,
}

// Insert adds a private key to the agent.
function (c: &Client).insert_key(s: any, comment: string, constraints: [byte]) -> Error {
    let mutable req: [byte] = nil
    when s is {
        &rsa::PrivateKey as k => {
            if k.primes.length() != 2 {
                return fmt::errorf("agent: unsupported RSA key with %d primes", k.primes.length())
            }
            k.precompute()
            req = ssh::marshal(RsaKeyMsg { type: ssh::KEY_ALGO_RSA, n: k.public_key.n, e: big::new_int((k.public_key.e as int64)), d: k.d, iqmp: k.precomputed.qinv, p: k.primes[0], q: k.primes[1], comments: comment, constraints: constraints })
        }
        &ecdsa::PrivateKey as k => {
            let nist_id = fmt::sprintf("nistp%d", k.params().bit_size)
            req = ssh::marshal(EcdsaKeyMsg { type: "ecdsa-sha2-" + nist_id, curve: nist_id, key_bytes: elliptic::marshal(k.public_key.curve, k.public_key.x, k.public_key.y), d: k.d, comments: comment, constraints: constraints })
        }
        ed25519::PrivateKey as k => {
            if k.length() != ed25519::PRIVATE_KEY_SIZE {
                return fmt::errorf("agent: bad ED25519 key size: %d", k.length())
            }
            req = ssh::marshal(Ed25519KeyMsg { type: ssh::KEY_ALGO_ED25519, pub: (k as [byte])[32..], priv: (k as [byte]), comments: comment, constraints: constraints })
        }
        &ed25519::PrivateKey as k => {
            if (*k).length() != ed25519::PRIVATE_KEY_SIZE {
                return fmt::errorf("agent: bad ED25519 key size: %d", (*k).length())
            }
            req = ssh::marshal(Ed25519KeyMsg { type: ssh::KEY_ALGO_ED25519, pub: ((*k) as [byte])[32..], priv: ((*k) as [byte]), comments: comment, constraints: constraints })
        }
        &ssh::CompositePrivateKey as k => {
            let mutable err: Error = nil
            {
                (req, err) = marshal_composite_key(k, comment, constraints)
                if err != nil {
                    return err
                }
            }
        }
        _ => {
            return fmt::errorf("agent: unsupported key type %T", s)
        }
    }
    if constraints.length() != 0 {
        req[0] = AGENT_ADD_ID_CONSTRAINED
    }
    let (resp, mutable err_1) = c.call(req)
    if err_1 != nil {
        return err_1
    }
    {
        let (_, ok) = try_as<&SuccessAgentMsg>(resp)
        if ok {
            return nil
        }
    }
    return errors::new("agent: failure")
}

struct RsaCertMsg {
    export type: string `sshtype:"17|25" json:"Type" xml:"Type,xdefault"`,
    export cert_bytes: [byte] `json:"CertBytes" xml:"CertBytes,xdefault"`,
    export d: &big::Int `json:"D" xml:"D,xdefault"`,
    export iqmp: &big::Int `json:"Iqmp" xml:"Iqmp,xdefault"`,
    export p: &big::Int `json:"P" xml:"P,xdefault"`,
    export q: &big::Int `json:"Q" xml:"Q,xdefault"`,
    export comments: string `json:"Comments" xml:"Comments,xdefault"`,
    export constraints: [byte] `ssh:"rest" json:"Constraints" xml:"Constraints,xdefault"`,
}

struct EcdsaCertMsg {
    export type: string `sshtype:"17|25" json:"Type" xml:"Type,xdefault"`,
    export cert_bytes: [byte] `json:"CertBytes" xml:"CertBytes,xdefault"`,
    export d: &big::Int `json:"D" xml:"D,xdefault"`,
    export comments: string `json:"Comments" xml:"Comments,xdefault"`,
    export constraints: [byte] `ssh:"rest" json:"Constraints" xml:"Constraints,xdefault"`,
}

struct Ed25519CertMsg {
    export type: string `sshtype:"17|25" json:"Type" xml:"Type,xdefault"`,
    export cert_bytes: [byte] `json:"CertBytes" xml:"CertBytes,xdefault"`,
    export pub: [byte] `json:"Pub" xml:"Pub,xdefault"`,
    export priv: [byte] `json:"Priv" xml:"Priv,xdefault"`,
    export comments: string `json:"Comments" xml:"Comments,xdefault"`,
    export constraints: [byte] `ssh:"rest" json:"Constraints" xml:"Constraints,xdefault"`,
}

// Add adds a private key to the agent. If a certificate is given,
// that certificate is added instead as public key.
export function (c: &Client).add(key: AddedKey) -> Error {
    let mutable constraints: [byte] = nil
    {
        let secs = key.lifetime_secs
        if secs != 0 {
            constraints = constraints.extend(ssh::marshal(ConstrainLifetimeAgentMsg { lifetime_secs: secs }))
        }
    }
    if key.confirm_before_use {
        constraints = constraints.appending(AGENT_CONSTRAIN_CONFIRM)
    }
    for ext in key.constraint_extensions {
        constraints = constraints.extend(ssh::marshal(ConstrainExtensionAgentMsg { extension_name: ext.extension_name, extension_details: ext.extension_details }))
    }
    let cert = key.certificate
    if cert == nil {
        return c.insert_key(key.private_key, key.comment, constraints)
    }
    return c.insert_cert(key.private_key, cert, key.comment, constraints)
}

function (c: &Client).insert_cert(s: any, cert: &ssh::Certificate, comment: string, constraints: [byte]) -> Error {
    let mutable req: [byte] = nil
    when s is {
        &rsa::PrivateKey as k => {
            if k.primes.length() != 2 {
                return fmt::errorf("agent: unsupported RSA key with %d primes", k.primes.length())
            }
            k.precompute()
            req = ssh::marshal(RsaCertMsg { type: cert.type(), cert_bytes: cert.marshal(), d: k.d, iqmp: k.precomputed.qinv, p: k.primes[0], q: k.primes[1], comments: comment, constraints: constraints })
        }
        &ecdsa::PrivateKey as k => {
            req = ssh::marshal(EcdsaCertMsg { type: cert.type(), cert_bytes: cert.marshal(), d: k.d, comments: comment, constraints: constraints })
        }
        ed25519::PrivateKey as k => {
            if k.length() != ed25519::PRIVATE_KEY_SIZE {
                return fmt::errorf("agent: bad ED25519 key size: %d", k.length())
            }
            req = ssh::marshal(Ed25519CertMsg { type: cert.type(), cert_bytes: cert.marshal(), pub: (k as [byte])[32..], priv: (k as [byte]), comments: comment, constraints: constraints })
        }
        &ed25519::PrivateKey as k => {
            if (*k).length() != ed25519::PRIVATE_KEY_SIZE {
                return fmt::errorf("agent: bad ED25519 key size: %d", (*k).length())
            }
            req = ssh::marshal(Ed25519CertMsg { type: cert.type(), cert_bytes: cert.marshal(), pub: ((*k) as [byte])[32..], priv: ((*k) as [byte]), comments: comment, constraints: constraints })
        }
        &ssh::CompositePrivateKey as k => {
            let mutable err: Error = nil
            {
                (req, err) = marshal_composite_cert(k, cert, comment, constraints)
                if err != nil {
                    return err
                }
            }
        }
        _ => {
            return fmt::errorf("agent: unsupported key type %T", s)
        }
    }
    if constraints.length() != 0 {
        req[0] = AGENT_ADD_ID_CONSTRAINED
    }
    let (signer, mutable err_1) = ssh::new_signer_from_key(s)
    if err_1 != nil {
        return err_1
    }
    if not bytes::equal(cert.key.marshal(), signer.public_key().marshal()) {
        return errors::new("agent: signer and cert have different public key")
    }
    let (resp, _tmp) = c.call(req)
    err_1 = _tmp
    if err_1 != nil {
        return err_1
    }
    {
        let (_, ok) = try_as<&SuccessAgentMsg>(resp)
        if ok {
            return nil
        }
    }
    return errors::new("agent: failure")
}

// Signers provides a callback for client authentication.
export function (c: &Client).signers() -> ([ssh::Signer], Error) {
    let (keys, err) = c.list()
    if err != nil {
        return (nil, err)
    }
    let mutable result: [ssh::Signer] = nil
    for k in keys {
        result = result.appending(&AgentKeyringSigner { agent: c, pub: k })
    }
    return (result, nil)
}

struct AgentKeyringSigner {
    agent: &Client,
    pub: ssh::PublicKey,
}

export function (s: &AgentKeyringSigner).public_key() -> ssh::PublicKey {
    return s.pub
}

export function (s: &AgentKeyringSigner).sign(rand: io::Reader, data: [byte]) -> (&ssh::Signature, Error) {
    return s.agent.sign(s.pub, data)
}

export function (s: &AgentKeyringSigner).sign_with_algorithm(rand: io::Reader, data: [byte], algorithm: string) -> (&ssh::Signature, Error) {
    if (algorithm == "") or (algorithm == underlying_algo(s.pub.type())) {
        return s.sign(rand, data)
    }
    let mutable flags: SignatureFlags = 0
    when algorithm is {
        ssh::KEY_ALGO_RSASHA256 => {
            flags = SIGNATURE_FLAG_RSA_SHA256
        }
        ssh::KEY_ALGO_RSASHA512 => {
            flags = SIGNATURE_FLAG_RSA_SHA512
        }
        _ => {
            return (nil, fmt::errorf("agent: unsupported algorithm %q", algorithm))
        }
    }
    return s.agent.sign_with_flags(s.pub, data, flags)
}

let _: ssh::AlgorithmSigner = &AgentKeyringSigner {}

// certKeyAlgoNames is a mapping from known certificate algorithm names to the
// corresponding public key signature algorithm.
//
// This map must be kept in sync with the one in certs.go.
let cert_key_algo_names = ({string: string}) { ssh::CERT_ALGO_RS_AV01: ssh::KEY_ALGO_RSA, ssh::CERT_ALGO_RSASHA256V01: ssh::KEY_ALGO_RSASHA256, ssh::CERT_ALGO_RSASHA512V01: ssh::KEY_ALGO_RSASHA512, ssh::CERT_ALGO_ECDSA256V01: ssh::KEY_ALGO_ECDSA256, ssh::CERT_ALGO_ECDSA384V01: ssh::KEY_ALGO_ECDSA384, ssh::CERT_ALGO_ECDSA521V01: ssh::KEY_ALGO_ECDSA521, ssh::CERT_ALGO_SKECDSA256V01: ssh::KEY_ALGO_SKECDSA256, ssh::CERT_ALGO_ED25519V01: ssh::KEY_ALGO_ED25519, ssh::CERT_ALGO_SKED25519V01: ssh::KEY_ALGO_SKED25519, ssh::CERT_ALGO_MLDSA44V01_GO: ssh::KEY_ALGO_MLDSA44, ssh::CERT_ALGO_MLDSA65V01_GO: ssh::KEY_ALGO_MLDSA65, ssh::CERT_ALGO_MLDSA87V01_GO: ssh::KEY_ALGO_MLDSA87, ssh::CERT_ALGO_MLDSA44_ED25519: ssh::KEY_ALGO_MLDSA44_ED25519 }

// underlyingAlgo returns the signature algorithm associated with algo (which is
// an advertised or negotiated public key or host key algorithm). These are
// usually the same, except for certificate algorithms.
function underlying_algo(algo: string) -> string {
    {
        let (a, ok) = cert_key_algo_names[algo]
        if ok {
            return a
        }
    }
    return algo
}

// Calls an extension method. It is up to the agent implementation as to whether or not
// any particular extension is supported and may always return an error. Because the
// type of the response is up to the implementation, this returns the bytes of the
// response and does not attempt any type of unmarshalling.
export function (c: &Client).extension(extension_type: string, contents: [byte]) -> ([byte], Error) {
    let req = ssh::marshal(ExtensionAgentMsg { extension_type: extension_type, contents: contents })
    let (buf, err) = c.call_raw(req)
    if err != nil {
        return (nil, err)
    }
    if buf.length() == 0 {
        return (nil, errors::new("agent: failure; empty response"))
    }
    if buf[0] == AGENT_FAILURE {
        return (nil, err_extension_unsupported)
    }
    if buf[0] == AGENT_EXTENSION_FAILURE {
        return (nil, errors::new("agent: generic extension failure"))
    }
    return (buf, nil)
}

// pipelineResult carries either a raw agent reply or an error back to a
// caller waiting on the response channel.
struct PipelineResult {
    reply: [byte],
    err: Error,
}

// pipeline implements request pipelining over a single agent connection.
//
// Writers serialize on writeMu to both register a reply channel in the
// pending FIFO queue and write the request bytes on the wire; the two
// must be atomic so the queue order matches the wire order. A single
// reader goroutine decodes responses from the connection and dispatches
// each one to the channel at the head of the queue.
//
// pending is a chan-of-chan acting as a FIFO queue with a fixed
// capacity of pipelineMaxInFlight. The outer channel provides ordering
// (reads happen in send order) and natural backpressure (a full queue
// blocks new writers). Each inner channel is buffered with capacity
// one and is sent to exactly once: either by the reader goroutine
// with the agent reply, or by shutdown with the terminal error during
// drain. The cap-one buffer makes the producer's send non-blocking,
// so the reader and shutdown never have to wait for the caller to be
// scheduled on the receive.
//
// When the reader goroutine exits (on read error or protocol
// violation), it closes exitCh to wake any writer blocked on the
// pending queue, then serializes with any in-flight writer to close
// the pending channel, and finally drains the remaining entries
// delivering the terminal error to each waiting caller. The
// pipeline relies on conn implementing io.Closer so a writer that
// hits a Write error can close the connection to unblock the reader
// goroutine; NewClient is responsible for only constructing a
// pipeline when this guarantee holds.
struct Pipeline {
    conn: io::ReadWriteCloser,
    write_mu: sync::Mutex,
    pending: Channel<Channel<PipelineResult>>,
    exit_ch: Channel<struct {}>,
    err: atomic::Pointer<Error>,
}

function new_pipeline(conn: io::ReadWriteCloser) -> &Pipeline {
    let p = &Pipeline { conn: conn, pending: Channel<Channel<PipelineResult>>::new(PIPELINE_MAX_IN_FLIGHT), exit_ch: Channel<struct {}>::new() }
    concurrently { p.read_loop() }
    return p
}

// readLoop decodes responses from conn and dispatches them in FIFO order
// to reply channels in pending. On any failure it invokes shutdown.
function (p: &Pipeline).read_loop() {
    let mutable final_err: Error = nil
    loop {
        let size_buf: [byte; 4] = ([byte; 4])::zero()
        {
            let (_, err) = io::read_full(p.conn, size_buf[..])
            if err != nil {
                final_err = err
                break
            }
        }
        let resp_size = binary::big_endian.uint32(size_buf[..])
        if resp_size > MAX_AGENT_RESPONSE_BYTES {
            final_err = errors::new("response too large")
            break
        }
        let buf = ([byte])::with_length(resp_size)
        {
            let (_, err_1) = io::read_full(p.conn, buf)
            if err_1 != nil {
                final_err = err_1
                break
            }
        }
        let mutable ch = p.pending.receive()
        ch.send(PipelineResult { reply: buf })
    }
    p.shutdown(client_err(final_err))
}

// shutdown is called exactly once, from readLoop, when the reader is
// terminating. It unblocks pending writers and fails all in-flight
// requests with finalErr.
function (p: &Pipeline).shutdown(final_err: Error) {
    p.err.store(&final_err)
    close(p.exit_ch)
    p.write_mu.lock()
    close(p.pending)
    p.write_mu.unlock()
    for ch in p.pending {
        ch.send(PipelineResult { err: final_err })
    }
}

// call sends req to the agent and returns the matching raw response.
function (mutable p: &Pipeline).call(req: [byte]) -> ([byte], Error) {
    let reply_ch = Channel<PipelineResult>::new(1)
    p.write_mu.lock()
    wait race {
        p.exit_ch.receive() => {
            p.write_mu.unlock()
            return (nil, *p.err.load())
        }
        _ => {
        }
    }
    wait race {
        p.pending.send(reply_ch) => {
        }
        p.exit_ch.receive() => {
            p.write_mu.unlock()
            return (nil, *p.err.load())
        }
    }
    let msg = ([byte])::with_length(4 + req.length())
    binary::big_endian.put_uint32(msg, (req.length() as uint32))
    msg[4..].copy_from(req)
    let (_, werr) = p.conn.write(msg)
    p.write_mu.unlock()
    if werr != nil {
        p.conn.close()
        return (nil, client_err(werr))
    }
    let res = reply_ch.receive()
    return (res.reply, res.err)
}
