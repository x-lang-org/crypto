// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package otr implements the Off The Record protocol as specified in
// http://www.cypherpunks.ca/otr/Protocol-v2-3.1.0.html
//
// The version of OTR implemented by this package has been deprecated
// (https://bugs.otr.im/lib/libotr/issues/140). An implementation of OTRv3 is
// available at https://github.com/coyim/otr3.
//
// The otr package is [frozen] and is not accepting new features.
//
// [frozen]: https://go.dev/wiki/Frozen

module otr

import bytes
import crypto.aes
import crypto.cipher
import crypto.dsa
import crypto.hmac
import crypto.rand
import crypto.sha1
import crypto.sha256
import crypto.subtle
import encoding.base64
import encoding.hex
import errors
import hash
import io
import math.big
import strconv

// SecurityChange describes a change in the security state of a Conversation.
export type SecurityChange = integer

export const NO_CHANGE: SecurityChange = 0
// NewKeys indicates that a key exchange has completed. This occurs
// when a conversation first becomes encrypted, and when the keys are
// renegotiated within an encrypted conversation.
export const NEW_KEYS: SecurityChange = 1
// SMPSecretNeeded indicates that the peer has started an
// authentication and that we need to supply a secret. Call SMPQuestion
// to get the optional, human readable challenge and then Authenticate
// to supply the matching secret.
export const SMP_SECRET_NEEDED: SecurityChange = 2
// SMPComplete indicates that an authentication completed. The identity
// of the peer has now been confirmed.
export const SMP_COMPLETE: SecurityChange = 3
// SMPFailed indicates that an authentication failed.
export const SMP_FAILED: SecurityChange = 4
// ConversationEnded indicates that the peer ended the secure
// conversation.
export const CONVERSATION_ENDED: SecurityChange = 5

// QueryMessage can be sent to a peer to start an OTR conversation.
export let query_message = "?OTRv2?"

// ErrorPrefix can be used to make an OTR error by appending an error message
// to it.
export let error_prefix = "?OTR Error:"

let fragment_part_separator = ("," as [byte])
let fragment_prefix = ("?OTR," as [byte])
let msg_prefix = ("?OTR:" as [byte])
let query_marker = ("?OTR" as [byte])

// isQuery attempts to parse an OTR query from msg and returns the greatest
// common version, or 0 if msg is not an OTR query.
function is_query(msg: [byte]) -> integer {
    let mutable greatest_common_version: integer = 0
    _ = greatest_common_version
    let pos = bytes::index(msg, query_marker)
    if pos == -1 {
        return 0
    }
    for (i, c) in msg[pos + query_marker.length()..] {
        if i == 0 {
            if c == '?' {
                continue
            }
            if c != 'v' {
                return 0
            }
            continue
        }
        if c == '?' {
            return greatest_common_version
        }
        if (c == ' ') or (c == '\t') {
            return 0
        }
        if c == '2' {
            greatest_common_version = 2
        }
    }
    return 0
}

const STATE_PLAINTEXT = 0
const STATE_ENCRYPTED = 1
const STATE_FINISHED = 2

const AUTH_STATE_NONE = 0
const AUTH_STATE_AWAITING_DH_KEY = 1
const AUTH_STATE_AWAITING_REVEAL_SIG = 2
const AUTH_STATE_AWAITING_SIG = 3

const MSG_TYPE_DH_COMMIT = 2
const MSG_TYPE_DATA = 3
const MSG_TYPE_DH_KEY = 10
const MSG_TYPE_REVEAL_SIG = 17
const MSG_TYPE_SIG = 18

// If the requested fragment size is less than this, it will be ignored.
const MIN_FRAGMENT_SIZE = 18
// Messages are padded to a multiple of this number of bytes.
const PADDING_GRANULARITY = 256
// The number of bytes in a Diffie-Hellman private value (320-bits).
const DH_PRIVATE_BYTES = 40
// The number of bytes needed to represent an element of the DSA
// subgroup (160-bits).
const DSA_SUBGROUP_BYTES = 20
// The number of bytes of the MAC that are sent on the wire (160-bits).
const MAC_PREFIX_BYTES = 20

// These are the global, common group parameters for OTR.
let mutable p: &big::Int
let mutable g: &big::Int
let mutable q: &big::Int
let mutable p_minus2: &big::Int

function init() {
    (p, _) = (&big::Int {}).set_string("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF", 16)
    (q, _) = (&big::Int {}).set_string("7FFFFFFFFFFFFFFFE487ED5110B4611A62633145C06E0E68948127044533E63A0105DF531D89CD9128A5043CC71A026EF7CA8CD9E69D218D98158536F92F8A1BA7F09AB6B6A8E122F242DABB312F3F637A262174D31BF6B585FFAE5B7A035BF6F71C35FDAD44CFD2D74F9208BE258FF324943328F6722D9EE1003E5C50B1DF82CC6D241B0E2AE9CD348B1FD47E9267AFC1B2AE91EE51D6CB0E3179AB1042A95DCF6A9483B84B4B36B3861AA7255E4C0278BA36046511B993FFFFFFFFFFFFFFFF", 16)
    g = (&big::Int {}).set_int64(2)
    p_minus2 = (&big::Int {}).sub(p, g)
}

// Conversation represents a relation with a peer. The zero value is a valid
// Conversation, although PrivateKey must be set.
//
// When communicating with a peer, all inbound messages should be passed to
// Conversation.Receive and all outbound messages to Conversation.Send. The
// Conversation will take care of maintaining the encryption state and
// negotiating encryption as needed.
export struct Conversation {
    export private_key: &PrivateKey `json:"PrivateKey" xml:"PrivateKey,xdefault"`,
    export rand_field: io::Reader `json:"Rand" xml:"Rand,xdefault"`,
    export fragment_size: integer `json:"FragmentSize" xml:"FragmentSize,xdefault"`,
    export ssid: [byte; 8] `json:"SSID" xml:"SSID,xdefault"`,
    export their_public_key: PublicKey `json:"TheirPublicKey" xml:"TheirPublicKey,xdefault"`,
    state: integer,
    auth_state: integer,
    r: [byte; 16],
    x: &big::Int,
    y: &big::Int,
    gx: &big::Int,
    gy: &big::Int,
    gx_bytes: [byte],
    digest: [byte; sha256::SIZE],
    reveal_keys: AkeKeys,
    sig_keys: AkeKeys,
    my_key_id: uint32,
    my_current_dh_pub: &big::Int,
    my_current_dh_priv: &big::Int,
    my_last_dh_pub: &big::Int,
    my_last_dh_priv: &big::Int,
    their_key_id: uint32,
    their_current_dh_pub: &big::Int,
    their_last_dh_pub: &big::Int,
    key_slots: [KeySlot; 4],
    my_counter: [byte; 8],
    their_last_ctr: [byte; 8],
    old_ma_cs: [byte],
    k: integer,
    n: integer,
    frag: [byte],
    smp: SmpState,
}

// A keySlot contains key material for a specific (their keyid, my keyid) pair.
struct KeySlot {
    used: boolean,
    their_key_id: uint32,
    my_key_id: uint32,
    send_aes_key: [byte],
    recv_aes_key: [byte],
    send_mac_key: [byte],
    recv_mac_key: [byte],
    their_last_ctr: [byte; 8],
}

// akeKeys are generated during key exchange. There's one set for the reveal
// signature message and another for the signature message. In the protocol
// spec the latter are indicated with a prime mark.
struct AkeKeys {
    c: [byte; 16],
    m1: [byte; 32],
    m2: [byte; 32],
}

function (c: &Conversation).rand() -> io::Reader {
    if c.rand_field != nil {
        return c.rand_field
    }
    return rand::reader
}

function (c: &Conversation).rand_mpi(buf: [byte]) -> &big::Int {
    let (_, err) = io::read_full(c.rand(), buf)
    if err != nil {
        panic("otr: short read from random source")
    }
    return (&big::Int {}).set_bytes(buf)
}

// tlv represents the type-length value from the protocol.
struct Tlv {
    typ: uint16,
    length: uint16,
    data: [byte],
}

const TLV_TYPE_PADDING = 0
const TLV_TYPE_DISCONNECTED = 1
const TLV_TYPE_SMP1 = 2
const TLV_TYPE_SMP2 = 3
const TLV_TYPE_SMP3 = 4
const TLV_TYPE_SMP4 = 5
const TLV_TYPE_SMP_ABORT = 6
const TLV_TYPE_SMP1_WITH_QUESTION = 7

// Receive handles a message from a peer. It returns a human readable message,
// an indicator of whether that message was encrypted, a hint about the
// encryption state and zero or more messages to send back to the peer.
// These messages do not need to be passed to Send before transmission.
export function (mutable c: &Conversation).receive(mutable in: [byte]) -> ([byte], boolean, SecurityChange, [[byte]], Error) {
    let mutable out: [byte] = nil
    _ = out
    let mutable encrypted: boolean = false
    _ = encrypted
    let mutable change: SecurityChange = 0
    _ = change
    let mutable to_send: [[byte]] = nil
    _ = to_send
    let mutable err: Error = nil
    _ = err
    if bytes::has_prefix(in, fragment_prefix) {
        (in, err) = c.process_fragment(in)
        if (in == nil) or (err != nil) {
            return (out, encrypted, change, to_send, err)
        }
    }
    if bytes::has_prefix(in, msg_prefix) and (in[in.length() - 1] == '.') {
        in = in[msg_prefix.length()..<in.length() - 1]
    } else {
        {
            let version = is_query(in)
            if version > 0 {
                c.auth_state = AUTH_STATE_AWAITING_DH_KEY
                c.reset()
                to_send = c.encode(c.generate_dh_commit())
                return (out, encrypted, change, to_send, err)
            } else {
                out = in
                return (out, encrypted, change, to_send, err)
            }
        }
    }
    let mutable msg = ([byte])::with_length(base64::std_encoding.decoded_len(in.length()))
    let (msg_len, _tmp) = base64::std_encoding.decode(msg, in)
    err = _tmp
    if err != nil {
        err = errors::new("otr: invalid base64 encoding in message")
        return (out, encrypted, change, to_send, err)
    }
    msg = msg[..<msg_len]
    if (msg.length() < 3) or (msg[0] != 0) or (msg[1] != 2) {
        err = errors::new("otr: invalid OTR message")
        return (out, encrypted, change, to_send, err)
    }
    let msg_type = (msg[2] as integer)
    msg = msg[3..]
    when msg_type is {
        MSG_TYPE_DH_COMMIT => {
            when c.auth_state is {
                AUTH_STATE_NONE => {
                    c.auth_state = AUTH_STATE_AWAITING_REVEAL_SIG
                    {
                        err = c.process_dh_commit(msg)
                        if err != nil {
                            return (out, encrypted, change, to_send, err)
                        }
                    }
                    c.reset()
                    to_send = c.encode(c.generate_dh_key())
                    return (out, encrypted, change, to_send, err)
                }
                AUTH_STATE_AWAITING_DH_KEY => {
                    let mutable cmp: integer = 0
                    {
                        (cmp, err) = c.compare_to_dh_commit(msg)
                        if err != nil {
                            return (out, encrypted, change, to_send, err)
                        }
                    }
                    if cmp > 0 {
                        to_send = c.encode(c.serialize_dh_commit())
                        return (out, encrypted, change, to_send, err)
                    } else {
                        c.auth_state = AUTH_STATE_AWAITING_REVEAL_SIG
                        {
                            err = c.process_dh_commit(msg)
                            if err != nil {
                                return (out, encrypted, change, to_send, err)
                            }
                        }
                        c.reset()
                        to_send = c.encode(c.generate_dh_key())
                        return (out, encrypted, change, to_send, err)
                    }
                }
                AUTH_STATE_AWAITING_REVEAL_SIG => {
                    {
                        err = c.process_dh_commit(msg)
                        if err != nil {
                            return (out, encrypted, change, to_send, err)
                        }
                    }
                    to_send = c.encode(c.serialize_dh_key())
                }
                AUTH_STATE_AWAITING_SIG => {
                    {
                        err = c.process_dh_commit(msg)
                        if err != nil {
                            return (out, encrypted, change, to_send, err)
                        }
                    }
                    c.reset()
                    to_send = c.encode(c.generate_dh_key())
                    c.auth_state = AUTH_STATE_AWAITING_REVEAL_SIG
                }
                _ => {
                    panic("bad state")
                }
            }
        }
        MSG_TYPE_DH_KEY => {
            when c.auth_state is {
                AUTH_STATE_AWAITING_DH_KEY => {
                    let mutable is_same: boolean = false
                    {
                        (is_same, err) = c.process_dh_key(msg)
                        if err != nil {
                            return (out, encrypted, change, to_send, err)
                        }
                    }
                    if is_same {
                        err = errors::new("otr: unexpected duplicate DH key")
                        return (out, encrypted, change, to_send, err)
                    }
                    to_send = c.encode(c.generate_reveal_sig())
                    c.auth_state = AUTH_STATE_AWAITING_SIG
                }
                AUTH_STATE_AWAITING_SIG => {
                    let mutable is_same_1: boolean = false
                    {
                        (is_same_1, err) = c.process_dh_key(msg)
                        if err != nil {
                            return (out, encrypted, change, to_send, err)
                        }
                    }
                    if is_same_1 {
                        to_send = c.encode(c.serialize_dh_key())
                    }
                }
            }
        }
        MSG_TYPE_REVEAL_SIG => {
            if c.auth_state != AUTH_STATE_AWAITING_REVEAL_SIG {
                return (out, encrypted, change, to_send, err)
            }
            {
                err = c.process_reveal_sig(msg)
                if err != nil {
                    return (out, encrypted, change, to_send, err)
                }
            }
            to_send = c.encode(c.generate_sig())
            c.auth_state = AUTH_STATE_NONE
            c.state = STATE_ENCRYPTED
            change = NEW_KEYS
        }
        MSG_TYPE_SIG => {
            if c.auth_state != AUTH_STATE_AWAITING_SIG {
                return (out, encrypted, change, to_send, err)
            }
            {
                err = c.process_sig(msg)
                if err != nil {
                    return (out, encrypted, change, to_send, err)
                }
            }
            c.auth_state = AUTH_STATE_NONE
            c.state = STATE_ENCRYPTED
            change = NEW_KEYS
        }
        MSG_TYPE_DATA => {
            if c.state != STATE_ENCRYPTED {
                err = errors::new("otr: encrypted message received without encrypted session established")
                return (out, encrypted, change, to_send, err)
            }
            let mutable tlvs: [Tlv] = nil
            (out, tlvs, err) = c.process_data(msg)
            encrypted = true
            label 'each_tlv:
            for in_tlv in tlvs {
                when in_tlv.typ is {
                    TLV_TYPE_DISCONNECTED => {
                        change = CONVERSATION_ENDED
                        c.state = STATE_FINISHED
                        break 'each_tlv
                    }
                    TLV_TYPE_SMP1 | TLV_TYPE_SMP2 | TLV_TYPE_SMP3 | TLV_TYPE_SMP4 | TLV_TYPE_SMP_ABORT | TLV_TYPE_SMP1_WITH_QUESTION => {
                        let mutable reply: Tlv = Tlv {}
                        let mutable complete: boolean = false
                        (reply, complete, err) = c.process_smp(in_tlv)
                        if err == smp_secret_missing_error {
                            err = nil
                            change = SMP_SECRET_NEEDED
                            c.smp.saved = &in_tlv
                            return (out, encrypted, change, to_send, err)
                        }
                        if err == smp_failure_error {
                            err = nil
                            change = SMP_FAILED
                        } else if complete {
                            change = SMP_COMPLETE
                        }
                        if reply.typ != 0 {
                            to_send = c.encode(c.generate_data(nil, &reply))
                        }
                        break 'each_tlv
                    }
                    _ => {
                    }
                }
            }
        }
        _ => {
            err = errors::new("otr: unknown message type " + strconv::itoa(msg_type))
        }
    }
    return (out, encrypted, change, to_send, err)
}

// Send takes a human readable message from the local user, possibly encrypts
// it and returns zero one or more messages to send to the peer.
export function (c: &Conversation).send(msg: [byte]) -> ([[byte]], Error) {
    when c.state is {
        STATE_PLAINTEXT => {
            return (([[byte]]) { msg }, nil)
        }
        STATE_ENCRYPTED => {
            return (c.encode(c.generate_data(msg, nil)), nil)
        }
        STATE_FINISHED => {
            return (nil, errors::new("otr: cannot send message because secure conversation has finished"))
        }
    }
    return (nil, errors::new("otr: cannot send message in current state"))
}

// SMPQuestion returns the human readable challenge question from the peer.
// It's only valid after Receive has returned SMPSecretNeeded.
export function (c: &Conversation).smp_question() -> string {
    return c.smp.question
}

// Authenticate begins an authentication with the peer. Authentication involves
// an optional challenge message and a shared secret. The authentication
// proceeds until either Receive returns SMPComplete, SMPSecretNeeded (which
// indicates that a new authentication is happening and thus this one was
// aborted) or SMPFailed.
export function (mutable c: &Conversation).authenticate(question: string, mutual_secret: [byte]) -> ([[byte]], Error) {
    let mutable to_send: [[byte]] = nil
    _ = to_send
    let mutable err: Error = nil
    _ = err
    if c.state != STATE_ENCRYPTED {
        err = errors::new("otr: can't authenticate a peer without a secure conversation established")
        return (to_send, err)
    }
    if c.smp.saved != nil {
        c.calc_smp_secret(mutual_secret, false)
        let mutable out: Tlv = Tlv {}
        let mutable complete: boolean = false
        (out, complete, err) = c.process_smp(*c.smp.saved)
        if complete {
            panic("SMP completed on the first message")
        }
        c.smp.saved = nil
        if out.typ != 0 {
            to_send = c.encode(c.generate_data(nil, &out))
        }
        return (to_send, err)
    }
    c.calc_smp_secret(mutual_secret, true)
    let outs = c.start_smp(question)
    for out_1 in outs {
        to_send = to_send.extend(c.encode(c.generate_data(nil, &out_1)))
    }
    return (to_send, err)
}

// End ends a secure conversation by generating a termination message for
// the peer and switches to unencrypted communication.
export function (mutable c: &Conversation).end() -> [[byte]] {
    when c.state is {
        STATE_PLAINTEXT => {
            return nil
        }
        STATE_ENCRYPTED => {
            c.state = STATE_PLAINTEXT
            return c.encode(c.generate_data(nil, &Tlv { typ: TLV_TYPE_DISCONNECTED }))
        }
        STATE_FINISHED => {
            c.state = STATE_PLAINTEXT
            return nil
        }
    }
    panic("unreachable")
}

// IsEncrypted returns true if a message passed to Send would be encrypted
// before transmission. This result remains valid until the next call to
// Receive or End, which may change the state of the Conversation.
export function (c: &Conversation).is_encrypted() -> boolean {
    return c.state == STATE_ENCRYPTED
}

let fragment_error = errors::new("otr: invalid OTR fragment")

// processFragment processes a fragmented OTR message and possibly returns a
// complete message. Fragmented messages look like "?OTR,k,n,msg," where k is
// the fragment number (starting from 1), n is the number of fragments in this
// message and msg is a substring of the base64 encoded message.
function (mutable c: &Conversation).process_fragment(mutable in: [byte]) -> ([byte], Error) {
    let mutable err: Error = nil
    _ = err
    in = in[fragment_prefix.length()..]
    let parts = bytes::split(in, fragment_part_separator)
    if (parts.length() != 4) or (parts[3].length() != 0) {
        return (nil, fragment_error)
    }
    let (k, _tmp) = strconv::atoi((parts[0] as string))
    err = _tmp
    if err != nil {
        return (nil, fragment_error)
    }
    let (n, _tmp_1) = strconv::atoi((parts[1] as string))
    err = _tmp_1
    if err != nil {
        return (nil, fragment_error)
    }
    if (k < 1) or (n < 1) or (k > n) {
        return (nil, fragment_error)
    }
    if k == 1 {
        c.frag = c.frag[..<0].extend(parts[2])
        (c.k, c.n) = (k, n)
    } else if (n == c.n) and (k == (c.k + 1)) {
        c.frag = c.frag.extend(parts[2])
        c.k += 1
    } else {
        c.frag = c.frag[..<0]
        (c.n, c.k) = (0, 0)
    }
    if (c.n > 0) and (c.k == c.n) {
        (c.n, c.k) = (0, 0)
        return (c.frag, nil)
    }
    return (nil, nil)
}

function (mutable c: &Conversation).generate_dh_commit() -> [byte] {
    let (_, mutable err) = io::read_full(c.rand(), c.r[..])
    if err != nil {
        panic("otr: short read from random source")
    }
    let x_bytes: [byte; DH_PRIVATE_BYTES] = ([byte; DH_PRIVATE_BYTES])::zero()
    c.x = c.rand_mpi(x_bytes[..])
    c.gx = (&big::Int {}).exp(g, c.x, p)
    c.gy = nil
    c.gx_bytes = append_mpi(nil, c.gx)
    let h = sha256::new()
    h.write(c.gx_bytes)
    h.sum(c.digest[..<0])
    let (aes_cipher, _tmp) = aes::new_cipher(c.r[..])
    err = _tmp
    if err != nil {
        panic(err.error())
    }
    let iv: [byte; aes::BLOCK_SIZE] = ([byte; aes::BLOCK_SIZE])::zero()
    let ctr = cipher::new_ctr(aes_cipher, iv[..])
    ctr.xor_key_stream(c.gx_bytes, c.gx_bytes)
    return c.serialize_dh_commit()
}

function (c: &Conversation).serialize_dh_commit() -> [byte] {
    let mutable ret: [byte] = nil
    ret = append_u16(ret, 2)
    ret = ret.appending(MSG_TYPE_DH_COMMIT)
    ret = append_data(ret, c.gx_bytes)
    ret = append_data(ret, c.digest[..])
    return ret
}

function (mutable c: &Conversation).process_dh_commit(mutable in: [byte]) -> Error {
    let mutable ok1: boolean = false
    let mutable ok2: boolean = false
    (c.gx_bytes, in, ok1) = get_data(in)
    let (digest, _tmp, _tmp_1) = get_data(in)
    in = _tmp
    ok2 = _tmp_1
    if not ok1 or not ok2 or (in.length() > 0) {
        return errors::new("otr: corrupt DH commit message")
    }
    c.digest[..].copy_from(digest)
    return nil
}

function (c: &Conversation).compare_to_dh_commit(mutable in: [byte]) -> (integer, Error) {
    let (_, _tmp, ok1) = get_data(in)
    in = _tmp
    let (digest, _tmp_1, ok2) = get_data(in)
    in = _tmp_1
    if not ok1 or not ok2 or (in.length() > 0) {
        return (0, errors::new("otr: corrupt DH commit message"))
    }
    return (bytes::compare(c.digest[..], digest), nil)
}

function (mutable c: &Conversation).generate_dh_key() -> [byte] {
    let y_bytes: [byte; DH_PRIVATE_BYTES] = ([byte; DH_PRIVATE_BYTES])::zero()
    c.y = c.rand_mpi(y_bytes[..])
    c.gy = (&big::Int {}).exp(g, c.y, p)
    return c.serialize_dh_key()
}

function (c: &Conversation).serialize_dh_key() -> [byte] {
    let mutable ret: [byte] = nil
    ret = append_u16(ret, 2)
    ret = ret.appending(MSG_TYPE_DH_KEY)
    ret = append_mpi(ret, c.gy)
    return ret
}

function (mutable c: &Conversation).process_dh_key(in: [byte]) -> (boolean, Error) {
    let mutable is_same: boolean = false
    _ = is_same
    let mutable err: Error = nil
    _ = err
    let (gy, _, ok) = get_mpi(in)
    if not ok {
        err = errors::new("otr: corrupt DH key message")
        return (is_same, err)
    }
    if (gy.cmp(g) < 0) or (gy.cmp(p_minus2) > 0) {
        err = errors::new("otr: DH value out of range")
        return (is_same, err)
    }
    if c.gy != nil {
        is_same = c.gy.cmp(gy) == 0
        return (is_same, err)
    }
    c.gy = gy
    return (is_same, err)
}

function (c: &Conversation).generate_encrypted_signature(keys: &AkeKeys, x_first: boolean) -> ([byte], [byte]) {
    let mutable xb: [byte] = nil
    xb = c.private_key.PublicKey.serialize(xb)
    let mutable verify_data: [byte] = nil
    if x_first {
        verify_data = append_mpi(verify_data, c.gx)
        verify_data = append_mpi(verify_data, c.gy)
    } else {
        verify_data = append_mpi(verify_data, c.gy)
        verify_data = append_mpi(verify_data, c.gx)
    }
    verify_data = verify_data.extend(xb)
    verify_data = append_u32(verify_data, c.my_key_id)
    let mutable mac = hmac::new(sha256::new, keys.m1[..])
    mac.write(verify_data)
    let mb = mac.sum(nil)
    xb = append_u32(xb, c.my_key_id)
    xb = xb.extend(c.private_key.sign(c.rand(), mb))
    let (aes_cipher, err) = aes::new_cipher(keys.c[..])
    if err != nil {
        panic(err.error())
    }
    let iv: [byte; aes::BLOCK_SIZE] = ([byte; aes::BLOCK_SIZE])::zero()
    let ctr = cipher::new_ctr(aes_cipher, iv[..])
    ctr.xor_key_stream(xb, xb)
    mac = hmac::new(sha256::new, keys.m2[..])
    let encrypted_sig = append_data(nil, xb)
    mac.write(encrypted_sig)
    return (encrypted_sig, mac.sum(nil))
}

function (mutable c: &Conversation).generate_reveal_sig() -> [byte] {
    let s = (&big::Int {}).exp(c.gy, c.x, p)
    c.calc_ake_keys(s)
    c.my_key_id += 1
    let (encrypted_sig, mac) = c.generate_encrypted_signature(&c.reveal_keys, true)
    c.my_current_dh_pub = c.gx
    c.my_current_dh_priv = c.x
    c.rotate_dh_keys()
    inc_counter(&c.my_counter)
    let mutable ret: [byte] = nil
    ret = append_u16(ret, 2)
    ret = ret.appending(MSG_TYPE_REVEAL_SIG)
    ret = append_data(ret, c.r[..])
    ret = ret.extend(encrypted_sig)
    ret = ret.extend(mac[..<20])
    return ret
}

function (mutable c: &Conversation).process_encrypted_sig(encrypted_sig: [byte], their_mac: [byte], keys: &AkeKeys, x_first: boolean) -> Error {
    let mutable mac = hmac::new(sha256::new, keys.m2[..])
    mac.write(append_data(nil, encrypted_sig))
    let my_mac = mac.sum(nil)[..<20]
    if (my_mac.length() != their_mac.length()) or (subtle::constant_time_compare(my_mac, their_mac) == 0) {
        return errors::new("bad signature MAC in encrypted signature")
    }
    let (aes_cipher, err) = aes::new_cipher(keys.c[..])
    if err != nil {
        panic(err.error())
    }
    let iv: [byte; aes::BLOCK_SIZE] = ([byte; aes::BLOCK_SIZE])::zero()
    let ctr = cipher::new_ctr(aes_cipher, iv[..])
    ctr.xor_key_stream(encrypted_sig, encrypted_sig)
    let mutable sig = encrypted_sig
    let (_tmp, mutable ok1) = c.their_public_key.parse(sig)
    sig = _tmp
    let (key_id, _tmp_1, ok2) = get_u32(sig)
    sig = _tmp_1
    if not ok1 or not ok2 {
        return errors::new("otr: corrupt encrypted signature")
    }
    let mutable verify_data: [byte] = nil
    if x_first {
        verify_data = append_mpi(verify_data, c.gx)
        verify_data = append_mpi(verify_data, c.gy)
    } else {
        verify_data = append_mpi(verify_data, c.gy)
        verify_data = append_mpi(verify_data, c.gx)
    }
    verify_data = c.their_public_key.serialize(verify_data)
    verify_data = append_u32(verify_data, key_id)
    mac = hmac::new(sha256::new, keys.m1[..])
    mac.write(verify_data)
    let mb = mac.sum(nil)
    (sig, ok1) = c.their_public_key.verify(mb, sig)
    if not ok1 {
        return errors::new("bad signature in encrypted signature")
    }
    if sig.length() > 0 {
        return errors::new("corrupt encrypted signature")
    }
    c.their_key_id = key_id
    zero(c.their_last_ctr[..])
    return nil
}

function (mutable c: &Conversation).process_reveal_sig(mutable in: [byte]) -> Error {
    let (r, _tmp, mutable ok1) = get_data(in)
    in = _tmp
    let (encrypted_sig, _tmp_1, ok2) = get_data(in)
    in = _tmp_1
    let their_mac = in
    if not ok1 or not ok2 or (their_mac.length() != 20) {
        return errors::new("otr: corrupt reveal signature message")
    }
    let (aes_cipher, err) = aes::new_cipher(r)
    if err != nil {
        return errors::new("otr: cannot create AES cipher from reveal signature message: " + err.error())
    }
    let iv: [byte; aes::BLOCK_SIZE] = ([byte; aes::BLOCK_SIZE])::zero()
    let ctr = cipher::new_ctr(aes_cipher, iv[..])
    ctr.xor_key_stream(c.gx_bytes, c.gx_bytes)
    let h = sha256::new()
    h.write(c.gx_bytes)
    let digest = h.sum(nil)
    if (digest.length() != c.digest.length()) or (subtle::constant_time_compare(digest, c.digest[..]) == 0) {
        return errors::new("otr: bad commit MAC in reveal signature message")
    }
    let mutable rest: [byte] = nil
    (c.gx, rest, ok1) = get_mpi(c.gx_bytes)
    if not ok1 or (rest.length() > 0) {
        return errors::new("otr: gx corrupt after decryption")
    }
    if (c.gx.cmp(g) < 0) or (c.gx.cmp(p_minus2) > 0) {
        return errors::new("otr: DH value out of range")
    }
    let s = (&big::Int {}).exp(c.gx, c.y, p)
    c.calc_ake_keys(s)
    {
        let err_1 = c.process_encrypted_sig(encrypted_sig, their_mac, &c.reveal_keys, true)
        if err_1 != nil {
            return errors::new("otr: in reveal signature message: " + err_1.error())
        }
    }
    c.their_current_dh_pub = c.gx
    c.their_last_dh_pub = nil
    return nil
}

function (mutable c: &Conversation).generate_sig() -> [byte] {
    c.my_key_id += 1
    let (encrypted_sig, mac) = c.generate_encrypted_signature(&c.sig_keys, false)
    c.my_current_dh_pub = c.gy
    c.my_current_dh_priv = c.y
    c.rotate_dh_keys()
    inc_counter(&c.my_counter)
    let mutable ret: [byte] = nil
    ret = append_u16(ret, 2)
    ret = ret.appending(MSG_TYPE_SIG)
    ret = ret.extend(encrypted_sig)
    ret = ret.extend(mac[..<MAC_PREFIX_BYTES])
    return ret
}

function (mutable c: &Conversation).process_sig(mutable in: [byte]) -> Error {
    let (encrypted_sig, _tmp, ok1) = get_data(in)
    in = _tmp
    let their_mac = in
    if not ok1 or (their_mac.length() != MAC_PREFIX_BYTES) {
        return errors::new("otr: corrupt signature message")
    }
    {
        let err = c.process_encrypted_sig(encrypted_sig, their_mac, &c.sig_keys, false)
        if err != nil {
            return errors::new("otr: in signature message: " + err.error())
        }
    }
    c.their_current_dh_pub = c.gy
    c.their_last_dh_pub = nil
    return nil
}

function (mutable c: &Conversation).rotate_dh_keys() {
    for i in 0..<c.key_slots.length() {
        let mutable slot = &c.key_slots[i]
        if slot.used and (slot.my_key_id == (c.my_key_id - 1)) {
            slot.used = false
            c.old_ma_cs = c.old_ma_cs.extend(slot.recv_mac_key)
        }
    }
    c.my_last_dh_priv = c.my_current_dh_priv
    c.my_last_dh_pub = c.my_current_dh_pub
    let x_bytes: [byte; DH_PRIVATE_BYTES] = ([byte; DH_PRIVATE_BYTES])::zero()
    c.my_current_dh_priv = c.rand_mpi(x_bytes[..])
    c.my_current_dh_pub = (&big::Int {}).exp(g, c.my_current_dh_priv, p)
    c.my_key_id += 1
}

function (mutable c: &Conversation).process_data(mutable in: [byte]) -> ([byte], [Tlv], Error) {
    let mutable out: [byte] = nil
    _ = out
    let mutable tlvs: [Tlv] = nil
    _ = tlvs
    let mutable err: Error = nil
    _ = err
    let orig_in = in
    let (flags, _tmp, mutable ok1) = get_u8(in)
    in = _tmp
    let (their_key_id, _tmp_1, mutable ok2) = get_u32(in)
    in = _tmp_1
    let (my_key_id, _tmp_2, mutable ok3) = get_u32(in)
    in = _tmp_2
    let (y, _tmp_3, ok4) = get_mpi(in)
    in = _tmp_3
    let (counter, _tmp_4, ok5) = get_n_bytes(in, 8)
    in = _tmp_4
    let (encrypted, _tmp_5, ok6) = get_data(in)
    in = _tmp_5
    let maced_data = orig_in[..<orig_in.length() - in.length()]
    let (their_mac, _tmp_6, ok7) = get_n_bytes(in, MAC_PREFIX_BYTES)
    in = _tmp_6
    let (_, _tmp_7, ok8) = get_data(in)
    in = _tmp_7
    if not ok1 or not ok2 or not ok3 or not ok4 or not ok5 or not ok6 or not ok7 or not ok8 or (in.length() > 0) {
        err = errors::new("otr: corrupt data message")
        return (out, tlvs, err)
    }
    let ignore_errors = (flags & 1) != 0
    let (mutable slot, _tmp_8) = c.calc_data_keys(my_key_id, their_key_id)
    err = _tmp_8
    if err != nil {
        if ignore_errors {
            err = nil
        }
        return (out, tlvs, err)
    }
    let mac = hmac::new(sha1::new, slot.recv_mac_key)
    mac.write(([byte]) { 0, 2, 3 })
    mac.write(maced_data)
    let my_mac = mac.sum(nil)
    if (my_mac.length() != their_mac.length()) or (subtle::constant_time_compare(my_mac, their_mac) == 0) {
        if not ignore_errors {
            err = errors::new("otr: bad MAC on data message")
        }
        return (out, tlvs, err)
    }
    if bytes::compare(counter, slot.their_last_ctr[..]) <= 0 {
        err = errors::new("otr: counter regressed")
        return (out, tlvs, err)
    }
    slot.their_last_ctr[..].copy_from(counter)
    let iv: [byte; aes::BLOCK_SIZE] = ([byte; aes::BLOCK_SIZE])::zero()
    iv[..].copy_from(counter)
    let (aes_cipher, _tmp_9) = aes::new_cipher(slot.recv_aes_key)
    err = _tmp_9
    if err != nil {
        panic(err.error())
    }
    let ctr = cipher::new_ctr(aes_cipher, iv[..])
    ctr.xor_key_stream(encrypted, encrypted)
    let decrypted = encrypted
    if my_key_id == c.my_key_id {
        c.rotate_dh_keys()
    }
    if their_key_id == c.their_key_id {
        for i in 0..<c.key_slots.length() {
            let mutable slot_1 = &c.key_slots[i]
            if slot_1.used and (slot_1.their_key_id == (their_key_id - 1)) {
                slot_1.used = false
                c.old_ma_cs = c.old_ma_cs.extend(slot_1.recv_mac_key)
            }
        }
        c.their_last_dh_pub = c.their_current_dh_pub
        c.their_key_id += 1
        c.their_current_dh_pub = y
    }
    {
        let nul_pos = bytes::index_byte(decrypted, 0)
        if nul_pos >= 0 {
            out = decrypted[..<nul_pos]
            let mutable tlv_data = decrypted[nul_pos + 1..]
            while tlv_data.length() > 0 {
                let mutable t: Tlv = Tlv {}
                let mutable ok1_1: boolean = false
                let mutable ok2_1: boolean = false
                let mutable ok3_1: boolean = false
                (t.typ, tlv_data, ok1_1) = get_u16(tlv_data)
                (t.length, tlv_data, ok2_1) = get_u16(tlv_data)
                (t.data, tlv_data, ok3_1) = get_n_bytes(tlv_data, (t.length as integer))
                if not ok1_1 or not ok2_1 or not ok3_1 {
                    err = errors::new("otr: corrupt tlv data")
                    return (out, tlvs, err)
                }
                tlvs = tlvs.appending(t)
            }
        } else {
            out = decrypted
        }
    }
    return (out, tlvs, err)
}

function (mutable c: &Conversation).generate_data(msg: [byte], extra: &Tlv) -> [byte] {
    let (slot, mutable err) = c.calc_data_keys(c.my_key_id - 1, c.their_key_id)
    if err != nil {
        panic("otr: failed to generate sending keys: " + err.error())
    }
    let mutable plaintext: [byte] = nil
    plaintext = plaintext.extend(msg)
    plaintext = plaintext.appending(0)
    let padding = PADDING_GRANULARITY - ((plaintext.length() + 4) % PADDING_GRANULARITY)
    plaintext = append_u16(plaintext, TLV_TYPE_PADDING)
    plaintext = append_u16(plaintext, (padding as uint16))
    {
        let mutable i = 0
        while i < padding {
            plaintext = plaintext.appending(0)
            i += 1
        }
    }
    if extra != nil {
        plaintext = append_u16(plaintext, extra.typ)
        plaintext = append_u16(plaintext, (extra.data.length() as uint16))
        plaintext = plaintext.extend(extra.data)
    }
    let encrypted = ([byte])::with_length(plaintext.length())
    let iv: [byte; aes::BLOCK_SIZE] = ([byte; aes::BLOCK_SIZE])::zero()
    iv[..].copy_from(c.my_counter[..])
    let (aes_cipher, _tmp) = aes::new_cipher(slot.send_aes_key)
    err = _tmp
    if err != nil {
        panic(err.error())
    }
    let ctr = cipher::new_ctr(aes_cipher, iv[..])
    ctr.xor_key_stream(encrypted, plaintext)
    let mutable ret: [byte] = nil
    ret = append_u16(ret, 2)
    ret = ret.appending(MSG_TYPE_DATA)
    ret = ret.appending(0)
    ret = append_u32(ret, c.my_key_id - 1)
    ret = append_u32(ret, c.their_key_id)
    ret = append_mpi(ret, c.my_current_dh_pub)
    ret = ret.extend(c.my_counter[..])
    ret = append_data(ret, encrypted)
    let mac = hmac::new(sha1::new, slot.send_mac_key)
    mac.write(ret)
    ret = ret.extend(mac.sum(nil)[..<MAC_PREFIX_BYTES])
    ret = append_data(ret, c.old_ma_cs)
    c.old_ma_cs = nil
    inc_counter(&c.my_counter)
    return ret
}

function inc_counter(mutable counter: &[byte; 8]) {
    {
        let mutable i = 7
        while i >= 0 {
            counter[i] += 1
            if counter[i] > 0 {
                break
            }
            i -= 1
        }
    }
}

// calcDataKeys computes the keys used to encrypt a data message given the key
// IDs.
function (c: &Conversation).calc_data_keys(my_key_id: uint32, their_key_id: uint32) -> (&KeySlot, Error) {
    let mutable slot: &KeySlot = nil
    _ = slot
    let mutable err: Error = nil
    _ = err
    for i in 0..<c.key_slots.length() {
        slot = &c.key_slots[i]
        if slot.used and (slot.their_key_id == their_key_id) and (slot.my_key_id == my_key_id) {
            return (slot, err)
        }
    }
    slot = nil
    for i_1 in 0..<c.key_slots.length() {
        if not c.key_slots[i_1].used {
            slot = &c.key_slots[i_1]
            break
        }
    }
    if slot == nil {
        return (nil, errors::new("otr: internal error: no more key slots"))
    }
    let mutable my_priv: &big::Int = nil
    let mutable my_pub: &big::Int = nil
    let mutable their_pub: &big::Int = nil
    if my_key_id == c.my_key_id {
        my_priv = c.my_current_dh_priv
        my_pub = c.my_current_dh_pub
    } else if my_key_id == (c.my_key_id - 1) {
        my_priv = c.my_last_dh_priv
        my_pub = c.my_last_dh_pub
    } else {
        err = errors::new("otr: peer requested keyid " + strconv::format_uint((my_key_id as uint64), 10) + " when I'm on " + strconv::format_uint((c.my_key_id as uint64), 10))
        return (slot, err)
    }
    if their_key_id == c.their_key_id {
        their_pub = c.their_current_dh_pub
    } else if (their_key_id == (c.their_key_id - 1)) and (c.their_last_dh_pub != nil) {
        their_pub = c.their_last_dh_pub
    } else {
        err = errors::new("otr: peer requested keyid " + strconv::format_uint((my_key_id as uint64), 10) + " when they're on " + strconv::format_uint((c.my_key_id as uint64), 10))
        return (slot, err)
    }
    let mutable send_prefix_byte: [byte; 1] = ([byte; 1])::zero()
    let mutable recv_prefix_byte: [byte; 1] = ([byte; 1])::zero()
    if my_pub.cmp(their_pub) > 0 {
        (send_prefix_byte[0], recv_prefix_byte[0]) = (1, 2)
    } else {
        (send_prefix_byte[0], recv_prefix_byte[0]) = (2, 1)
    }
    let s = (&big::Int {}).exp(their_pub, my_priv, p)
    let s_bytes = append_mpi(nil, s)
    let h = sha1::new()
    h.write(send_prefix_byte[..])
    h.write(s_bytes)
    slot.send_aes_key = h.sum(slot.send_aes_key[..<0])[..<16]
    h.reset()
    h.write(slot.send_aes_key)
    slot.send_mac_key = h.sum(slot.send_mac_key[..<0])
    h.reset()
    h.write(recv_prefix_byte[..])
    h.write(s_bytes)
    slot.recv_aes_key = h.sum(slot.recv_aes_key[..<0])[..<16]
    h.reset()
    h.write(slot.recv_aes_key)
    slot.recv_mac_key = h.sum(slot.recv_mac_key[..<0])
    slot.their_key_id = their_key_id
    slot.my_key_id = my_key_id
    slot.used = true
    zero(slot.their_last_ctr[..])
    return (slot, err)
}

function (c: &Conversation).calc_ake_keys(s: &big::Int) {
    let mpi = append_mpi(nil, s)
    let h = sha256::new()
    let c_bytes: [byte; 32] = ([byte; 32])::zero()
    hash_with_prefix(c.ssid[..], 0, mpi, h)
    hash_with_prefix(c_bytes[..], 1, mpi, h)
    c.reveal_keys.c[..].copy_from(c_bytes[..<16])
    c.sig_keys.c[..].copy_from(c_bytes[16..])
    hash_with_prefix(c.reveal_keys.m1[..], 2, mpi, h)
    hash_with_prefix(c.reveal_keys.m2[..], 3, mpi, h)
    hash_with_prefix(c.sig_keys.m1[..], 4, mpi, h)
    hash_with_prefix(c.sig_keys.m2[..], 5, mpi, h)
}

function hash_with_prefix(out: [byte], prefix: byte, in: [byte], h: hash::Hash) {
    h.reset()
    let mutable p_1: [byte; 1] = ([byte; 1])::zero()
    p_1[0] = prefix
    h.write(p_1[..])
    h.write(in)
    if out.length() == h.size() {
        h.sum(out[..<0])
    } else {
        let digest = h.sum(nil)
        out.copy_from(digest)
    }
}

function (c: &Conversation).encode(msg: [byte]) -> [[byte]] {
    let mutable b64 = ([byte])::with_length(base64::std_encoding.encoded_len(msg.length()) + msg_prefix.length() + 1)
    base64::std_encoding.encode(b64[msg_prefix.length()..], msg)
    b64.copy_from(msg_prefix)
    b64[b64.length() - 1] = '.'
    if (c.fragment_size < MIN_FRAGMENT_SIZE) or (b64.length() <= c.fragment_size) {
        return ([[byte]]) { b64 }
    }
    let mutable ret: [[byte]] = nil
    let bytes_per_fragment = c.fragment_size - MIN_FRAGMENT_SIZE
    let num_fragments = (b64.length() + bytes_per_fragment) / bytes_per_fragment
    {
        let mutable i = 0
        while i < num_fragments {
            let mutable frag = (("?OTR," + strconv::itoa(i + 1) + "," + strconv::itoa(num_fragments) + ",") as [byte])
            let mutable todo = bytes_per_fragment
            if todo > b64.length() {
                todo = b64.length()
            }
            frag = frag.extend(b64[..<todo])
            b64 = b64[todo..]
            frag = frag.appending(',')
            ret = ret.appending(frag)
            i += 1
        }
    }
    return ret
}

function (mutable c: &Conversation).reset() {
    c.my_key_id = 0
    for i in 0..<c.key_slots.length() {
        c.key_slots[i].used = false
    }
}

export struct PublicKey {
    export dsa::PublicKey,
}

export function (mutable pk: &PublicKey).parse(mutable in: [byte]) -> ([byte], boolean) {
    let mutable ok: boolean = false
    let mutable pub_key_type: uint16 = 0
    {
        (pub_key_type, in, ok) = get_u16(in)
        if not ok or (pub_key_type != 0) {
            return (nil, false)
        }
    }
    {
        (pk.PublicKey.parameters.p, in, ok) = get_mpi(in)
        if not ok {
            return (nil, false)
        }
    }
    {
        (pk.PublicKey.parameters.q, in, ok) = get_mpi(in)
        if not ok {
            return (nil, false)
        }
    }
    {
        (pk.PublicKey.parameters.g, in, ok) = get_mpi(in)
        if not ok {
            return (nil, false)
        }
    }
    {
        (pk.y, in, ok) = get_mpi(in)
        if not ok {
            return (nil, false)
        }
    }
    return (in, true)
}

export function (pk: &PublicKey).serialize(mutable in: [byte]) -> [byte] {
    in = append_u16(in, 0)
    in = append_mpi(in, pk.PublicKey.parameters.p)
    in = append_mpi(in, pk.PublicKey.parameters.q)
    in = append_mpi(in, pk.PublicKey.parameters.g)
    in = append_mpi(in, pk.y)
    return in
}

// Fingerprint returns the 20-byte, binary fingerprint of the PublicKey.
export function (pk: &PublicKey).fingerprint() -> [byte] {
    let b = pk.serialize(nil)
    let h = sha1::new()
    h.write(b[2..])
    return h.sum(nil)
}

export function (pk: &PublicKey).verify(hashed: [byte], sig: [byte]) -> ([byte], boolean) {
    if sig.length() != (2 * DSA_SUBGROUP_BYTES) {
        return (nil, false)
    }
    let r = (&big::Int {}).set_bytes(sig[..<DSA_SUBGROUP_BYTES])
    let s = (&big::Int {}).set_bytes(sig[DSA_SUBGROUP_BYTES..])
    let ok = dsa::verify(&pk.PublicKey, hashed, r, s)
    return (sig[DSA_SUBGROUP_BYTES * 2..], ok)
}

export struct PrivateKey {
    export PublicKey,
    export dsa::PrivateKey,
}

export function (priv: &PrivateKey).sign(rand_1: io::Reader, hashed: [byte]) -> [byte] {
    let (r, s, err) = dsa::sign(rand_1, &priv.PrivateKey, hashed)
    if err != nil {
        panic(err.error())
    }
    let r_bytes = r.bytes()
    let s_bytes = s.bytes()
    if (r_bytes.length() > DSA_SUBGROUP_BYTES) or (s_bytes.length() > DSA_SUBGROUP_BYTES) {
        panic("DSA signature too large")
    }
    let out = ([byte])::with_length(2 * DSA_SUBGROUP_BYTES)
    out[DSA_SUBGROUP_BYTES - r_bytes.length()..].copy_from(r_bytes)
    out[out.length() - s_bytes.length()..].copy_from(s_bytes)
    return out
}

export function (priv: &PrivateKey).serialize(mutable in: [byte]) -> [byte] {
    in = priv.PublicKey.serialize(in)
    in = append_mpi(in, priv.PrivateKey.x)
    return in
}

export function (mutable priv: &PrivateKey).parse(mutable in: [byte]) -> ([byte], boolean) {
    let (_tmp, mutable ok) = priv.PublicKey.parse(in)
    in = _tmp
    if not ok {
        return (in, ok)
    }
    priv.PrivateKey.public_key = priv.PublicKey.PublicKey
    (priv.PrivateKey.x, in, ok) = get_mpi(in)
    return (in, ok)
}

export function (mutable priv: &PrivateKey).generate(rand_1: io::Reader) {
    {
        let err = dsa::generate_parameters(&priv.PrivateKey.public_key.parameters, rand_1, dsa::L1024_N160)
        if err != nil {
            panic(err.error())
        }
    }
    {
        let err_1 = dsa::generate_key(&priv.PrivateKey, rand_1)
        if err_1 != nil {
            panic(err_1.error())
        }
    }
    priv.PublicKey.PublicKey = priv.PrivateKey.public_key
}

function not_hex(r: character) -> boolean {
    if ((r >= '0') and (r <= '9')) or ((r >= 'a') and (r <= 'f')) or ((r >= 'A') and (r <= 'F')) {
        return false
    }
    return true
}

// Import parses the contents of a libotr private key file.
export function (mutable priv: &PrivateKey).import(mutable in: [byte]) -> boolean {
    let mpi_start = (" #" as [byte])
    let mutable mpis = ([&big::Int])::with_length(5)
    {
        let mutable i = 0
        while i < mpis.length() {
            let start = bytes::index(in, mpi_start)
            if start == -1 {
                return false
            }
            in = in[start + mpi_start.length()..]
            let end = bytes::index_func(in, not_hex)
            if end == -1 {
                return false
            }
            let hex_bytes = in[..<end]
            in = in[end..]
            if (hex_bytes.length() & 1) != 0 {
                return false
            }
            let mpi_bytes = ([byte])::with_length(hex_bytes.length() / 2)
            {
                let (_, err) = hex::decode(mpi_bytes, hex_bytes)
                if err != nil {
                    return false
                }
            }
            mpis[i] = (&big::Int {}).set_bytes(mpi_bytes)
            i += 1
        }
    }
    for mpi in mpis {
        if mpi.sign() <= 0 {
            return false
        }
    }
    priv.PrivateKey.public_key.parameters.p = mpis[0]
    priv.PrivateKey.public_key.parameters.q = mpis[1]
    priv.PrivateKey.public_key.parameters.g = mpis[2]
    priv.PrivateKey.public_key.y = mpis[3]
    priv.PrivateKey.x = mpis[4]
    priv.PublicKey.PublicKey = priv.PrivateKey.public_key
    let a = (&big::Int {}).exp(priv.PrivateKey.public_key.parameters.g, priv.PrivateKey.x, priv.PrivateKey.public_key.parameters.p)
    return a.cmp(priv.PrivateKey.public_key.y) == 0
}

function get_u8(in: [byte]) -> (uint8, [byte], boolean) {
    if in.length() < 1 {
        return (0, in, false)
    }
    return (in[0], in[1..], true)
}

function get_u16(in: [byte]) -> (uint16, [byte], boolean) {
    if in.length() < 2 {
        return (0, in, false)
    }
    let r = ((in[0] as uint16) << 8) | (in[1] as uint16)
    return (r, in[2..], true)
}

function get_u32(in: [byte]) -> (uint32, [byte], boolean) {
    if in.length() < 4 {
        return (0, in, false)
    }
    let r = ((in[0] as uint32) << 24) | ((in[1] as uint32) << 16) | ((in[2] as uint32) << 8) | (in[3] as uint32)
    return (r, in[4..], true)
}

function get_mpi(mutable in: [byte]) -> (&big::Int, [byte], boolean) {
    let (l, _tmp, ok) = get_u32(in)
    in = _tmp
    if not ok or ((in.length() as uint32) < l) {
        return (nil, in, false)
    }
    let r = (&big::Int {}).set_bytes(in[..<l])
    return (r, in[l..], true)
}

function get_data(mutable in: [byte]) -> ([byte], [byte], boolean) {
    let (l, _tmp, ok) = get_u32(in)
    in = _tmp
    if not ok or ((in.length() as uint32) < l) {
        return (nil, in, false)
    }
    return (in[..<l], in[l..], true)
}

function get_n_bytes(in: [byte], n: integer) -> ([byte], [byte], boolean) {
    if in.length() < n {
        return (nil, in, false)
    }
    return (in[..<n], in[n..], true)
}

function append_u16(mutable out: [byte], v: uint16) -> [byte] {
    out = out.appending_all([((v >> 8) as byte), (v as byte)])
    return out
}

function append_u32(mutable out: [byte], v: uint32) -> [byte] {
    out = out.appending_all([((v >> 24) as byte), ((v >> 16) as byte), ((v >> 8) as byte), (v as byte)])
    return out
}

function append_data(mutable out: [byte], v: [byte]) -> [byte] {
    out = append_u32(out, (v.length() as uint32))
    out = out.extend(v)
    return out
}

function append_mpi(mutable out: [byte], v: &big::Int) -> [byte] {
    let v_bytes = v.bytes()
    out = append_u32(out, (v_bytes.length() as uint32))
    out = out.extend(v_bytes)
    return out
}

function append_mp_is(mutable out: [byte], mpis: [&big::Int]...) -> [byte] {
    for mpi in mpis {
        out = append_mpi(out, mpi)
    }
    return out
}

function zero(mutable b: [byte]) {
    for i in 0..<b.length() {
        b[i] = 0
    }
}
