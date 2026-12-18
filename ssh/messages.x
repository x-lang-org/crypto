// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import encoding.binary
import errors
import fmt
import io
import math.big
import reflect
import strconv
import strings

// These are SSH message type numbers. They are scattered around several
// documents but many were taken from [SSH-PARAMETERS].
const MSG_IGNORE = 2
const MSG_UNIMPLEMENTED = 3
const MSG_DEBUG = 4
const MSG_NEW_KEYS = 21

// See RFC 4253, section 11.1.
const MSG_DISCONNECT = 1

// disconnectMsg is the message that signals a disconnect. It is also
// the error type returned from mux.Wait()
struct DisconnectMsg {
    export reason: uint32 `sshtype:"1" json:"Reason" xml:"Reason,xdefault"`,
    export message: string `json:"Message" xml:"Message,xdefault"`,
    export language: string `json:"Language" xml:"Language,xdefault"`,
}

export function (d: &DisconnectMsg).error() -> string {
    return fmt::sprintf("ssh: disconnect, reason %d: %q", d.reason, d.message)
}

// See RFC 4253, section 7.1.
const MSG_KEX_INIT = 20

struct KexInitMsg {
    export cookie: [byte; 16] `sshtype:"20" json:"Cookie" xml:"Cookie,xdefault"`,
    export kex_algos: [string] `json:"KexAlgos" xml:"KexAlgos,xdefault"`,
    export server_host_key_algos: [string] `json:"ServerHostKeyAlgos" xml:"ServerHostKeyAlgos,xdefault"`,
    export ciphers_client_server: [string] `json:"CiphersClientServer" xml:"CiphersClientServer,xdefault"`,
    export ciphers_server_client: [string] `json:"CiphersServerClient" xml:"CiphersServerClient,xdefault"`,
    export ma_cs_client_server: [string] `json:"MACsClientServer" xml:"MACsClientServer,xdefault"`,
    export ma_cs_server_client: [string] `json:"MACsServerClient" xml:"MACsServerClient,xdefault"`,
    export compression_client_server: [string] `json:"CompressionClientServer" xml:"CompressionClientServer,xdefault"`,
    export compression_server_client: [string] `json:"CompressionServerClient" xml:"CompressionServerClient,xdefault"`,
    export languages_client_server: [string] `json:"LanguagesClientServer" xml:"LanguagesClientServer,xdefault"`,
    export languages_server_client: [string] `json:"LanguagesServerClient" xml:"LanguagesServerClient,xdefault"`,
    export first_kex_follows: boolean `json:"FirstKexFollows" xml:"FirstKexFollows,xdefault"`,
    export reserved: uint32 `json:"Reserved" xml:"Reserved,xdefault"`,
}

// Diffie-Hellman
const MSG_KEX_DH_INIT = 30

struct KexDHInitMsg {
    export x: &big::Int `sshtype:"30" json:"X" xml:"X,xdefault"`,
}

const MSG_KEX_ECDH_INIT = 30

struct KexECDHInitMsg {
    export client_pub_key: [byte] `sshtype:"30" json:"ClientPubKey" xml:"ClientPubKey,xdefault"`,
}

const MSG_KEX_ECDH_REPLY = 31

struct KexECDHReplyMsg {
    export host_key: [byte] `sshtype:"31" json:"HostKey" xml:"HostKey,xdefault"`,
    export ephemeral_pub_key: [byte] `json:"EphemeralPubKey" xml:"EphemeralPubKey,xdefault"`,
    export signature: [byte] `json:"Signature" xml:"Signature,xdefault"`,
}

const MSG_KEX_DH_REPLY = 31

struct KexDHReplyMsg {
    export host_key: [byte] `sshtype:"31" json:"HostKey" xml:"HostKey,xdefault"`,
    export y: &big::Int `json:"Y" xml:"Y,xdefault"`,
    export signature: [byte] `json:"Signature" xml:"Signature,xdefault"`,
}

// See RFC 4419, section 5.
const MSG_KEX_DH_GEX_GROUP = 31

struct KexDHGexGroupMsg {
    export p: &big::Int `sshtype:"31" json:"P" xml:"P,xdefault"`,
    export g: &big::Int `json:"G" xml:"G,xdefault"`,
}

const MSG_KEX_DH_GEX_INIT = 32

struct KexDHGexInitMsg {
    export x: &big::Int `sshtype:"32" json:"X" xml:"X,xdefault"`,
}

const MSG_KEX_DH_GEX_REPLY = 33

struct KexDHGexReplyMsg {
    export host_key: [byte] `sshtype:"33" json:"HostKey" xml:"HostKey,xdefault"`,
    export y: &big::Int `json:"Y" xml:"Y,xdefault"`,
    export signature: [byte] `json:"Signature" xml:"Signature,xdefault"`,
}

const MSG_KEX_DH_GEX_REQUEST = 34

struct KexDHGexRequestMsg {
    export min_bits: uint32 `sshtype:"34" json:"MinBits" xml:"MinBits,xdefault"`,
    export preferred_bits: uint32 `json:"PreferredBits" xml:"PreferredBits,xdefault"`,
    export max_bits: uint32 `json:"MaxBits" xml:"MaxBits,xdefault"`,
}

// See RFC 4253, section 10.
const MSG_SERVICE_REQUEST = 5

struct ServiceRequestMsg {
    export service: string `sshtype:"5" json:"Service" xml:"Service,xdefault"`,
}

// See RFC 4253, section 10.
const MSG_SERVICE_ACCEPT = 6

struct ServiceAcceptMsg {
    export service: string `sshtype:"6" json:"Service" xml:"Service,xdefault"`,
}

// See RFC 8308, section 2.3
const MSG_EXT_INFO = 7

struct ExtInfoMsg {
    export num_extensions: uint32 `sshtype:"7" json:"NumExtensions" xml:"NumExtensions,xdefault"`,
    export payload: [byte] `ssh:"rest" json:"Payload" xml:"Payload,xdefault"`,
}

// See RFC 4252, section 5.
const MSG_USER_AUTH_REQUEST = 50

struct UserAuthRequestMsg {
    export user: string `sshtype:"50" json:"User" xml:"User,xdefault"`,
    export service: string `json:"Service" xml:"Service,xdefault"`,
    export method: string `json:"Method" xml:"Method,xdefault"`,
    export payload: [byte] `ssh:"rest" json:"Payload" xml:"Payload,xdefault"`,
}

// Used for debug printouts of packets.
struct UserAuthSuccessMsg {
}

// See RFC 4252, section 5.1
const MSG_USER_AUTH_FAILURE = 51

struct UserAuthFailureMsg {
    export methods: [string] `sshtype:"51" json:"Methods" xml:"Methods,xdefault"`,
    export partial_success: boolean `json:"PartialSuccess" xml:"PartialSuccess,xdefault"`,
}

// See RFC 4252, section 5.1
const MSG_USER_AUTH_SUCCESS = 52

// See RFC 4252, section 5.4
const MSG_USER_AUTH_BANNER = 53

struct UserAuthBannerMsg {
    export message: string `sshtype:"53" json:"Message" xml:"Message,xdefault"`,
    export language: string `json:"Language" xml:"Language,xdefault"`,
    export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"`,
}

// See RFC 4256, section 3.2
const MSG_USER_AUTH_INFO_REQUEST = 60

const MSG_USER_AUTH_INFO_RESPONSE = 61

struct UserAuthInfoRequestMsg {
    export name: string `sshtype:"60" json:"Name" xml:"Name,xdefault"`,
    export instruction: string `json:"Instruction" xml:"Instruction,xdefault"`,
    export language: string `json:"Language" xml:"Language,xdefault"`,
    export num_prompts: uint32 `json:"NumPrompts" xml:"NumPrompts,xdefault"`,
    export prompts: [byte] `ssh:"rest" json:"Prompts" xml:"Prompts,xdefault"`,
}

// See RFC 4254, section 5.1.
const MSG_CHANNEL_OPEN = 90

struct ChannelOpenMsg {
    export chan_type: string `sshtype:"90" json:"ChanType" xml:"ChanType,xdefault"`,
    export peers_id: uint32 `json:"PeersID" xml:"PeersID,xdefault"`,
    export peers_window: uint32 `json:"PeersWindow" xml:"PeersWindow,xdefault"`,
    export max_packet_size: uint32 `json:"MaxPacketSize" xml:"MaxPacketSize,xdefault"`,
    export type_specific_data: [byte] `ssh:"rest" json:"TypeSpecificData" xml:"TypeSpecificData,xdefault"`,
}

const MSG_CHANNEL_EXTENDED_DATA = 95

const MSG_CHANNEL_DATA = 94

// Used for debug print outs of packets.
struct ChannelDataMsg {
    export peers_id: uint32 `sshtype:"94" json:"PeersID" xml:"PeersID,xdefault"`,
    export length: uint32 `json:"Length" xml:"Length,xdefault"`,
    export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"`,
}

// See RFC 4254, section 5.1.
const MSG_CHANNEL_OPEN_CONFIRM = 91

struct ChannelOpenConfirmMsg {
    export peers_id: uint32 `sshtype:"91" json:"PeersID" xml:"PeersID,xdefault"`,
    export my_id: uint32 `json:"MyID" xml:"MyID,xdefault"`,
    export my_window: uint32 `json:"MyWindow" xml:"MyWindow,xdefault"`,
    export max_packet_size: uint32 `json:"MaxPacketSize" xml:"MaxPacketSize,xdefault"`,
    export type_specific_data: [byte] `ssh:"rest" json:"TypeSpecificData" xml:"TypeSpecificData,xdefault"`,
}

// See RFC 4254, section 5.1.
const MSG_CHANNEL_OPEN_FAILURE = 92

struct ChannelOpenFailureMsg {
    export peers_id: uint32 `sshtype:"92" json:"PeersID" xml:"PeersID,xdefault"`,
    export reason: RejectionReason `json:"Reason" xml:"Reason,xdefault"`,
    export message: string `json:"Message" xml:"Message,xdefault"`,
    export language: string `json:"Language" xml:"Language,xdefault"`,
}

const MSG_CHANNEL_REQUEST = 98

struct ChannelRequestMsg {
    export peers_id: uint32 `sshtype:"98" json:"PeersID" xml:"PeersID,xdefault"`,
    export request: string `json:"Request" xml:"Request,xdefault"`,
    export want_reply: boolean `json:"WantReply" xml:"WantReply,xdefault"`,
    export request_specific_data: [byte] `ssh:"rest" json:"RequestSpecificData" xml:"RequestSpecificData,xdefault"`,
}

// See RFC 4254, section 5.4.
const MSG_CHANNEL_SUCCESS = 99

struct ChannelRequestSuccessMsg {
    export peers_id: uint32 `sshtype:"99" json:"PeersID" xml:"PeersID,xdefault"`,
}

// See RFC 4254, section 5.4.
const MSG_CHANNEL_FAILURE = 100

struct ChannelRequestFailureMsg {
    export peers_id: uint32 `sshtype:"100" json:"PeersID" xml:"PeersID,xdefault"`,
}

// See RFC 4254, section 5.3
const MSG_CHANNEL_CLOSE = 97

struct ChannelCloseMsg {
    export peers_id: uint32 `sshtype:"97" json:"PeersID" xml:"PeersID,xdefault"`,
}

// See RFC 4254, section 5.3
const MSG_CHANNEL_EOF = 96

struct ChannelEOFMsg {
    export peers_id: uint32 `sshtype:"96" json:"PeersID" xml:"PeersID,xdefault"`,
}

// See RFC 4254, section 4
const MSG_GLOBAL_REQUEST = 80

struct GlobalRequestMsg {
    export type: string `sshtype:"80" json:"Type" xml:"Type,xdefault"`,
    export want_reply: boolean `json:"WantReply" xml:"WantReply,xdefault"`,
    export data: [byte] `ssh:"rest" json:"Data" xml:"Data,xdefault"`,
}

// See RFC 4254, section 4
const MSG_REQUEST_SUCCESS = 81

struct GlobalRequestSuccessMsg {
    export data: [byte] `ssh:"rest" sshtype:"81" json:"Data" xml:"Data,xdefault"`,
}

// See RFC 4254, section 4
const MSG_REQUEST_FAILURE = 82

struct GlobalRequestFailureMsg {
    export data: [byte] `ssh:"rest" sshtype:"82" json:"Data" xml:"Data,xdefault"`,
}

// See RFC 4254, section 5.2
const MSG_CHANNEL_WINDOW_ADJUST = 93

struct WindowAdjustMsg {
    export peers_id: uint32 `sshtype:"93" json:"PeersID" xml:"PeersID,xdefault"`,
    export additional_bytes: uint32 `json:"AdditionalBytes" xml:"AdditionalBytes,xdefault"`,
}

// See RFC 4252, section 7
const MSG_USER_AUTH_PUB_KEY_OK = 60

struct UserAuthPubKeyOkMsg {
    export algo: string `sshtype:"60" json:"Algo" xml:"Algo,xdefault"`,
    export pub_key: [byte] `json:"PubKey" xml:"PubKey,xdefault"`,
}

// See RFC 4462, section 3
const MSG_USER_AUTH_GSSAPI_RESPONSE = 60

struct UserAuthGSSAPIResponse {
    export support_mech: [byte] `sshtype:"60" json:"SupportMech" xml:"SupportMech,xdefault"`,
}

const MSG_USER_AUTH_GSSAPI_TOKEN = 61

struct UserAuthGSSAPIToken {
    export token: [byte] `sshtype:"61" json:"Token" xml:"Token,xdefault"`,
}

const MSG_USER_AUTH_GSSAPIMIC = 66

struct UserAuthGSSAPIMIC {
    export mic: [byte] `sshtype:"66" json:"MIC" xml:"MIC,xdefault"`,
}

// See RFC 4462, section 3.9
const MSG_USER_AUTH_GSSAPI_ERR_TOK = 64

struct UserAuthGSSAPIErrTok {
    export error_token: [byte] `sshtype:"64" json:"ErrorToken" xml:"ErrorToken,xdefault"`,
}

// See RFC 4462, section 3.8
const MSG_USER_AUTH_GSSAPI_ERROR = 65

struct UserAuthGSSAPIError {
    export major_status: uint32 `sshtype:"65" json:"MajorStatus" xml:"MajorStatus,xdefault"`,
    export minor_status: uint32 `json:"MinorStatus" xml:"MinorStatus,xdefault"`,
    export message: string `json:"Message" xml:"Message,xdefault"`,
    export language_tag: string `json:"LanguageTag" xml:"LanguageTag,xdefault"`,
}

// Transport layer OpenSSH extension. See [PROTOCOL], section 1.9
const MSG_PING = 192

struct PingMsg {
    export data: string `sshtype:"192" json:"Data" xml:"Data,xdefault"`,
}

// Transport layer OpenSSH extension. See [PROTOCOL], section 1.9
const MSG_PONG = 193

struct PongMsg {
    export data: string `sshtype:"193" json:"Data" xml:"Data,xdefault"`,
}

// typeTags returns the possible type bytes for the given reflect.Type, which
// should be a struct. The possible values are separated by a '|' character.
function type_tags(struct_type: reflect::Type) -> [byte] {
    let mutable tags: [byte] = nil
    _ = tags
    let tag_str = struct_type.field(0).tag.get("sshtype")
    for tag in strings::split(tag_str, "|") {
        let (i, err) = strconv::atoi(tag)
        if err == nil {
            tags = tags.appending((i as byte))
        }
    }
    return tags
}

function field_error(t: reflect::Type, field: integer, mutable problem: string) -> Error {
    if problem != "" {
        problem = ": " + problem
    }
    return fmt::errorf("ssh: unmarshal error for field %s of type %s%s", t.field(field).name, t.name(), problem)
}

let err_short_read = errors::new("ssh: short read")

// Unmarshal parses data in SSH wire format into a structure. The out
// argument should be a pointer to struct. If the first member of the
// struct has the "sshtype" tag set to a '|'-separated set of numbers
// in decimal, the packet must start with one of those numbers. In
// case of error, Unmarshal returns a ParseError or
// UnexpectedMessageError.
export function unmarshal(mutable data: [byte], out: any) -> Error {
    let v = reflect::value_of(out).elem()
    let struct_type = v.type()
    let expected_types = type_tags(struct_type)
    let mutable expected_type: byte = 0
    if expected_types.length() > 0 {
        expected_type = expected_types[0]
    }
    if data.length() == 0 {
        return parse_error(expected_type)
    }
    if expected_types.length() > 0 {
        let mutable good_type = false
        for e in expected_types {
            if (e > 0) and (data[0] == e) {
                good_type = true
                break
            }
        }
        if not good_type {
            return fmt::errorf("ssh: unexpected message type %d (expected one of %v)", data[0], expected_types)
        }
        data = data[1..]
    }
    let mutable ok: boolean = false
    {
        let mutable i = 0
        while i < v.num_field() {
            let field = v.field(i)
            let t = field.type()
            when t.kind() is {
                reflect::BOOL => {
                    if data.length() < 1 {
                        return err_short_read
                    }
                    field.set_bool(data[0] != 0)
                    data = data[1..]
                }
                reflect::ARRAY => {
                    if t.elem().kind() != reflect::UINT8 {
                        return field_error(struct_type, i, "array of unsupported type")
                    }
                    if data.length() < t.len() {
                        return err_short_read
                    }
                    {
                        let (mutable j, mutable n) = (0, t.len())
                        while j < n {
                            field.index(j).set(reflect::value_of(data[j]))
                            j += 1
                        }
                    }
                    data = data[t.len()..]
                }
                reflect::UINT64 => {
                    let mutable u64: uint64 = 0
                    {
                        (u64, data, ok) = parse_uint64(data)
                        if not ok {
                            return err_short_read
                        }
                    }
                    field.set_uint(u64)
                }
                reflect::UINT32 => {
                    let mutable u32: uint32 = 0
                    {
                        (u32, data, ok) = parse_uint32(data)
                        if not ok {
                            return err_short_read
                        }
                    }
                    field.set_uint((u32 as uint64))
                }
                reflect::UINT8 => {
                    if data.length() < 1 {
                        return err_short_read
                    }
                    field.set_uint((data[0] as uint64))
                    data = data[1..]
                }
                reflect::STRING => {
                    let mutable s: [byte] = nil
                    {
                        (s, data, ok) = parse_string(data)
                        if not ok {
                            return field_error(struct_type, i, "")
                        }
                    }
                    field.set_string((s as string))
                }
                reflect::SLICE => {
                    when t.elem().kind() is {
                        reflect::UINT8 => {
                            if struct_type.field(i).tag.get("ssh") == "rest" {
                                field.set(reflect::value_of(data))
                                data = nil
                            } else {
                                let mutable s_1: [byte] = nil
                                {
                                    (s_1, data, ok) = parse_string(data)
                                    if not ok {
                                        return err_short_read
                                    }
                                }
                                field.set(reflect::value_of(s_1))
                            }
                        }
                        reflect::STRING => {
                            let mutable nl: [string] = nil
                            {
                                (nl, data, ok) = parse_name_list(data)
                                if not ok {
                                    return err_short_read
                                }
                            }
                            field.set(reflect::value_of(nl))
                        }
                        _ => {
                            return field_error(struct_type, i, "slice of unsupported type")
                        }
                    }
                }
                reflect::PTR => {
                    if t == big_int_type {
                        let mutable n_1: &big::Int = nil
                        {
                            (n_1, data, ok) = parse_int(data)
                            if not ok {
                                return err_short_read
                            }
                        }
                        field.set(reflect::value_of(n_1))
                    } else {
                        return field_error(struct_type, i, "pointer to unsupported type")
                    }
                }
                _ => {
                    return field_error(struct_type, i, fmt::sprintf("unsupported type: %v", t))
                }
            }
            i += 1
        }
    }
    if data.length() != 0 {
        return parse_error(expected_type)
    }
    return nil
}

// Marshal serializes the message in msg to SSH wire format.  The msg
// argument should be a struct or pointer to struct. If the first
// member has the "sshtype" tag set to a number in decimal, that
// number is prepended to the result. If the last of member has the
// "ssh" tag set to "rest", its contents are appended to the output.
export function marshal(msg: any) -> [byte] {
    let out = ([byte])::with_capacity(64)
    return marshal_struct(out, msg)
}

function marshal_struct(mutable out: [byte], msg: any) -> [byte] {
    let mutable v = reflect::indirect(reflect::value_of(msg))
    let msg_types = type_tags(v.type())
    if msg_types.length() > 0 {
        out = out.appending(msg_types[0])
    }
    {
        let (mutable i, n) = (0, v.num_field())
        while i < n {
            let field = v.field(i)
            {
                let t = field.type()
                when t.kind() is {
                    reflect::BOOL => {
                        let mutable v_1: uint8 = 0
                        if field.bool() {
                            v_1 = 1
                        }
                        out = out.appending(v_1)
                    }
                    reflect::ARRAY => {
                        if t.elem().kind() != reflect::UINT8 {
                            panic(fmt::sprintf("array of non-uint8 in field %d: %T", i, field.interface()))
                        }
                        {
                            let (mutable j, l) = (0, t.len())
                            while j < l {
                                out = out.appending((field.index(j).uint() as uint8))
                                j += 1
                            }
                        }
                    }
                    reflect::UINT32 => {
                        out = append_u32(out, (field.uint() as uint32))
                    }
                    reflect::UINT64 => {
                        out = append_u64(out, (field.uint() as uint64))
                    }
                    reflect::UINT8 => {
                        out = out.appending((field.uint() as uint8))
                    }
                    reflect::STRING => {
                        let s = field.string()
                        out = append_int(out, s.length())
                        out = out.extend(s)
                    }
                    reflect::SLICE => {
                        when t.elem().kind() is {
                            reflect::UINT8 => {
                                if v.type().field(i).tag.get("ssh") != "rest" {
                                    out = append_int(out, field.len())
                                }
                                out = out.extend(field.bytes())
                            }
                            reflect::STRING => {
                                let offset = out.length()
                                out = append_u32(out, 0)
                                {
                                    let n_1 = field.len()
                                    if n_1 > 0 {
                                        {
                                            let mutable j_1 = 0
                                            while j_1 < n_1 {
                                                let f = field.index(j_1)
                                                if j_1 != 0 {
                                                    out = out.appending(',')
                                                }
                                                out = out.extend(f.string())
                                                j_1 += 1
                                            }
                                        }
                                        binary::big_endian.put_uint32(out[offset..], ((out.length() - offset - 4) as uint32))
                                    }
                                }
                            }
                            _ => {
                                panic(fmt::sprintf("slice of unknown type in field %d: %T", i, field.interface()))
                            }
                        }
                    }
                    reflect::PTR => {
                        if t == big_int_type {
                            let n_2: &big::Int = nil
                            let n_value = reflect::value_of(&n_2)
                            n_value.elem().set(field)
                            let needed = int_length(n_2)
                            let old_length = out.length()
                            if (out.capacity() - out.length()) < needed {
                                let new_out = ([byte])::with_length_and_capacity(out.length(), 2 * (out.length() + needed))
                                new_out.copy_from(out)
                                out = new_out
                            }
                            out = out[..<old_length + needed]
                            marshal_int(out[old_length..], n_2)
                        } else {
                            panic(fmt::sprintf("pointer to unknown type in field %d: %T", i, field.interface()))
                        }
                    }
                }
            }
            i += 1
        }
    }
    return out
}

let big_one = big::new_int(1)

function parse_string(mutable in: [byte]) -> ([byte], [byte], boolean) {
    let mutable out: [byte] = nil
    _ = out
    let mutable rest: [byte] = nil
    _ = rest
    let mutable ok: boolean = false
    _ = ok
    if in.length() < 4 {
        return (out, rest, ok)
    }
    let length = binary::big_endian.uint32(in)
    in = in[4..]
    if (in.length() as uint32) < length {
        return (out, rest, ok)
    }
    out = in[..<length]
    rest = in[length..]
    ok = true
    return (out, rest, ok)
}

let empty_name_list = ([string])::with_length(0)

function parse_name_list(in: [byte]) -> ([string], [byte], boolean) {
    let mutable out: [string] = nil
    _ = out
    let mutable rest: [byte] = nil
    _ = rest
    let mutable ok: boolean = false
    _ = ok
    let (contents, _tmp, _tmp_1) = parse_string(in)
    rest = _tmp
    ok = _tmp_1
    if not ok {
        return (out, rest, ok)
    }
    if contents.length() == 0 {
        out = empty_name_list
        return (out, rest, ok)
    }
    out = strings::split((contents as string), ",")
    return (out, rest, ok)
}

function parse_int(in: [byte]) -> (&big::Int, [byte], boolean) {
    let mutable out: &big::Int = nil
    _ = out
    let mutable rest: [byte] = nil
    _ = rest
    let mutable ok: boolean = false
    _ = ok
    let (contents, _tmp, _tmp_1) = parse_string(in)
    rest = _tmp
    ok = _tmp_1
    if not ok {
        return (out, rest, ok)
    }
    out = &big::Int {}
    if (contents.length() > 0) and ((contents[0] & 0x80) == 0x80) {
        let mutable not_bytes = ([byte])::with_length(contents.length())
        for i in 0..<not_bytes.length() {
            not_bytes[i] = ~contents[i]
        }
        out.set_bytes(not_bytes)
        out.add(out, big_one)
        out.neg(out)
    } else {
        out.set_bytes(contents)
    }
    ok = true
    return (out, rest, ok)
}

function parse_uint32(in: [byte]) -> (uint32, [byte], boolean) {
    if in.length() < 4 {
        return (0, nil, false)
    }
    return (binary::big_endian.uint32(in), in[4..], true)
}

function parse_uint64(in: [byte]) -> (uint64, [byte], boolean) {
    if in.length() < 8 {
        return (0, nil, false)
    }
    return (binary::big_endian.uint64(in), in[8..], true)
}

function int_length(n: &big::Int) -> integer {
    let mutable length = 4
    if n.sign() < 0 {
        let n_minus1 = (&big::Int {}).neg(n)
        n_minus1.sub(n_minus1, big_one)
        let bit_len = n_minus1.bit_len()
        if (bit_len % 8) == 0 {
            length += 1
        }
        length += (bit_len + 7) / 8
    } else if n.sign() == 0 {
    } else {
        let bit_len_1 = n.bit_len()
        if (bit_len_1 % 8) == 0 {
            length += 1
        }
        length += (bit_len_1 + 7) / 8
    }
    return length
}

function marshal_uint32(to: [byte], n: uint32) -> [byte] {
    binary::big_endian.put_uint32(to, n)
    return to[4..]
}

function marshal_uint64(to: [byte], n: uint64) -> [byte] {
    binary::big_endian.put_uint64(to, n)
    return to[8..]
}

function marshal_int(mutable to: [byte], n: &big::Int) -> [byte] {
    let mutable length_bytes = to
    to = to[4..]
    let mutable length = 0
    if n.sign() < 0 {
        let n_minus1 = (&big::Int {}).neg(n)
        n_minus1.sub(n_minus1, big_one)
        let mutable bytes = n_minus1.bytes()
        for i in 0..<bytes.length() {
            bytes[i] ^= 0xff
        }
        if (bytes.length() == 0) or ((bytes[0] & 0x80) == 0) {
            to[0] = 0xff
            to = to[1..]
            length += 1
        }
        let n_bytes = to.copy_from(bytes)
        to = to[n_bytes..]
        length += n_bytes
    } else if n.sign() == 0 {
    } else {
        let mutable bytes_1 = n.bytes()
        if (bytes_1.length() > 0) and ((bytes_1[0] & 0x80) != 0) {
            to[0] = 0
            to = to[1..]
            length += 1
        }
        let n_bytes_1 = to.copy_from(bytes_1)
        to = to[n_bytes_1..]
        length += n_bytes_1
    }
    length_bytes[0] = ((length >> 24) as byte)
    length_bytes[1] = ((length >> 16) as byte)
    length_bytes[2] = ((length >> 8) as byte)
    length_bytes[3] = (length as byte)
    return to
}

function write_int(w: io::Writer, n: &big::Int) {
    let length = int_length(n)
    let buf = ([byte])::with_length(length)
    marshal_int(buf, n)
    w.write(buf)
}

function write_string(w: io::Writer, s: [byte]) {
    let mutable length_bytes: [byte; 4] = ([byte; 4])::zero()
    length_bytes[0] = ((s.length() >> 24) as byte)
    length_bytes[1] = ((s.length() >> 16) as byte)
    length_bytes[2] = ((s.length() >> 8) as byte)
    length_bytes[3] = (s.length() as byte)
    w.write(length_bytes[..])
    w.write(s)
}

function string_length(n: integer) -> integer {
    return 4 + n
}

function marshal_string(mutable to: [byte], s: [byte]) -> [byte] {
    to[0] = ((s.length() >> 24) as byte)
    to[1] = ((s.length() >> 16) as byte)
    to[2] = ((s.length() >> 8) as byte)
    to[3] = (s.length() as byte)
    to = to[4..]
    to.copy_from(s)
    return to[s.length()..]
}

let big_int_type = reflect::type_for<&big::Int>()

// Decode a packet into its corresponding message.
function decode(packet: [byte]) -> (any, Error) {
    let mutable msg: any = nil
    when packet[0] is {
        MSG_DISCONNECT => {
            msg = &DisconnectMsg {}
        }
        MSG_SERVICE_REQUEST => {
            msg = &ServiceRequestMsg {}
        }
        MSG_SERVICE_ACCEPT => {
            msg = &ServiceAcceptMsg {}
        }
        MSG_EXT_INFO => {
            msg = &ExtInfoMsg {}
        }
        MSG_KEX_INIT => {
            msg = &KexInitMsg {}
        }
        MSG_KEX_DH_INIT => {
            msg = &KexDHInitMsg {}
        }
        MSG_KEX_DH_REPLY => {
            msg = &KexDHReplyMsg {}
        }
        MSG_USER_AUTH_REQUEST => {
            msg = &UserAuthRequestMsg {}
        }
        MSG_USER_AUTH_SUCCESS => {
            return (&UserAuthSuccessMsg {}, nil)
        }
        MSG_USER_AUTH_FAILURE => {
            msg = &UserAuthFailureMsg {}
        }
        MSG_USER_AUTH_BANNER => {
            msg = &UserAuthBannerMsg {}
        }
        MSG_USER_AUTH_PUB_KEY_OK => {
            msg = &UserAuthPubKeyOkMsg {}
        }
        MSG_GLOBAL_REQUEST => {
            msg = &GlobalRequestMsg {}
        }
        MSG_REQUEST_SUCCESS => {
            msg = &GlobalRequestSuccessMsg {}
        }
        MSG_REQUEST_FAILURE => {
            msg = &GlobalRequestFailureMsg {}
        }
        MSG_CHANNEL_OPEN => {
            msg = &ChannelOpenMsg {}
        }
        MSG_CHANNEL_DATA => {
            msg = &ChannelDataMsg {}
        }
        MSG_CHANNEL_OPEN_CONFIRM => {
            msg = &ChannelOpenConfirmMsg {}
        }
        MSG_CHANNEL_OPEN_FAILURE => {
            msg = &ChannelOpenFailureMsg {}
        }
        MSG_CHANNEL_WINDOW_ADJUST => {
            msg = &WindowAdjustMsg {}
        }
        MSG_CHANNEL_EOF => {
            msg = &ChannelEOFMsg {}
        }
        MSG_CHANNEL_CLOSE => {
            msg = &ChannelCloseMsg {}
        }
        MSG_CHANNEL_REQUEST => {
            msg = &ChannelRequestMsg {}
        }
        MSG_CHANNEL_SUCCESS => {
            msg = &ChannelRequestSuccessMsg {}
        }
        MSG_CHANNEL_FAILURE => {
            msg = &ChannelRequestFailureMsg {}
        }
        MSG_USER_AUTH_GSSAPI_TOKEN => {
            msg = &UserAuthGSSAPIToken {}
        }
        MSG_USER_AUTH_GSSAPIMIC => {
            msg = &UserAuthGSSAPIMIC {}
        }
        MSG_USER_AUTH_GSSAPI_ERR_TOK => {
            msg = &UserAuthGSSAPIErrTok {}
        }
        MSG_USER_AUTH_GSSAPI_ERROR => {
            msg = &UserAuthGSSAPIError {}
        }
        _ => {
            return (nil, unexpected_message_error(0, packet[0]))
        }
    }
    {
        let err = unmarshal(packet, msg)
        if err != nil {
            return (nil, err)
        }
    }
    return (msg, nil)
}

let packet_type_names = ({byte: string}) { MSG_DISCONNECT: "disconnectMsg", MSG_SERVICE_REQUEST: "serviceRequestMsg", MSG_SERVICE_ACCEPT: "serviceAcceptMsg", MSG_EXT_INFO: "extInfoMsg", MSG_KEX_INIT: "kexInitMsg", MSG_KEX_DH_INIT: "kexDHInitMsg", MSG_KEX_DH_REPLY: "kexDHReplyMsg", MSG_USER_AUTH_REQUEST: "userAuthRequestMsg", MSG_USER_AUTH_SUCCESS: "userAuthSuccessMsg", MSG_USER_AUTH_FAILURE: "userAuthFailureMsg", MSG_USER_AUTH_PUB_KEY_OK: "userAuthPubKeyOkMsg", MSG_GLOBAL_REQUEST: "globalRequestMsg", MSG_REQUEST_SUCCESS: "globalRequestSuccessMsg", MSG_REQUEST_FAILURE: "globalRequestFailureMsg", MSG_CHANNEL_OPEN: "channelOpenMsg", MSG_CHANNEL_DATA: "channelDataMsg", MSG_CHANNEL_OPEN_CONFIRM: "channelOpenConfirmMsg", MSG_CHANNEL_OPEN_FAILURE: "channelOpenFailureMsg", MSG_CHANNEL_WINDOW_ADJUST: "windowAdjustMsg", MSG_CHANNEL_EOF: "channelEOFMsg", MSG_CHANNEL_CLOSE: "channelCloseMsg", MSG_CHANNEL_REQUEST: "channelRequestMsg", MSG_CHANNEL_SUCCESS: "channelRequestSuccessMsg", MSG_CHANNEL_FAILURE: "channelRequestFailureMsg" }
