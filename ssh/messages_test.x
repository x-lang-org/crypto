// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import bytes
import math.big
import math.rand
import reflect
import strings
import testing
import testing.quick

let int_length_tests = ([struct { val: integer, length: integer }]) { struct { val: integer, length: integer } { val: 0, length: 4 + 0 }, struct { val: integer, length: integer } { val: 1, length: 4 + 1 }, struct { val: integer, length: integer } { val: 127, length: 4 + 1 }, struct { val: integer, length: integer } { val: 128, length: 4 + 2 }, struct { val: integer, length: integer } { val: -1, length: 4 + 1 } }

export function test_int_length(t: &testing::T) {
    for test in int_length_tests {
        let v = (&big::Int {}).set_int64((test.val as int64))
        let length = int_length(v)
        if length != test.length {
            t.errorf("For %d, got length %d but expected %d", test.val, length, test.length)
        }
    }
}

struct MsgAllTypes {
    export bool: boolean `sshtype:"21" json:"Bool" xml:"Bool,xdefault"`,
    export array: [byte; 16] `json:"Array" xml:"Array,xdefault"`,
    export uint64: uint64 `json:"Uint64" xml:"Uint64,xdefault"`,
    export uint32: uint32 `json:"Uint32" xml:"Uint32,xdefault"`,
    export uint8: uint8 `json:"Uint8" xml:"Uint8,xdefault"`,
    export string: string `json:"String" xml:"String,xdefault"`,
    export strings: [string] `json:"Strings" xml:"Strings,xdefault"`,
    export bytes: [byte] `json:"Bytes" xml:"Bytes,xdefault"`,
    export int: &big::Int `json:"Int" xml:"Int,xdefault"`,
    export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"`,
}

export function (t: &MsgAllTypes).generate(rand_1: &rand::Rand, size: integer) -> reflect::Value {
    let mutable m = &MsgAllTypes {}
    m.bool = rand_1.intn(2) == 1
    random_bytes(m.array[..], rand_1)
    m.uint64 = (rand_1.int63n((1 << 63) - 1) as uint64)
    m.uint32 = (rand_1.intn((1 << 31) - 1) as uint32)
    m.uint8 = (rand_1.intn(1 << 8) as uint8)
    m.string = (m.array[..] as string)
    m.strings = random_name_list(rand_1)
    m.bytes = m.array[..]
    m.int = random_int(rand_1)
    m.rest = m.array[..]
    return reflect::value_of(m)
}

export function test_marshal_unmarshal(t: &testing::T) {
    let rand_1 = rand::new(rand::new_source(0))
    let iface = &MsgAllTypes {}
    let ty = reflect::value_of(iface).type()
    let mutable n = 100
    if testing::short() {
        n = 5
    }
    {
        let mutable j = 0
        while j < n {
            let (v, ok) = quick::value(ty, rand_1)
            if not ok {
                t.errorf("failed to create value")
                break
            }
            let m1 = v.elem().interface()
            let m2 = iface
            let marshaled = marshal(m1)
            {
                let err = unmarshal(marshaled, m2)
                if err != nil {
                    t.errorf("Unmarshal %#v: %s", m1, err)
                    break
                }
            }
            if not reflect::deep_equal(v.interface(), m2) {
                t.errorf("got: %#v\nwant:%#v\n%x", m2, m1, marshaled)
                break
            }
            j += 1
        }
    }
}

export function test_unmarshal_empty_packet(t: &testing::T) {
    let b: [byte] = nil
    let m: ChannelRequestSuccessMsg = ChannelRequestSuccessMsg {}
    {
        let err = unmarshal(b, &m)
        if err == nil {
            t.fatalf("unmarshal of empty slice succeeded")
        }
    }
}

export function test_unmarshal_unexpected_packet(t: &testing::T) {
    struct S {
        export i: uint32 `sshtype:"43" json:"I" xml:"I,xdefault"`,
        export s: string `json:"S" xml:"S,xdefault"`,
        export b: boolean `json:"B" xml:"B,xdefault"`,
    }
    let s = S { i: 11, s: "hello", b: true }
    let mutable packet = marshal(s)
    packet[0] = 42
    let roundtrip = S {}
    let err = unmarshal(packet, &roundtrip)
    if err == nil {
        t.fatal("expected error, not nil")
    }
}

export function test_marshal_ptr(t: &testing::T) {
    let s = struct { export s: string `json:"S" xml:"S,xdefault"` } { s: "hello" }
    let m1 = marshal(s)
    let m2 = marshal(&s)
    if not bytes::equal(m1, m2) {
        t.errorf("got %q, want %q for marshaled pointer", m2, m1)
    }
}

export function test_bare_marshal_unmarshal(t: &testing::T) {
    struct S {
        export i: uint32 `json:"I" xml:"I,xdefault"`,
        export s: string `json:"S" xml:"S,xdefault"`,
        export b: boolean `json:"B" xml:"B,xdefault"`,
    }
    let s = S { i: 42, s: "hello", b: true }
    let packet = marshal(s)
    let roundtrip = S {}
    unmarshal(packet, &roundtrip)
    if not reflect::deep_equal(s, roundtrip) {
        t.errorf("got %#v, want %#v", roundtrip, s)
    }
}

export function test_bare_marshal(t: &testing::T) {
    struct S2 {
        export i: uint32 `json:"I" xml:"I,xdefault"`,
    }
    let s = S2 { i: 42 }
    let packet = marshal(s)
    let (i, rest, ok) = parse_uint32(packet)
    if (rest.length() > 0) or not ok {
        t.errorf("parseInt(%q): parse error", packet)
    }
    if i != s.i {
        t.errorf("got %d, want %d", i, s.i)
    }
}

export function test_unmarshal_short_kex_init_packet(t: &testing::T) {
    let packet = ([byte]) { 0x14, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0xff, 0xff, 0xff, 0xff }
    let kim = &KexInitMsg {}
    {
        let err = unmarshal(packet, kim)
        if err == nil {
            t.error("truncated packet unmarshaled without error")
        }
    }
}

export function test_marshal_multi_tag(t: &testing::T) {
    let res: struct { export a: uint32 `sshtype:"1|2" json:"A" xml:"A,xdefault"` } = struct { export a: uint32 `sshtype:"1|2" json:"A" xml:"A,xdefault"` } {}
    let good1 = struct { export a: uint32 `sshtype:"1" json:"A" xml:"A,xdefault"` } { a: 1 }
    let good2 = struct { export a: uint32 `sshtype:"2" json:"A" xml:"A,xdefault"` } { a: 1 }
    {
        let e = unmarshal(marshal(good1), &res)
        if e != nil {
            t.errorf("error unmarshaling multipart tag: %v", e)
        }
    }
    {
        let e_1 = unmarshal(marshal(good2), &res)
        if e_1 != nil {
            t.errorf("error unmarshaling multipart tag: %v", e_1)
        }
    }
    let bad1 = struct { export a: uint32 `sshtype:"3" json:"A" xml:"A,xdefault"` } { a: 1 }
    {
        let e_2 = unmarshal(marshal(bad1), &res)
        if e_2 == nil {
            t.errorf("bad struct unmarshaled without error")
        }
    }
}

export function test_decode(t: &testing::T) {
    let rnd = rand::new(rand::new_source(0))
    let kex_init_1 = (&KexInitMsg {}).generate(rnd, 10).interface()
    let kex_dh_init_1 = (&KexDHInitMsg {}).generate(rnd, 10).interface()
    let mutable kex_dh_reply = &KexDHReplyMsg {}
    kex_dh_reply.y = random_int(rnd)
    let decode_message_types = ([any]) { &DisconnectMsg {}, &ServiceRequestMsg {}, &ServiceAcceptMsg {}, &ExtInfoMsg {}, kex_init_1, kex_dh_init_1, kex_dh_reply, &UserAuthRequestMsg {}, &UserAuthFailureMsg {}, &UserAuthBannerMsg {}, &UserAuthPubKeyOkMsg {}, &GlobalRequestMsg {}, &GlobalRequestSuccessMsg {}, &GlobalRequestFailureMsg {}, &ChannelOpenMsg {}, &ChannelDataMsg {}, &ChannelOpenConfirmMsg {}, &ChannelOpenFailureMsg {}, &WindowAdjustMsg {}, &ChannelEOFMsg {}, &ChannelCloseMsg {}, &ChannelRequestMsg {}, &ChannelRequestSuccessMsg {}, &ChannelRequestFailureMsg {}, &UserAuthGSSAPIToken {}, &UserAuthGSSAPIMIC {}, &UserAuthGSSAPIErrTok {}, &UserAuthGSSAPIError {} }
    for msg in decode_message_types {
        let (decoded, err) = decode(marshal(msg))
        if err != nil {
            t.errorf("error decoding %T", msg)
        } else if reflect::type_of(msg) != reflect::type_of(decoded) {
            t.errorf("error decoding %T, unexpected %T", msg, decoded)
        }
    }
    let (user_auth_success, err_1) = decode(([byte]) { MSG_USER_AUTH_SUCCESS })
    if err_1 != nil {
        t.errorf("error decoding userAuthSuccessMsg")
    } else {
        {
            let (_, ok) = try_as<&UserAuthSuccessMsg>(user_auth_success)
            if not ok {
                t.errorf("error decoding userAuthSuccessMsg, unexpected %T", user_auth_success)
            }
        }
    }
}

export function test_disconnect_msg_sanitizes_message(t: &testing::T) {
    for tc in ([struct { in: string, want: string }]) { struct { in: string, want: string } { in: "clean message", want: "\"clean message\"" }, struct { in: string, want: string } { in: "line1\nline2\nline3", want: "\"line1\\nline2\\nline3\"" }, struct { in: string, want: string } { in: "has\x00null\x00bytes", want: "\"has\\x00null\\x00bytes\"" }, struct { in: string, want: string } { in: "\x1b[31mred\x1b[0m", want: "\"\\x1b[31mred\\x1b[0m\"" }, struct { in: string, want: string } { in: "newline\r\nCRLF", want: "\"newline\\r\\nCRLF\"" }, struct { in: string, want: string } { in: "tab\there", want: "\"tab\\there\"" } } {
        t.run(tc.in, function(t_1: &testing::T) {
            let d = &DisconnectMsg { reason: 11, message: tc.in }
            let got = d.error()
            if not strings::contains(got, tc.want) {
                t_1.errorf("got %q, want %q", got, tc.want)
            }
            {
                let bad = "\n\r\x00\x1b"
                if strings::contains_any(got, bad) {
                    t_1.errorf("got %q, want none of %q", got, bad)
                }
            }
        })
    }
}

function random_bytes(mutable out: [byte], rand_1: &rand::Rand) {
    {
        let mutable i = 0
        while i < out.length() {
            out[i] = (rand_1.int31() as byte)
            i += 1
        }
    }
}

function random_name_list(rand_1: &rand::Rand) -> [string] {
    let mutable ret = ([string])::with_length(rand_1.int31() & 15)
    for i in 0..<ret.length() {
        let mutable s = ([byte])::with_length(1 + (rand_1.int31() & 15))
        for j in 0..<s.length() {
            s[j] = 'a' + ((rand_1.int31() & 15) as uint8)
        }
        ret[i] = (s as string)
    }
    return ret
}

function random_int(rand_1: &rand::Rand) -> &big::Int {
    return (&big::Int {}).set_int64(((rand_1.uint32() as int32) as int64))
}

export function (self_recv: &KexInitMsg).generate(rand_1: &rand::Rand, size: integer) -> reflect::Value {
    let mutable ki = &KexInitMsg {}
    random_bytes(ki.cookie[..], rand_1)
    ki.kex_algos = random_name_list(rand_1)
    ki.server_host_key_algos = random_name_list(rand_1)
    ki.ciphers_client_server = random_name_list(rand_1)
    ki.ciphers_server_client = random_name_list(rand_1)
    ki.ma_cs_client_server = random_name_list(rand_1)
    ki.ma_cs_server_client = random_name_list(rand_1)
    ki.compression_client_server = random_name_list(rand_1)
    ki.compression_server_client = random_name_list(rand_1)
    ki.languages_client_server = random_name_list(rand_1)
    ki.languages_server_client = random_name_list(rand_1)
    if (rand_1.int31() & 1) == 1 {
        ki.first_kex_follows = true
    }
    return reflect::value_of(ki)
}

export function (self_recv: &KexDHInitMsg).generate(rand_1: &rand::Rand, size: integer) -> reflect::Value {
    let mutable dhi = &KexDHInitMsg {}
    dhi.x = random_int(rand_1)
    return reflect::value_of(dhi)
}

let kex_init_msg = (&KexInitMsg {}).generate(rand::new(rand::new_source(0)), 10).elem().interface()
let kex_dh_init_msg = (&KexDHInitMsg {}).generate(rand::new(rand::new_source(0)), 10).elem().interface()
let kex_init = marshal(kex_init_msg)
let kex_dh_init = marshal(kex_dh_init_msg)

export function benchmark_marshal_kex_init_msg(b: &testing::B) {
    while b.loop() {
        marshal(kex_init_msg)
    }
}

export function benchmark_unmarshal_kex_init_msg(b: &testing::B) {
    let m = &KexInitMsg {}
    {
        let mutable i = 0
        while i < b.n {
            unmarshal(kex_init, m)
            i += 1
        }
    }
}

export function benchmark_marshal_kex_dh_init_msg(b: &testing::B) {
    while b.loop() {
        marshal(kex_dh_init_msg)
    }
}

export function benchmark_unmarshal_kex_dh_init_msg(b: &testing::B) {
    let m = &KexDHInitMsg {}
    {
        let mutable i = 0
        while i < b.n {
            unmarshal(kex_dh_init, m)
            i += 1
        }
    }
}
