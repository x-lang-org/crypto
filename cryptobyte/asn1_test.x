// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module cryptobyte

import bytes
import encoding.asn1 as encoding_asn1
import math.big
import reflect
import testing
import time
import "golang.org/x/crypto/cryptobyte/asn1"

struct ReadASN1Test {
    name: string,
    in: [byte],
    tag: asn1::Tag,
    ok: boolean,
    out: any,
}

let read_asn1_test_data = ([ReadASN1Test]) { ReadASN1Test { name: "valid", in: ([byte]) { 0x30, 2, 1, 2 }, tag: 0x30, ok: true, out: ([byte]) { 1, 2 } }, ReadASN1Test { name: "truncated", in: ([byte]) { 0x30, 3, 1, 2 }, tag: 0x30, ok: false, out: nil }, ReadASN1Test { name: "zero length of length", in: ([byte]) { 0x30, 0x80 }, tag: 0x30, ok: false, out: nil }, ReadASN1Test { name: "invalid long form length", in: ([byte]) { 0x30, 0x81, 1, 1 }, tag: 0x30, ok: false, out: nil }, ReadASN1Test { name: "non-minimal length", in: ([byte]) { 0x30, 0x82, 0, 0x80 }.extend(([byte])::with_length(0x80)), tag: 0x30, ok: false, out: nil }, ReadASN1Test { name: "invalid tag", in: ([byte]) { 0xa1, 3, 0x4, 1, 1 }, tag: 31, ok: false, out: nil }, ReadASN1Test { name: "high tag", in: ([byte]) { 0x1f, 0x81, 0x80, 0x01, 2, 1, 2 }, tag: 0xff, ok: false, out: nil }, ReadASN1Test { name: "2**31 - 1 length", in: ([byte]) { 0x30, 0x84, 0x7f, 0xff, 0xff, 0xff }, tag: 0x30, ok: false, out: nil }, ReadASN1Test { name: "2**32 - 1 length", in: ([byte]) { 0x30, 0x84, 0xff, 0xff, 0xff, 0xff }, tag: 0x30, ok: false, out: nil }, ReadASN1Test { name: "2**63 - 1 length", in: ([byte]) { 0x30, 0x88, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }, tag: 0x30, ok: false, out: nil }, ReadASN1Test { name: "2**64 - 1 length", in: ([byte]) { 0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }, tag: 0x30, ok: false, out: nil } }

export function test_read_asn1(t: &testing::T) {
    for test in read_asn1_test_data {
        t.run(test.name, function(t_1: &testing::T) {
            let in: StringValue = test.in
            let out: StringValue = nil
            let ok = in.read_asn1(&out, test.tag)
            if (ok != test.ok) or (ok and not bytes::equal(out, assert_as<[byte]>(test.out))) {
                t_1.errorf("in.ReadASN1() = %v, want %v; out = %v, want %v", ok, test.ok, out, test.out)
            }
        })
    }
}

export function test_read_asn1_optional(t: &testing::T) {
    let empty: StringValue = nil
    let present: boolean = false
    let mutable ok = empty.read_optional_asn1(nil, &present, 0xa0)
    if not ok or present {
        t.errorf("empty.ReadOptionalASN1() = %v, want true; present = %v want false", ok, present)
    }
    let in: StringValue = ([byte]) { 0xa1, 3, 0x4, 1, 1 }
    let out: StringValue = nil
    ok = in.read_optional_asn1(&out, &present, 0xa0)
    if not ok or present {
        t.errorf("in.ReadOptionalASN1() = %v, want true, present = %v, want false", ok, present)
    }
    ok = in.read_optional_asn1(&out, &present, 0xa1)
    let want_bytes = ([byte]) { 4, 1, 1 }
    if not ok or not present or not bytes::equal(out, want_bytes) {
        t.errorf("in.ReadOptionalASN1() = %v, want true; present = %v, want true; out = %v, want = %v", ok, present, out, want_bytes)
    }
}

let optional_octet_string_test_data = ([struct { private ReadASN1Test, present: boolean }]) { struct { private ReadASN1Test, present: boolean } { ReadASN1Test: ReadASN1Test { name: "empty", in: ([byte])::with_length(0), tag: 0xa0, ok: true, out: ([byte])::with_length(0) }, present: false }, struct { private ReadASN1Test, present: boolean } { ReadASN1Test: ReadASN1Test { name: "invalid", in: ([byte]) { 0xa1, 3, 0x4, 2, 1 }, tag: 0xa1, ok: false, out: ([byte])::with_length(0) }, present: true }, struct { private ReadASN1Test, present: boolean } { ReadASN1Test: ReadASN1Test { name: "missing", in: ([byte]) { 0xa1, 3, 0x4, 1, 1 }, tag: 0xa0, ok: true, out: ([byte])::with_length(0) }, present: false }, struct { private ReadASN1Test, present: boolean } { ReadASN1Test: ReadASN1Test { name: "present", in: ([byte]) { 0xa1, 3, 0x4, 1, 1 }, tag: 0xa1, ok: true, out: ([byte]) { 1 } }, present: true } }

export function test_read_asn1_optional_octet_string(t: &testing::T) {
    for test in optional_octet_string_test_data {
        t.run(test.name, function(t_1: &testing::T) {
            let in = (test.in as StringValue)
            let out: [byte] = nil
            let present: boolean = false
            let ok = in.read_optional_asn1_octet_string(&out, &present, test.tag)
            if (ok != test.ok) or (present != test.present) or not bytes::equal(out, assert_as<[byte]>(test.out)) {
                t_1.errorf("in.ReadOptionalASN1OctetString() = %v, want %v; present = %v want %v; out = %v, want %v", ok, test.ok, present, test.present, out, test.out)
            }
        })
    }
}

const DEFAULT_INT = -1

let optional_int_test_data = ([ReadASN1Test]) { ReadASN1Test { name: "empty", in: ([byte])::with_length(0), tag: 0xa0, ok: true, out: DEFAULT_INT }, ReadASN1Test { name: "invalid", in: ([byte]) { 0xa1, 3, 0x2, 2, 127 }, tag: 0xa1, ok: false, out: 0 }, ReadASN1Test { name: "missing", in: ([byte]) { 0xa1, 3, 0x2, 1, 127 }, tag: 0xa0, ok: true, out: DEFAULT_INT }, ReadASN1Test { name: "present", in: ([byte]) { 0xa1, 3, 0x2, 1, 42 }, tag: 0xa1, ok: true, out: 42 } }

export function test_read_asn1_optional_integer(t: &testing::T) {
    for test in optional_int_test_data {
        t.run(test.name, function(t_1: &testing::T) {
            let in = (test.in as StringValue)
            let out: integer = 0
            let ok = in.read_optional_asn1_integer(&out, test.tag, DEFAULT_INT)
            if (ok != test.ok) or (ok and (out != assert_as<integer>(test.out))) {
                t_1.errorf("in.ReadOptionalASN1Integer() = %v, want %v; out = %v, want %v", ok, test.ok, out, test.out)
            }
        })
    }
}

const DEFAULT_BOOL = false

let optional_bool_test_data = ([ReadASN1Test]) { ReadASN1Test { name: "empty", in: ([byte])::with_length(0), tag: 0xa0, ok: true, out: false }, ReadASN1Test { name: "invalid", in: ([byte]) { 0xa1, 0x3, 0x1, 0x2, 0x7f }, tag: 0xa1, ok: false, out: DEFAULT_BOOL }, ReadASN1Test { name: "missing", in: ([byte]) { 0xa1, 0x3, 0x1, 0x1, 0x7f }, tag: 0xa0, ok: true, out: DEFAULT_BOOL }, ReadASN1Test { name: "present", in: ([byte]) { 0xa1, 0x3, 0x1, 0x1, 0xff }, tag: 0xa1, ok: true, out: true } }

export function test_read_asn1_optional_boolean(t: &testing::T) {
    for test in optional_bool_test_data {
        t.run(test.name, function(t_1: &testing::T) {
            let in = (test.in as StringValue)
            let out: boolean = false
            let ok = in.read_optional_asn1_boolean(&out, test.tag, DEFAULT_BOOL)
            if (ok != test.ok) or (ok and (out != assert_as<boolean>(test.out))) {
                t_1.errorf("in.ReadOptionalASN1Boolean() = %v, want %v; out = %v, want %v", ok, test.ok, out, test.out)
            }
        })
    }
}

export function test_read_asn1_integer_signed(t: &testing::T) {
    let test_data64 = ([struct { in: [byte], out: int64 }]) { struct { in: [byte], out: int64 } { in: ([byte]) { 2, 3, 128, 0, 0 }, out: -0x800000 }, struct { in: [byte], out: int64 } { in: ([byte]) { 2, 2, 255, 0 }, out: -256 }, struct { in: [byte], out: int64 } { in: ([byte]) { 2, 2, 255, 127 }, out: -129 }, struct { in: [byte], out: int64 } { in: ([byte]) { 2, 1, 128 }, out: -128 }, struct { in: [byte], out: int64 } { in: ([byte]) { 2, 1, 255 }, out: -1 }, struct { in: [byte], out: int64 } { in: ([byte]) { 2, 1, 0 }, out: 0 }, struct { in: [byte], out: int64 } { in: ([byte]) { 2, 1, 1 }, out: 1 }, struct { in: [byte], out: int64 } { in: ([byte]) { 2, 1, 2 }, out: 2 }, struct { in: [byte], out: int64 } { in: ([byte]) { 2, 1, 127 }, out: 127 }, struct { in: [byte], out: int64 } { in: ([byte]) { 2, 2, 0, 128 }, out: 128 }, struct { in: [byte], out: int64 } { in: ([byte]) { 2, 2, 1, 0 }, out: 256 }, struct { in: [byte], out: int64 } { in: ([byte]) { 2, 4, 0, 128, 0, 0 }, out: 0x800000 } }
    for (i, test) in test_data64 {
        let in = (test.in as StringValue)
        let out: int64 = 0
        let ok = in.read_asn1_integer(&out)
        if not ok or (out != test.out) {
            t.errorf("#%d: in.ReadASN1Integer() = %v, want true; out = %d, want %d", i, ok, out, test.out)
        }
    }
    t.run("big.Int", function(t_1: &testing::T) {
        for (i_1, test_1) in test_data64 {
            let in_1 = (test_1.in as StringValue)
            let out_1: big::Int = big::Int {}
            let ok_1 = in_1.read_asn1_integer(&out_1)
            if not ok_1 or (out_1.int64() != test_1.out) {
                t_1.errorf("#%d: in.ReadASN1Integer() = %v, want true; out = %d, want %d", i_1, ok_1, out_1.int64(), test_1.out)
            }
        }
    })
    t.run("bytes", function(t_2: &testing::T) {
        for (i_2, test_2) in test_data64 {
            let in_2 = (test_2.in as StringValue)
            let out_2: [byte] = nil
            let ok_2 = in_2.read_asn1_integer(&out_2)
            if test_2.out < 0 {
                if ok_2 {
                    t_2.errorf("#%d: in.ReadASN1Integer(%d) = %v, want false", i_2, test_2.out, ok_2)
                }
                continue
            }
            if not ok_2 {
                t_2.errorf("#%d: in.ReadASN1Integer() = %v, want true", i_2, ok_2)
                continue
            }
            let n = (&big::Int {}).set_bytes(out_2).int64()
            if n != test_2.out {
                t_2.errorf("#%d: in.ReadASN1Integer() = %v, want true; out = %x, want %d", i_2, ok_2, out_2, test_2.out)
            }
            if (out_2[0] == 0) and (out_2.length() > 1) {
                t_2.errorf("#%d: in.ReadASN1Integer() = %v; out = %x, has leading zeroes", i_2, ok_2, out_2)
            }
        }
    })
    t.run("WithTag", function(t_3: &testing::T) {
        for (i_3, test_3) in test_data64 {
            let tag = (((i_3 * 3) % 32) as asn1::Tag).context_specific()
            let mutable test_data = ([byte])::with_length(test_3.in.length())
            test_data.copy_from(test_3.in)
            test_data[0] = (tag as uint8)
            let in_3 = (test_data as StringValue)
            let out_3: int64 = 0
            let ok_3 = in_3.read_asn1_int64_with_tag(&out_3, tag)
            if not ok_3 or (out_3 != test_3.out) {
                t_3.errorf("#%d: in.ReadASN1Int64WithTag() = %v, want true; out = %d, want %d", i_3, ok_3, out_3, test_3.out)
            }
            let b: Builder = Builder {}
            b.add_asn1_int64_with_tag(test_3.out, tag)
            let (result, err) = b.bytes()
            if err != nil {
                t_3.errorf("#%d: AddASN1Int64WithTag failed: %s", i_3, err)
                continue
            }
            if not bytes::equal(result, test_data) {
                t_3.errorf("#%d: AddASN1Int64WithTag: got %x, want %x", i_3, result, test_data)
            }
        }
    })
}

export function test_read_asn1_integer_unsigned(t: &testing::T) {
    let test_data = ([struct { in: [byte], out: uint64 }]) { struct { in: [byte], out: uint64 } { in: ([byte]) { 2, 1, 0 }, out: 0 }, struct { in: [byte], out: uint64 } { in: ([byte]) { 2, 1, 1 }, out: 1 }, struct { in: [byte], out: uint64 } { in: ([byte]) { 2, 1, 2 }, out: 2 }, struct { in: [byte], out: uint64 } { in: ([byte]) { 2, 1, 127 }, out: 127 }, struct { in: [byte], out: uint64 } { in: ([byte]) { 2, 2, 0, 128 }, out: 128 }, struct { in: [byte], out: uint64 } { in: ([byte]) { 2, 2, 1, 0 }, out: 256 }, struct { in: [byte], out: uint64 } { in: ([byte]) { 2, 4, 0, 128, 0, 0 }, out: 0x800000 }, struct { in: [byte], out: uint64 } { in: ([byte]) { 2, 8, 127, 255, 255, 255, 255, 255, 255, 255 }, out: 0x7fffffffffffffff }, struct { in: [byte], out: uint64 } { in: ([byte]) { 2, 9, 0, 128, 0, 0, 0, 0, 0, 0, 0 }, out: 0x8000000000000000 }, struct { in: [byte], out: uint64 } { in: ([byte]) { 2, 9, 0, 255, 255, 255, 255, 255, 255, 255, 255 }, out: 0xffffffffffffffff } }
    for (i, test) in test_data {
        let in = (test.in as StringValue)
        let out: uint64 = 0
        let ok = in.read_asn1_integer(&out)
        if not ok or (out != test.out) {
            t.errorf("#%d: in.ReadASN1Integer() = %v, want true; out = %d, want %d", i, ok, out, test.out)
        }
    }
}

export function test_read_asn1_integer_invalid(t: &testing::T) {
    let test_data = ([StringValue]) { ([byte]) { 3, 1, 0 }, ([byte]) { 2, 1 }, ([byte]) { 2, 2, 0 }, ([byte]) { 2, 2, 0, 1 }, ([byte]) { 2, 2, 0xff, 0xff } }
    for (i, test) in test_data {
        let out: int64 = 0
        if test.read_asn1_integer(&out) {
            t.errorf("#%d: in.ReadASN1Integer() = true, want false (out = %d)", i, out)
        }
    }
}

export function test_asn1_object_identifier(t: &testing::T) {
    let test_data = ([struct { in: [byte], ok: boolean, out: [integer] }]) { struct { in: [byte], ok: boolean, out: [integer] } { in: ([byte])::with_length(0), ok: false, out: ([integer])::with_length(0) }, struct { in: [byte], ok: boolean, out: [integer] } { in: ([byte]) { 6, 0 }, ok: false, out: ([integer])::with_length(0) }, struct { in: [byte], ok: boolean, out: [integer] } { in: ([byte]) { 5, 1, 85 }, ok: false, out: ([integer]) { 2, 5 } }, struct { in: [byte], ok: boolean, out: [integer] } { in: ([byte]) { 6, 1, 85 }, ok: true, out: ([integer]) { 2, 5 } }, struct { in: [byte], ok: boolean, out: [integer] } { in: ([byte]) { 6, 2, 85, 0x02 }, ok: true, out: ([integer]) { 2, 5, 2 } }, struct { in: [byte], ok: boolean, out: [integer] } { in: ([byte]) { 6, 4, 85, 0x02, 0xc0, 0x00 }, ok: true, out: ([integer]) { 2, 5, 2, 0x2000 } }, struct { in: [byte], ok: boolean, out: [integer] } { in: ([byte]) { 6, 3, 0x81, 0x34, 0x03 }, ok: true, out: ([integer]) { 2, 100, 3 } }, struct { in: [byte], ok: boolean, out: [integer] } { in: ([byte]) { 6, 7, 85, 0x02, 0xc0, 0x80, 0x80, 0x80, 0x80 }, ok: false, out: ([integer])::with_length(0) }, struct { in: [byte], ok: boolean, out: [integer] } { in: ([byte]) { 6, 7, 85, 0x02, 0x85, 0xc7, 0xcc, 0xfb, 0x01 }, ok: true, out: ([integer]) { 2, 5, 2, 1492336001 } }, struct { in: [byte], ok: boolean, out: [integer] } { in: ([byte]) { 6, 7, 0x55, 0x02, 0x87, 0xff, 0xff, 0xff, 0x7f }, ok: true, out: ([integer]) { 2, 5, 2, 2147483647 } }, struct { in: [byte], ok: boolean, out: [integer] } { in: ([byte]) { 6, 7, 0x55, 0x02, 0x88, 0x80, 0x80, 0x80, 0x00 }, ok: false, out: ([integer])::with_length(0) }, struct { in: [byte], ok: boolean, out: [integer] } { in: ([byte]) { 6, 3, 85, 0x80, 0x02 }, ok: false, out: ([integer])::with_length(0) } }
    for (i, test) in test_data {
        let in = (test.in as StringValue)
        let out: encoding_asn1::ObjectIdentifier = nil
        let ok = in.read_asn1_object_identifier(&out)
        if (ok != test.ok) or (ok and not out.equal(test.out)) {
            t.errorf("#%d: in.ReadASN1ObjectIdentifier() = %v, want %v; out = %v, want %v", i, ok, test.ok, out, test.out)
            continue
        }
        let b: Builder = Builder {}
        b.add_asn1_object_identifier(out)
        let (result, err) = b.bytes()
        {
            let builder_ok = err == nil
            if test.ok != builder_ok {
                t.errorf("#%d: error from Builder.Bytes: %s", i, err)
                continue
            }
        }
        if test.ok and not bytes::equal(result, test.in) {
            t.errorf("#%d: reserialisation didn't match, got %x, want %x", i, result, test.in)
            continue
        }
    }
}

export function test_read_asn1_generalized_time(t: &testing::T) {
    let test_data = ([struct { in: string, ok: boolean, out: time::Time }]) { struct { in: string, ok: boolean, out: time::Time } { in: "20100102030405Z", ok: true, out: time::date(2010, 01, 02, 03, 04, 05, 0, time::utc) }, struct { in: string, ok: boolean, out: time::Time } { in: "20100102030405", ok: false, out: time::Time {} }, struct { in: string, ok: boolean, out: time::Time } { in: "20100102030405+0607", ok: true, out: time::date(2010, 01, 02, 03, 04, 05, 0, time::fixed_zone("", (6 * 60 * 60) + (7 * 60))) }, struct { in: string, ok: boolean, out: time::Time } { in: "20100102030405-0607", ok: true, out: time::date(2010, 01, 02, 03, 04, 05, 0, time::fixed_zone("", (-6 * 60 * 60) - (7 * 60))) }, struct { in: string, ok: boolean, out: time::Time } { in: "00000100000000Z", ok: false, out: time::Time {} }, struct { in: string, ok: boolean, out: time::Time } { in: "20101302030405Z", ok: false, out: time::Time {} }, struct { in: string, ok: boolean, out: time::Time } { in: "20100002030405Z", ok: false, out: time::Time {} }, struct { in: string, ok: boolean, out: time::Time } { in: "20100100030405Z", ok: false, out: time::Time {} }, struct { in: string, ok: boolean, out: time::Time } { in: "20100132030405Z", ok: false, out: time::Time {} }, struct { in: string, ok: boolean, out: time::Time } { in: "20100231030405Z", ok: false, out: time::Time {} }, struct { in: string, ok: boolean, out: time::Time } { in: "20100102240405Z", ok: false, out: time::Time {} }, struct { in: string, ok: boolean, out: time::Time } { in: "20100102036005Z", ok: false, out: time::Time {} }, struct { in: string, ok: boolean, out: time::Time } { in: "20100102030460Z", ok: false, out: time::Time {} }, struct { in: string, ok: boolean, out: time::Time } { in: "-20100102030410Z", ok: false, out: time::Time {} }, struct { in: string, ok: boolean, out: time::Time } { in: "2010-0102030410Z", ok: false, out: time::Time {} }, struct { in: string, ok: boolean, out: time::Time } { in: "2010-0002030410Z", ok: false, out: time::Time {} }, struct { in: string, ok: boolean, out: time::Time } { in: "201001-02030410Z", ok: false, out: time::Time {} }, struct { in: string, ok: boolean, out: time::Time } { in: "20100102-030410Z", ok: false, out: time::Time {} }, struct { in: string, ok: boolean, out: time::Time } { in: "2010010203-0410Z", ok: false, out: time::Time {} }, struct { in: string, ok: boolean, out: time::Time } { in: "201001020304-10Z", ok: false, out: time::Time {} } }
    for (i, test) in test_data {
        let in = (([byte]) { (asn1::GENERALIZED_TIME as byte), (test.in.length() as byte) }.extend(test.in) as StringValue)
        let out: time::Time = time::Time {}
        let ok = in.read_asn1_generalized_time(&out)
        if (ok != test.ok) or (ok and not reflect::deep_equal(out, test.out)) {
            t.errorf("#%d: in.ReadASN1GeneralizedTime() = %v, want %v; out = %q, want %q", i, ok, test.ok, out, test.out)
        }
    }
}

export function test_read_asn1_utc_time(t: &testing::T) {
    let test_data = ([struct { in: string, ok: boolean, out: time::Time }]) { struct { in: string, ok: boolean, out: time::Time } { in: "000102030405Z", ok: true, out: time::date(2000, 01, 02, 03, 04, 05, 0, time::utc) }, struct { in: string, ok: boolean, out: time::Time } { in: "500102030405Z", ok: true, out: time::date(1950, 01, 02, 03, 04, 05, 0, time::utc) }, struct { in: string, ok: boolean, out: time::Time } { in: "490102030405Z", ok: true, out: time::date(2049, 01, 02, 03, 04, 05, 0, time::utc) }, struct { in: string, ok: boolean, out: time::Time } { in: "990102030405Z", ok: true, out: time::date(1999, 01, 02, 03, 04, 05, 0, time::utc) }, struct { in: string, ok: boolean, out: time::Time } { in: "250102030405Z", ok: true, out: time::date(2025, 01, 02, 03, 04, 05, 0, time::utc) }, struct { in: string, ok: boolean, out: time::Time } { in: "750102030405Z", ok: true, out: time::date(1975, 01, 02, 03, 04, 05, 0, time::utc) }, struct { in: string, ok: boolean, out: time::Time } { in: "000102030405+0905", ok: true, out: time::date(2000, 01, 02, 03, 04, 05, 0, time::fixed_zone("", (9 * 60 * 60) + (5 * 60))) }, struct { in: string, ok: boolean, out: time::Time } { in: "000102030405-0905", ok: true, out: time::date(2000, 01, 02, 03, 04, 05, 0, time::fixed_zone("", (-9 * 60 * 60) - (5 * 60))) }, struct { in: string, ok: boolean, out: time::Time } { in: "0001020304Z", ok: true, out: time::date(2000, 01, 02, 03, 04, 0, 0, time::utc) }, struct { in: string, ok: boolean, out: time::Time } { in: "5001020304Z", ok: true, out: time::date(1950, 01, 02, 03, 04, 00, 0, time::utc) }, struct { in: string, ok: boolean, out: time::Time } { in: "0001020304+0905", ok: true, out: time::date(2000, 01, 02, 03, 04, 0, 0, time::fixed_zone("", (9 * 60 * 60) + (5 * 60))) }, struct { in: string, ok: boolean, out: time::Time } { in: "0001020304-0905", ok: true, out: time::date(2000, 01, 02, 03, 04, 0, 0, time::fixed_zone("", (-9 * 60 * 60) - (5 * 60))) }, struct { in: string, ok: boolean, out: time::Time } { in: "000102030405Z0700", ok: false, out: time::Time {} }, struct { in: string, ok: boolean, out: time::Time } { in: "000102030405", ok: false, out: time::Time {} } }
    for (i, test) in test_data {
        let in = (([byte]) { (asn1::UTC_TIME as byte), (test.in.length() as byte) }.extend(test.in) as StringValue)
        let out: time::Time = time::Time {}
        let ok = in.read_asn1_utc_time(&out)
        if (ok != test.ok) or (ok and not reflect::deep_equal(out, test.out)) {
            t.errorf("#%d: in.ReadASN1UTCTime() = %v, want %v; out = %q, want %q", i, ok, test.ok, out, test.out)
        }
    }
}

export function test_read_asn1_bit_string(t: &testing::T) {
    let test_data = ([struct { in: [byte], ok: boolean, out: encoding_asn1::BitString }]) { struct { in: [byte], ok: boolean, out: encoding_asn1::BitString } { in: ([byte])::with_length(0), ok: false, out: encoding_asn1::BitString {} }, struct { in: [byte], ok: boolean, out: encoding_asn1::BitString } { in: ([byte]) { 0x00 }, ok: true, out: encoding_asn1::BitString {} }, struct { in: [byte], ok: boolean, out: encoding_asn1::BitString } { in: ([byte]) { 0x07, 0x00 }, ok: true, out: encoding_asn1::BitString { bytes: ([byte]) { 0 }, bit_length: 1 } }, struct { in: [byte], ok: boolean, out: encoding_asn1::BitString } { in: ([byte]) { 0x07, 0x01 }, ok: false, out: encoding_asn1::BitString {} }, struct { in: [byte], ok: boolean, out: encoding_asn1::BitString } { in: ([byte]) { 0x07, 0x40 }, ok: false, out: encoding_asn1::BitString {} }, struct { in: [byte], ok: boolean, out: encoding_asn1::BitString } { in: ([byte]) { 0x08, 0x00 }, ok: false, out: encoding_asn1::BitString {} }, struct { in: [byte], ok: boolean, out: encoding_asn1::BitString } { in: ([byte]) { 0xff }, ok: false, out: encoding_asn1::BitString {} }, struct { in: [byte], ok: boolean, out: encoding_asn1::BitString } { in: ([byte]) { 0xfe, 0x00 }, ok: false, out: encoding_asn1::BitString {} } }
    for (i, test) in test_data {
        let in = (([byte]) { 3, (test.in.length() as byte) }.extend(test.in) as StringValue)
        let out: encoding_asn1::BitString = encoding_asn1::BitString {}
        let ok = in.read_asn1_bit_string(&out)
        if (ok != test.ok) or (ok and (not bytes::equal(out.bytes, test.out.bytes) or (out.bit_length != test.out.bit_length))) {
            t.errorf("#%d: in.ReadASN1BitString() = %v, want %v; out = %v, want %v", i, ok, test.ok, out, test.out)
        }
    }
}

export function test_add_asn1_big_int(t: &testing::T) {
    let x = big::new_int(-1)
    let b: Builder = Builder {}
    b.add_asn1_big_int(x)
    let (got, err) = b.bytes()
    if err != nil {
        t.fatalf("unexpected error adding -1: %v", err)
    }
    let s = (got as StringValue)
    let y: big::Int = big::Int {}
    let ok = s.read_asn1_integer(&y)
    if not ok or (x.cmp(&y) != 0) {
        t.errorf("unexpected bytes %v, want %v", &y, x)
    }
}

export function test_read_asn1_boolean(t: &testing::T) {
    let test_data = ([struct { in: [byte], ok: boolean, out: boolean }]) { struct { in: [byte], ok: boolean, out: boolean } { in: ([byte])::with_length(0), ok: false, out: false }, struct { in: [byte], ok: boolean, out: boolean } { in: ([byte]) { 0x01, 0x01, 0x00 }, ok: true, out: false }, struct { in: [byte], ok: boolean, out: boolean } { in: ([byte]) { 0x01, 0x01, 0xff }, ok: true, out: true }, struct { in: [byte], ok: boolean, out: boolean } { in: ([byte]) { 0x01, 0x01, 0x01 }, ok: false, out: false } }
    for (i, test) in test_data {
        let in = (test.in as StringValue)
        let out: boolean = false
        let ok = in.read_asn1_boolean(&out)
        if (ok != test.ok) or (ok and (out != test.out)) {
            t.errorf("#%d: in.ReadASN1Boolean() = %v, want %v; out = %v, want %v", i, ok, test.ok, out, test.out)
        }
    }
}
