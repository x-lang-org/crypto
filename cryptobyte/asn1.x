// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module cryptobyte

import encoding.asn1 as encoding_asn1
import fmt
import math.big
import reflect
import time
import "golang.org/x/crypto/cryptobyte/asn1"

// AddASN1Int64 appends a DER-encoded ASN.1 INTEGER.
export function (b: &Builder).add_asn1_int64(v: int64) {
    b.add_asn1_signed(asn1::INTEGER, v)
}

// AddASN1Int64WithTag appends a DER-encoded ASN.1 INTEGER with the
// given tag.
export function (b: &Builder).add_asn1_int64_with_tag(v: int64, tag: asn1::Tag) {
    b.add_asn1_signed(tag, v)
}

// AddASN1Enum appends a DER-encoded ASN.1 ENUMERATION.
export function (b: &Builder).add_asn1_enum(v: int64) {
    b.add_asn1_signed(asn1::ENUM, v)
}

function (b: &Builder).add_asn1_signed(tag: asn1::Tag, v: int64) {
    b.add_asn1(tag, function(c: &Builder) {
        let mutable length = 1
        {
            let mutable i = v
            while (i >= 0x80) or (i < -0x80) {
                length += 1
                i >>= 8
            }
        }
        while length > 0 {
            let mutable i_1 = (v >> (((length - 1) * 8) as uint)) & 0xff
            c.add_uint8((i_1 as uint8))
            length -= 1
        }
    })
}

// AddASN1Uint64 appends a DER-encoded ASN.1 INTEGER.
export function (b: &Builder).add_asn1_uint64(v: uint64) {
    b.add_asn1(asn1::INTEGER, function(c: &Builder) {
        let mutable length = 1
        {
            let mutable i = v
            while i >= 0x80 {
                length += 1
                i >>= 8
            }
        }
        while length > 0 {
            let mutable i_1 = (v >> (((length - 1) * 8) as uint)) & 0xff
            c.add_uint8((i_1 as uint8))
            length -= 1
        }
    })
}

// AddASN1BigInt appends a DER-encoded ASN.1 INTEGER.
export function (b: &Builder).add_asn1_big_int(n: &big::Int) {
    if b.err != nil {
        return
    }
    b.add_asn1(asn1::INTEGER, function(c: &Builder) {
        if n.sign() < 0 {
            let n_minus1 = (&big::Int {}).neg(n)
            n_minus1.sub(n_minus1, big_one)
            let mutable bytes = n_minus1.bytes()
            for i in 0..<bytes.length() {
                bytes[i] ^= 0xff
            }
            if (bytes.length() == 0) or ((bytes[0] & 0x80) == 0) {
                c.add(0xff)
            }
            c.add(bytes...)
        } else if n.sign() == 0 {
            c.add(0)
        } else {
            let mutable bytes_1 = n.bytes()
            if (bytes_1[0] & 0x80) != 0 {
                c.add(0)
            }
            c.add(bytes_1...)
        }
    })
}

// AddASN1OctetString appends a DER-encoded ASN.1 OCTET STRING.
export function (b: &Builder).add_asn1_octet_string(bytes: [byte]) {
    b.add_asn1(asn1::OCTET_STRING, function(c: &Builder) {
        c.add_bytes(bytes)
    })
}

const GENERALIZED_TIME_FORMAT_STR = "20060102150405Z0700"

// AddASN1GeneralizedTime appends a DER-encoded ASN.1 GENERALIZEDTIME.
export function (mutable b: &Builder).add_asn1_generalized_time(t: time::Time) {
    if (t.year() < 0) or (t.year() > 9999) {
        b.err = fmt::errorf("cryptobyte: cannot represent %v as a GeneralizedTime", t)
        return
    }
    b.add_asn1(asn1::GENERALIZED_TIME, function(c: &Builder) {
        c.add_bytes((t.format(GENERALIZED_TIME_FORMAT_STR) as [byte]))
    })
}

// AddASN1UTCTime appends a DER-encoded ASN.1 UTCTime.
export function (mutable b: &Builder).add_asn1_utc_time(t: time::Time) {
    b.add_asn1(asn1::UTC_TIME, function(c: &Builder) {
        if (t.year() < 1950) or (t.year() >= 2050) {
            b.err = fmt::errorf("cryptobyte: cannot represent %v as a UTCTime", t)
            return
        }
        c.add_bytes((t.format(DEFAULT_UTC_TIME_FORMAT_STR) as [byte]))
    })
}

// AddASN1BitString appends a DER-encoded ASN.1 BIT STRING. This does not
// support BIT STRINGs that are not a whole number of bytes.
export function (b: &Builder).add_asn1_bit_string(data: [byte]) {
    b.add_asn1(asn1::BIT_STRING, function(b_1: &Builder) {
        b_1.add_uint8(0)
        b_1.add_bytes(data)
    })
}

function (b: &Builder).add_base128_int(n: int64) {
    let mutable length: integer = 0
    if n == 0 {
        length = 1
    } else {
        {
            let mutable i = n
            while i > 0 {
                length += 1
                i >>= 7
            }
        }
    }
    {
        let mutable i_1 = length - 1
        while i_1 >= 0 {
            let mutable o = ((n >> ((i_1 * 7) as uint)) as byte)
            o &= 0x7f
            if i_1 != 0 {
                o |= 0x80
            }
            b.add(o)
            i_1 -= 1
        }
    }
}

function is_valid_oid(oid: encoding_asn1::ObjectIdentifier) -> boolean {
    if oid.length() < 2 {
        return false
    }
    if (oid[0] > 2) or ((oid[0] <= 1) and (oid[1] >= 40)) {
        return false
    }
    for v in oid {
        if v < 0 {
            return false
        }
    }
    return true
}

export function (mutable b: &Builder).add_asn1_object_identifier(oid: encoding_asn1::ObjectIdentifier) {
    b.add_asn1(asn1::OBJECT_IDENTIFIER, function(mutable b_1: &Builder) {
        if not is_valid_oid(oid) {
            b_1.err = fmt::errorf("cryptobyte: invalid OID: %v", oid)
            return
        }
        b_1.add_base128_int(((oid[0] as int64) * 40) + (oid[1] as int64))
        for v in oid[2..] {
            b_1.add_base128_int((v as int64))
        }
    })
}

export function (b: &Builder).add_asn1_boolean(v: boolean) {
    b.add_asn1(asn1::BOOLEAN, function(b_1: &Builder) {
        if v {
            b_1.add_uint8(0xff)
        } else {
            b_1.add_uint8(0)
        }
    })
}

export function (b: &Builder).add_asn1_null() {
    b.add((asn1::NULL as uint8), 0)
}

// MarshalASN1 calls encoding_asn1.Marshal on its input and appends the result if
// successful or records an error if one occurred.
export function (mutable b: &Builder).marshal_asn1(v: any) {
    if b.err != nil {
        return
    }
    let (bytes, err) = encoding_asn1::marshal(v)
    if err != nil {
        b.err = err
        return
    }
    b.add_bytes(bytes)
}

// AddASN1 appends an ASN.1 object. The object is prefixed with the given tag.
// Tags greater than 30 are not supported and result in an error (i.e.
// low-tag-number form only). The child builder passed to the
// BuilderContinuation can be used to build the content of the ASN.1 object.
export function (mutable b: &Builder).add_asn1(tag: asn1::Tag, f: BuilderContinuation) {
    if b.err != nil {
        return
    }
    if (tag & 0x1f) == 0x1f {
        b.err = fmt::errorf("cryptobyte: high-tag number identifier octets not supported: 0x%x", tag)
        return
    }
    b.add_uint8((tag as uint8))
    b.add_length_prefixed(1, true, f)
}

// ReadASN1Boolean decodes an ASN.1 BOOLEAN and converts it to a boolean
// representation into out and advances. It reports whether the read
// was successful.
export function (s: &StringValue).read_asn1_boolean(out: &boolean) -> boolean {
    let bytes: StringValue = nil
    if not s.read_asn1(&bytes, asn1::BOOLEAN) or (bytes.length() != 1) {
        return false
    }
    when bytes[0] is {
        0 => {
            *out = false
        }
        0xff => {
            *out = true
        }
        _ => {
            return false
        }
    }
    return true
}

// ReadASN1Integer decodes an ASN.1 INTEGER into out and advances. If out does
// not point to an integer, to a big.Int, or to a []byte it panics. Only
// positive and zero values can be decoded into []byte, and they are returned as
// big-endian binary values that share memory with s. Positive values will have
// no leading zeroes, and zero will be returned as a single zero byte.
// ReadASN1Integer reports whether the read was successful.
export function (s: &StringValue).read_asn1_integer(out: any) -> boolean {
    when out is {
        &integer | &int8 | &int16 | &int32 | &int64 as out_1 => {
            let i: int64 = 0
            if not s.read_asn1_int64(&i) or reflect::value_of(out_1).elem().overflow_int(i) {
                return false
            }
            reflect::value_of(out_1).elem().set_int(i)
            return true
        }
        &uint | &uint8 | &uint16 | &uint32 | &uint64 as out_1 => {
            let u: uint64 = 0
            if not s.read_asn1_uint64(&u) or reflect::value_of(out_1).elem().overflow_uint(u) {
                return false
            }
            reflect::value_of(out_1).elem().set_uint(u)
            return true
        }
        &big::Int as out_1 => {
            return s.read_asn1_big_int(out_1)
        }
        &[byte] as out_1 => {
            return s.read_asn1_bytes_1(out_1)
        }
        _ => {
            panic("out does not point to an integer type")
        }
    }
}

function check_asn1_integer(bytes: [byte]) -> boolean {
    if bytes.length() == 0 {
        return false
    }
    if bytes.length() == 1 {
        return true
    }
    if ((bytes[0] == 0) and ((bytes[1] & 0x80) == 0)) or ((bytes[0] == 0xff) and ((bytes[1] & 0x80) == 0x80)) {
        return false
    }
    return true
}

let big_one = big::new_int(1)

function (s: &StringValue).read_asn1_big_int(out: &big::Int) -> boolean {
    let bytes: StringValue = nil
    if not s.read_asn1(&bytes, asn1::INTEGER) or not check_asn1_integer(bytes) {
        return false
    }
    if (bytes[0] & 0x80) == 0x80 {
        let mutable neg = ([byte])::with_length(bytes.length())
        for (i, b) in bytes {
            neg[i] = ~b
        }
        out.set_bytes(neg)
        out.add(out, big_one)
        out.neg(out)
    } else {
        out.set_bytes(bytes)
    }
    return true
}

function (s: &StringValue).read_asn1_bytes_1(out: &[byte]) -> boolean {
    let mutable bytes: StringValue = nil
    if not s.read_asn1(&bytes, asn1::INTEGER) or not check_asn1_integer(bytes) {
        return false
    }
    if (bytes[0] & 0x80) == 0x80 {
        return false
    }
    while (bytes.length() > 1) and (bytes[0] == 0) {
        bytes = bytes[1..]
    }
    *out = bytes
    return true
}

function (s: &StringValue).read_asn1_int64(out: &int64) -> boolean {
    let bytes: StringValue = nil
    if not s.read_asn1(&bytes, asn1::INTEGER) or not check_asn1_integer(bytes) or not asn1_signed(out, bytes) {
        return false
    }
    return true
}

function asn1_signed(out: &int64, n: [byte]) -> boolean {
    let length = n.length()
    if length > 8 {
        return false
    }
    {
        let mutable i = 0
        while i < length {
            *out <<= 8
            *out |= (n[i] as int64)
            i += 1
        }
    }
    *out <<= 64 - ((length as uint8) * 8)
    *out >>= 64 - ((length as uint8) * 8)
    return true
}

function (s: &StringValue).read_asn1_uint64(out: &uint64) -> boolean {
    let bytes: StringValue = nil
    if not s.read_asn1(&bytes, asn1::INTEGER) or not check_asn1_integer(bytes) or not asn1_unsigned(out, bytes) {
        return false
    }
    return true
}

function asn1_unsigned(out: &uint64, n: [byte]) -> boolean {
    let length = n.length()
    if (length > 9) or ((length == 9) and (n[0] != 0)) {
        return false
    }
    if (n[0] & 0x80) != 0 {
        return false
    }
    {
        let mutable i = 0
        while i < length {
            *out <<= 8
            *out |= (n[i] as uint64)
            i += 1
        }
    }
    return true
}

// ReadASN1Int64WithTag decodes an ASN.1 INTEGER with the given tag into out
// and advances. It reports whether the read was successful and resulted in a
// value that can be represented in an int64.
export function (s: &StringValue).read_asn1_int64_with_tag(out: &int64, tag: asn1::Tag) -> boolean {
    let bytes: StringValue = nil
    return s.read_asn1(&bytes, tag) and check_asn1_integer(bytes) and asn1_signed(out, bytes)
}

// ReadASN1Enum decodes an ASN.1 ENUMERATION into out and advances. It reports
// whether the read was successful.
export function (s: &StringValue).read_asn1_enum(out: &integer) -> boolean {
    let bytes: StringValue = nil
    let i: int64 = 0
    if not s.read_asn1(&bytes, asn1::ENUM) or not check_asn1_integer(bytes) or not asn1_signed(&i, bytes) {
        return false
    }
    if ((i as integer) as int64) != i {
        return false
    }
    *out = (i as integer)
    return true
}

function (s: &StringValue).read_base128_int(out: &integer) -> boolean {
    let mutable ret = 0
    {
        let mutable i = 0
        while (*s).length() > 0 {
            if i == 5 {
                return false
            }
            if ret >= (1 << (31 - 7)) {
                return false
            }
            ret <<= 7
            let b = s.read(1)[0]
            if (i == 0) and (b == 0x80) {
                return false
            }
            ret |= ((b & 0x7f) as integer)
            if (b & 0x80) == 0 {
                *out = ret
                return true
            }
            i += 1
        }
    }
    return false
}

// ReadASN1ObjectIdentifier decodes an ASN.1 OBJECT IDENTIFIER into out and
// advances. It reports whether the read was successful.
export function (s: &StringValue).read_asn1_object_identifier(out: &encoding_asn1::ObjectIdentifier) -> boolean {
    let bytes: StringValue = nil
    if not s.read_asn1(&bytes, asn1::OBJECT_IDENTIFIER) or (bytes.length() == 0) {
        return false
    }
    let mutable components = ([integer])::with_length(bytes.length() + 1)
    let v: integer = 0
    if not bytes.read_base128_int(&v) {
        return false
    }
    if v < 80 {
        components[0] = v / 40
        components[1] = v % 40
    } else {
        components[0] = 2
        components[1] = v - 80
    }
    let mutable i = 2
    while bytes.length() > 0 {
        if not bytes.read_base128_int(&v) {
            return false
        }
        components[i] = v
        i += 1
    }
    *out = components[..<i]
    return true
}

// ReadASN1GeneralizedTime decodes an ASN.1 GENERALIZEDTIME into out and
// advances. It reports whether the read was successful.
export function (s: &StringValue).read_asn1_generalized_time(out: &time::Time) -> boolean {
    let bytes: StringValue = nil
    if not s.read_asn1(&bytes, asn1::GENERALIZED_TIME) {
        return false
    }
    let t = (bytes as string)
    let (res, err) = time::parse(GENERALIZED_TIME_FORMAT_STR, t)
    if err != nil {
        return false
    }
    {
        let serialized = res.format(GENERALIZED_TIME_FORMAT_STR)
        if serialized != t {
            return false
        }
    }
    *out = res
    return true
}

const DEFAULT_UTC_TIME_FORMAT_STR = "060102150405Z0700"

// ReadASN1UTCTime decodes an ASN.1 UTCTime into out and advances.
// It reports whether the read was successful.
export function (s: &StringValue).read_asn1_utc_time(out: &time::Time) -> boolean {
    let bytes: StringValue = nil
    if not s.read_asn1(&bytes, asn1::UTC_TIME) {
        return false
    }
    let t = (bytes as string)
    let mutable format_str = DEFAULT_UTC_TIME_FORMAT_STR
    let mutable err: Error = nil
    let (mutable res, _tmp) = time::parse(format_str, t)
    err = _tmp
    if err != nil {
        format_str = "0601021504Z0700"
        (res, err) = time::parse(format_str, t)
    }
    if err != nil {
        return false
    }
    {
        let serialized = res.format(format_str)
        if serialized != t {
            return false
        }
    }
    if res.year() >= 2050 {
        res = res.add_date(-100, 0, 0)
    }
    *out = res
    return true
}

// ReadASN1BitString decodes an ASN.1 BIT STRING into out and advances.
// It reports whether the read was successful.
export function (s: &StringValue).read_asn1_bit_string(mutable out: &encoding_asn1::BitString) -> boolean {
    let mutable bytes: StringValue = nil
    if not s.read_asn1(&bytes, asn1::BIT_STRING) or (bytes.length() == 0) or (((bytes.length() * 8) / 8) != bytes.length()) {
        return false
    }
    let padding_bits = bytes[0]
    bytes = bytes[1..]
    if (padding_bits > 7) or ((bytes.length() == 0) and (padding_bits != 0)) or ((bytes.length() > 0) and ((bytes[bytes.length() - 1] & ((1 << padding_bits) - 1)) != 0)) {
        return false
    }
    out.bit_length = (bytes.length() * 8) - (padding_bits as integer)
    out.bytes = bytes
    return true
}

// ReadASN1BitStringAsBytes decodes an ASN.1 BIT STRING into out and advances. It is
// an error if the BIT STRING is not a whole number of bytes. It reports
// whether the read was successful.
export function (s: &StringValue).read_asn1_bit_string_as_bytes(out: &[byte]) -> boolean {
    let bytes: StringValue = nil
    if not s.read_asn1(&bytes, asn1::BIT_STRING) or (bytes.length() == 0) {
        return false
    }
    let padding_bits = bytes[0]
    if padding_bits != 0 {
        return false
    }
    *out = bytes[1..]
    return true
}

// ReadASN1Bytes reads the contents of a DER-encoded ASN.1 element (not including
// tag and length bytes) into out, and advances. The element must match the
// given tag. It reports whether the read was successful.
export function (s: &StringValue).read_asn1_bytes(out: &[byte], tag: asn1::Tag) -> boolean {
    return s.read_asn1((out as (&StringValue)), tag)
}

// ReadASN1 reads the contents of a DER-encoded ASN.1 element (not including
// tag and length bytes) into out, and advances. The element must match the
// given tag. It reports whether the read was successful.
//
// Tags greater than 30 are not supported (i.e. low-tag-number format only).
export function (s: &StringValue).read_asn1(out: &StringValue, tag: asn1::Tag) -> boolean {
    let t: asn1::Tag = 0
    if not s.read_any_asn1(out, &t) or (t != tag) {
        return false
    }
    return true
}

// ReadASN1Element reads the contents of a DER-encoded ASN.1 element (including
// tag and length bytes) into out, and advances. The element must match the
// given tag. It reports whether the read was successful.
//
// Tags greater than 30 are not supported (i.e. low-tag-number format only).
export function (s: &StringValue).read_asn1_element(out: &StringValue, tag: asn1::Tag) -> boolean {
    let t: asn1::Tag = 0
    if not s.read_any_asn1_element(out, &t) or (t != tag) {
        return false
    }
    return true
}

// ReadAnyASN1 reads the contents of a DER-encoded ASN.1 element (not including
// tag and length bytes) into out, sets outTag to its tag, and advances.
// It reports whether the read was successful.
//
// Tags greater than 30 are not supported (i.e. low-tag-number format only).
export function (s: &StringValue).read_any_asn1(out: &StringValue, out_tag: &asn1::Tag) -> boolean {
    return s.read_asn1_1(out, out_tag, true)
}

// ReadAnyASN1Element reads the contents of a DER-encoded ASN.1 element
// (including tag and length bytes) into out, sets outTag to is tag, and
// advances. It reports whether the read was successful.
//
// Tags greater than 30 are not supported (i.e. low-tag-number format only).
export function (s: &StringValue).read_any_asn1_element(out: &StringValue, out_tag: &asn1::Tag) -> boolean {
    return s.read_asn1_1(out, out_tag, false)
}

// PeekASN1Tag reports whether the next ASN.1 value on the string starts with
// the given tag.
export function (s: StringValue).peek_asn1_tag(tag: asn1::Tag) -> boolean {
    if s.length() == 0 {
        return false
    }
    return (s[0] as asn1::Tag) == tag
}

// SkipASN1 reads and discards an ASN.1 element with the given tag. It
// reports whether the operation was successful.
export function (s: &StringValue).skip_asn1(tag: asn1::Tag) -> boolean {
    let unused: StringValue = nil
    return s.read_asn1(&unused, tag)
}

// ReadOptionalASN1 attempts to read the contents of a DER-encoded ASN.1
// element (not including tag and length bytes) tagged with the given tag into
// out. It stores whether an element with the tag was found in outPresent,
// unless outPresent is nil. It reports whether the read was successful.
export function (s: &StringValue).read_optional_asn1(out: &StringValue, out_present: &boolean, tag: asn1::Tag) -> boolean {
    let present = s.peek_asn1_tag(tag)
    if out_present != nil {
        *out_present = present
    }
    if present and not s.read_asn1(out, tag) {
        return false
    }
    return true
}

// SkipOptionalASN1 advances s over an ASN.1 element with the given tag, or
// else leaves s unchanged. It reports whether the operation was successful.
export function (s: &StringValue).skip_optional_asn1(tag: asn1::Tag) -> boolean {
    if not s.peek_asn1_tag(tag) {
        return true
    }
    let unused: StringValue = nil
    return s.read_asn1(&unused, tag)
}

// ReadOptionalASN1Integer attempts to read an optional ASN.1 INTEGER explicitly
// tagged with tag into out and advances. If no element with a matching tag is
// present, it writes defaultValue into out instead. Otherwise, it behaves like
// ReadASN1Integer.
export function (s: &StringValue).read_optional_asn1_integer(out: any, tag: asn1::Tag, default_value: any) -> boolean {
    let present: boolean = false
    let i: StringValue = nil
    if not s.read_optional_asn1(&i, &present, tag) {
        return false
    }
    if not present {
        when out is {
            &integer | &int8 | &int16 | &int32 | &int64 | &uint | &uint8 | &uint16 | &uint32 | &uint64 | &[byte] => {
                reflect::value_of(out).elem().set(reflect::value_of(default_value))
            }
            &big::Int => {
                {
                    let (default_value_1, ok) = try_as<&big::Int>(default_value)
                    if ok {
                        assert_as<&big::Int>(out).set(default_value_1)
                    } else {
                        panic("out points to big.Int, but defaultValue does not")
                    }
                }
            }
            _ => {
                panic("invalid integer type")
            }
        }
        return true
    }
    if not i.read_asn1_integer(out) or not i.empty() {
        return false
    }
    return true
}

// ReadOptionalASN1OctetString attempts to read an optional ASN.1 OCTET STRING
// explicitly tagged with tag into out and advances. If no element with a
// matching tag is present, it sets "out" to nil instead. It reports
// whether the read was successful.
export function (s: &StringValue).read_optional_asn1_octet_string(out: &[byte], out_present: &boolean, tag: asn1::Tag) -> boolean {
    let present: boolean = false
    let child: StringValue = nil
    if not s.read_optional_asn1(&child, &present, tag) {
        return false
    }
    if out_present != nil {
        *out_present = present
    }
    if present {
        let oct: StringValue = nil
        if not child.read_asn1(&oct, asn1::OCTET_STRING) or not child.empty() {
            return false
        }
        *out = oct
    } else {
        *out = nil
    }
    return true
}

// ReadOptionalASN1Boolean attempts to read an optional ASN.1 BOOLEAN
// explicitly tagged with tag into out and advances. If no element with a
// matching tag is present, it sets "out" to defaultValue instead. It reports
// whether the read was successful.
export function (s: &StringValue).read_optional_asn1_boolean(out: &boolean, tag: asn1::Tag, default_value: boolean) -> boolean {
    let present: boolean = false
    let child: StringValue = nil
    if not s.read_optional_asn1(&child, &present, tag) {
        return false
    }
    if not present {
        *out = default_value
        return true
    }
    return child.read_asn1_boolean(out)
}

function (s: &StringValue).read_asn1_1(out: &StringValue, out_tag: &asn1::Tag, skip_header: boolean) -> boolean {
    if (*s).length() < 2 {
        return false
    }
    let (tag, len_byte) = ((*s)[0], (*s)[1])
    if (tag & 0x1f) == 0x1f {
        return false
    }
    if out_tag != nil {
        *out_tag = (tag as asn1::Tag)
    }
    let mutable length: uint32 = 0
    let mutable header_len: uint32 = 0
    if (len_byte & 0x80) == 0 {
        length = (len_byte as uint32) + 2
        header_len = 2
    } else {
        let len_len = len_byte & 0x7f
        let len32: uint32 = 0
        if (len_len == 0) or (len_len > 4) or ((*s).length() < ((2 + len_len) as integer)) {
            return false
        }
        let len_bytes = ((*s)[2..<2 + len_len] as StringValue)
        if not len_bytes.read_unsigned(&len32, (len_len as integer)) {
            return false
        }
        if len32 < 128 {
            return false
        }
        if (len32 >> ((len_len - 1) * 8)) == 0 {
            return false
        }
        header_len = 2 + (len_len as uint32)
        if (header_len + len32) < len32 {
            return false
        }
        length = header_len + len32
    }
    if ((length as integer) < 0) or not s.read_bytes((out as (&[byte])), (length as integer)) {
        return false
    }
    if skip_header and not out.skip((header_len as integer)) {
        panic("cryptobyte: internal error")
    }
    return true
}
