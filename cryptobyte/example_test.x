// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module cryptobyte_test

import errors
import fmt
import "golang.org/x/crypto/cryptobyte"
import "golang.org/x/crypto/cryptobyte/asn1"

export function example_string_length_prefixed() {
    let input = (([byte]) { 0, 12, 5, 'h', 'e', 'l', 'l', 'o', 5, 'w', 'o', 'r', 'l', 'd' } as cryptobyte::StringValue)
    let mutable result: [string] = nil
    let values: cryptobyte::StringValue = nil
    if not input.read_uint16_length_prefixed(&values) or not input.empty() {
        panic("bad format")
    }
    while not values.empty() {
        let value: cryptobyte::StringValue = nil
        if not values.read_uint8_length_prefixed(&value) {
            panic("bad format")
        }
        result = result.appending((value as string))
    }
    fmt::printf("%#v\n", result)
}

export function example_string_a_sn1() {
    let input = (([byte]) { 0x30, 12, 0xa6, 3, 2, 1, 2, 4, 5, 'h', 'e', 'l', 'l', 'o' } as cryptobyte::StringValue)
    let version: int64 = 0
    let data: cryptobyte::StringValue = nil
    let inner: cryptobyte::StringValue = nil
    let version_bytes: cryptobyte::StringValue = nil
    let have_version: boolean = false
    if not input.read_asn1(&inner, asn1::SEQUENCE) or not input.empty() or not inner.read_optional_asn1(&version_bytes, &have_version, (6 as asn1::Tag).constructed().context_specific()) or (have_version and not version_bytes.read_asn1_integer(&version)) or (have_version and not version_bytes.empty()) or not inner.read_asn1(&data, asn1::OCTET_STRING) or not inner.empty() {
        panic("bad format")
    }
    fmt::printf("haveVersion: %t, version: %d, data: %s\n", have_version, version, (data as string))
}

export function example_builder_a_sn1() {
    let version = (2 as int64)
    let data = ("hello" as [byte])
    const DEFAULT_VERSION = 0
    let b: cryptobyte::Builder = cryptobyte::Builder {}
    b.add_asn1(asn1::SEQUENCE, function(b_1: &cryptobyte::Builder) {
        if version != DEFAULT_VERSION {
            b_1.add_asn1((6 as asn1::Tag).constructed().context_specific(), function(b_2: &cryptobyte::Builder) {
                b_2.add_asn1_int64(version)
            })
        }
        b_1.add_asn1_octet_string(data)
    })
    let (result, err) = b.bytes()
    if err != nil {
        panic(err)
    }
    fmt::printf("%x\n", result)
}

export function example_builder_length_prefixed() {
    let input = ([string]) { "hello", "world" }
    let b: cryptobyte::Builder = cryptobyte::Builder {}
    b.add_uint16_length_prefixed(function(b_1: &cryptobyte::Builder) {
        for value in input {
            b_1.add_uint8_length_prefixed(function(b_2: &cryptobyte::Builder) {
                b_2.add_bytes((value as [byte]))
            })
        }
    })
    let (result, err) = b.bytes()
    if err != nil {
        panic(err)
    }
    fmt::printf("%x\n", result)
}

export function example_builder_length_prefix_overflow() {
    let too_large = ([byte])::with_length(256)
    let b: cryptobyte::Builder = cryptobyte::Builder {}
    b.add_uint8_length_prefixed(function(b_1: &cryptobyte::Builder) {
        b_1.add_bytes(too_large)
    })
    let (result, err) = b.bytes()
    fmt::printf("len=%d err=%s\n", result.length(), err)
}

export function example_builder_continuation_error_handling() {
    let b: cryptobyte::Builder = cryptobyte::Builder {}
    b.add_uint16_length_prefixed(function(b_1: &cryptobyte::Builder) {
        b_1.add_uint32(0)
        panic(cryptobyte::BuildError { err: errors::new("example error") })
    })
    let (result, err) = b.bytes()
    fmt::printf("len=%d err=%s\n", result.length(), err)
}
