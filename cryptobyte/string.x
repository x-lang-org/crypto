// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package cryptobyte contains types that help with parsing and constructing
// length-prefixed, binary messages, including ASN.1 DER. (The asn1 subpackage
// contains useful ASN.1 constants.)
//
// The String type is for parsing. It wraps a []byte slice and provides helper
// functions for consuming structures, value by value.
//
// The Builder type is for constructing messages. It providers helper functions
// for appending values and also for appending length-prefixed submessages –
// without having to worry about calculating the length prefix ahead of time.
//
// See the documentation and examples for the Builder and String types to get
// started.

module cryptobyte

// String represents a string of bytes. It provides methods for parsing
// fixed-length and length-prefixed values from it.
export type StringValue = [byte]

// read advances a String by n bytes and returns them. If less than n bytes
// remain, it returns nil.
function (s: &StringValue).read(n: integer) -> [byte] {
    if ((*s).length() < n) or (n < 0) {
        return nil
    }
    let v = (*s)[..<n]
    *s = (*s)[n..]
    return v
}

// Skip advances the String by n byte and reports whether it was successful.
export function (s: &StringValue).skip(n: integer) -> boolean {
    return s.read(n) != nil
}

// ReadUint8 decodes an 8-bit value into out and advances over it.
// It reports whether the read was successful.
export function (s: &StringValue).read_uint8(out: &uint8) -> boolean {
    let v = s.read(1)
    if v == nil {
        return false
    }
    *out = (v[0] as uint8)
    return true
}

// ReadUint16 decodes a big-endian, 16-bit value into out and advances over it.
// It reports whether the read was successful.
export function (s: &StringValue).read_uint16(out: &uint16) -> boolean {
    let v = s.read(2)
    if v == nil {
        return false
    }
    *out = ((v[0] as uint16) << 8) | (v[1] as uint16)
    return true
}

// ReadUint24 decodes a big-endian, 24-bit value into out and advances over it.
// It reports whether the read was successful.
export function (s: &StringValue).read_uint24(out: &uint32) -> boolean {
    let v = s.read(3)
    if v == nil {
        return false
    }
    *out = ((v[0] as uint32) << 16) | ((v[1] as uint32) << 8) | (v[2] as uint32)
    return true
}

// ReadUint32 decodes a big-endian, 32-bit value into out and advances over it.
// It reports whether the read was successful.
export function (s: &StringValue).read_uint32(out: &uint32) -> boolean {
    let v = s.read(4)
    if v == nil {
        return false
    }
    *out = ((v[0] as uint32) << 24) | ((v[1] as uint32) << 16) | ((v[2] as uint32) << 8) | (v[3] as uint32)
    return true
}

// ReadUint48 decodes a big-endian, 48-bit value into out and advances over it.
// It reports whether the read was successful.
export function (s: &StringValue).read_uint48(out: &uint64) -> boolean {
    let v = s.read(6)
    if v == nil {
        return false
    }
    *out = ((v[0] as uint64) << 40) | ((v[1] as uint64) << 32) | ((v[2] as uint64) << 24) | ((v[3] as uint64) << 16) | ((v[4] as uint64) << 8) | (v[5] as uint64)
    return true
}

// ReadUint64 decodes a big-endian, 64-bit value into out and advances over it.
// It reports whether the read was successful.
export function (s: &StringValue).read_uint64(out: &uint64) -> boolean {
    let v = s.read(8)
    if v == nil {
        return false
    }
    *out = ((v[0] as uint64) << 56) | ((v[1] as uint64) << 48) | ((v[2] as uint64) << 40) | ((v[3] as uint64) << 32) | ((v[4] as uint64) << 24) | ((v[5] as uint64) << 16) | ((v[6] as uint64) << 8) | (v[7] as uint64)
    return true
}

function (s: &StringValue).read_unsigned(out: &uint32, length: integer) -> boolean {
    let v = s.read(length)
    if v == nil {
        return false
    }
    let mutable result: uint32 = 0
    {
        let mutable i = 0
        while i < length {
            result <<= 8
            result |= (v[i] as uint32)
            i += 1
        }
    }
    *out = result
    return true
}

function (s: &StringValue).read_length_prefixed(len_len: integer, out_child: &StringValue) -> boolean {
    let len_bytes = s.read(len_len)
    if len_bytes == nil {
        return false
    }
    let mutable length: uint32 = 0
    for b in len_bytes {
        length = length << 8
        length = length | (b as uint32)
    }
    let v = s.read((length as integer))
    if v == nil {
        return false
    }
    *out_child = v
    return true
}

// ReadUint8LengthPrefixed reads the content of an 8-bit length-prefixed value
// into out and advances over it. It reports whether the read was successful.
export function (s: &StringValue).read_uint8_length_prefixed(out: &StringValue) -> boolean {
    return s.read_length_prefixed(1, out)
}

// ReadUint16LengthPrefixed reads the content of a big-endian, 16-bit
// length-prefixed value into out and advances over it. It reports whether the
// read was successful.
export function (s: &StringValue).read_uint16_length_prefixed(out: &StringValue) -> boolean {
    return s.read_length_prefixed(2, out)
}

// ReadUint24LengthPrefixed reads the content of a big-endian, 24-bit
// length-prefixed value into out and advances over it. It reports whether
// the read was successful.
export function (s: &StringValue).read_uint24_length_prefixed(out: &StringValue) -> boolean {
    return s.read_length_prefixed(3, out)
}

// ReadBytes reads n bytes into out and advances over them. It reports
// whether the read was successful.
export function (s: &StringValue).read_bytes(out: &[byte], n: integer) -> boolean {
    let v = s.read(n)
    if v == nil {
        return false
    }
    *out = v
    return true
}

// CopyBytes copies len(out) bytes into out and advances over them. It reports
// whether the copy operation was successful
export function (s: &StringValue).copy_bytes(out: [byte]) -> boolean {
    let n = out.length()
    let v = s.read(n)
    if v == nil {
        return false
    }
    return out.copy_from(v) == n
}

// Empty reports whether the string does not contain any bytes.
export function (s: StringValue).empty() -> boolean {
    return s.length() == 0
}
