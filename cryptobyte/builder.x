// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module cryptobyte

import errors
import fmt

// A Builder builds byte strings from fixed-length and length-prefixed values.
// Builders either allocate space as needed, or are ‘fixed’, which means that
// they write into a given buffer and produce an error if it's exhausted.
//
// The zero value is a usable Builder that allocates space as needed.
//
// Simple values are marshaled and appended to a Builder using methods on the
// Builder. Length-prefixed values are marshaled by providing a
// BuilderContinuation, which is a function that writes the inner contents of
// the value to a given Builder. See the documentation for BuilderContinuation
// for details.
export struct Builder {
    err: Error,
    result: [byte],
    fixed_size: boolean,
    child: &Builder,
    offset: integer,
    pending_len_len: integer,
    pending_is_asn1: boolean,
    in_continuation: &boolean,
}

// NewBuilder creates a Builder that appends its output to the given buffer.
// Like append(), the slice will be reallocated if its capacity is exceeded.
// Use Bytes to get the final buffer.
export function new_builder(buffer: [byte]) -> &Builder {
    return &Builder { result: buffer }
}

// NewFixedBuilder creates a Builder that appends its output into the given
// buffer. This builder does not reallocate the output buffer. Writes that
// would exceed the buffer's capacity are treated as an error.
export function new_fixed_builder(buffer: [byte]) -> &Builder {
    return &Builder { result: buffer, fixed_size: true }
}

// SetError sets the value to be returned as the error from Bytes. Writes
// performed after calling SetError are ignored.
export function (mutable b: &Builder).set_error(err: Error) {
    b.err = err
}

// Bytes returns the bytes written by the builder or an error if one has
// occurred during building.
export function (b: &Builder).bytes() -> ([byte], Error) {
    if b.err != nil {
        return (nil, b.err)
    }
    return (b.result[b.offset..], nil)
}

// BytesOrPanic returns the bytes written by the builder or panics if an error
// has occurred during building.
export function (b: &Builder).bytes_or_panic() -> [byte] {
    if b.err != nil {
        panic(b.err)
    }
    return b.result[b.offset..]
}

// AddUint8 appends an 8-bit value to the byte string.
export function (b: &Builder).add_uint8(v: uint8) {
    b.add((v as byte))
}

// AddUint16 appends a big-endian, 16-bit value to the byte string.
export function (b: &Builder).add_uint16(v: uint16) {
    b.add(((v >> 8) as byte), (v as byte))
}

// AddUint24 appends a big-endian, 24-bit value to the byte string. The highest
// byte of the 32-bit input value is silently truncated.
export function (b: &Builder).add_uint24(v: uint32) {
    b.add(((v >> 16) as byte), ((v >> 8) as byte), (v as byte))
}

// AddUint32 appends a big-endian, 32-bit value to the byte string.
export function (b: &Builder).add_uint32(v: uint32) {
    b.add(((v >> 24) as byte), ((v >> 16) as byte), ((v >> 8) as byte), (v as byte))
}

// AddUint48 appends a big-endian, 48-bit value to the byte string.
export function (b: &Builder).add_uint48(v: uint64) {
    b.add(((v >> 40) as byte), ((v >> 32) as byte), ((v >> 24) as byte), ((v >> 16) as byte), ((v >> 8) as byte), (v as byte))
}

// AddUint64 appends a big-endian, 64-bit value to the byte string.
export function (b: &Builder).add_uint64(v: uint64) {
    b.add(((v >> 56) as byte), ((v >> 48) as byte), ((v >> 40) as byte), ((v >> 32) as byte), ((v >> 24) as byte), ((v >> 16) as byte), ((v >> 8) as byte), (v as byte))
}

// AddBytes appends a sequence of bytes to the byte string.
export function (b: &Builder).add_bytes(v: [byte]) {
    b.add(v...)
}

// BuilderContinuation is a continuation-passing interface for building
// length-prefixed byte sequences. Builder methods for length-prefixed
// sequences (AddUint8LengthPrefixed etc) will invoke the BuilderContinuation
// supplied to them. The child builder passed to the continuation can be used
// to build the content of the length-prefixed sequence. For example:
//
//	parent := cryptobyte.NewBuilder()
//	parent.AddUint8LengthPrefixed(func (child *Builder) {
//	  child.AddUint8(42)
//	  child.AddUint8LengthPrefixed(func (grandchild *Builder) {
//	    grandchild.AddUint8(5)
//	  })
//	})
//
// It is an error to write more bytes to the child than allowed by the reserved
// length prefix. After the continuation returns, the child must be considered
// invalid, i.e. users must not store any copies or references of the child
// that outlive the continuation.
//
// If the continuation panics with a value of type BuildError then the inner
// error will be returned as the error from Bytes. If the child panics
// otherwise then Bytes will repanic with the same value.
export type BuilderContinuation = (child: &Builder) -> unit

// BuildError wraps an error. If a BuilderContinuation panics with this value,
// the panic will be recovered and the inner error will be returned from
// Builder.Bytes.
export struct BuildError {
    export err: Error `json:"Err" xml:"Err,xdefault"`,
}

// AddUint8LengthPrefixed adds a 8-bit length-prefixed byte sequence.
export function (b: &Builder).add_uint8_length_prefixed(f: BuilderContinuation) {
    b.add_length_prefixed(1, false, f)
}

// AddUint16LengthPrefixed adds a big-endian, 16-bit length-prefixed byte sequence.
export function (b: &Builder).add_uint16_length_prefixed(f: BuilderContinuation) {
    b.add_length_prefixed(2, false, f)
}

// AddUint24LengthPrefixed adds a big-endian, 24-bit length-prefixed byte sequence.
export function (b: &Builder).add_uint24_length_prefixed(f: BuilderContinuation) {
    b.add_length_prefixed(3, false, f)
}

// AddUint32LengthPrefixed adds a big-endian, 32-bit length-prefixed byte sequence.
export function (b: &Builder).add_uint32_length_prefixed(f: BuilderContinuation) {
    b.add_length_prefixed(4, false, f)
}

function (mutable b: &Builder).call_continuation(f: BuilderContinuation, arg: &Builder) {
    if not *b.in_continuation {
        *b.in_continuation = true
        defer function() {
            *b.in_continuation = false
            let r = recover()
            if r == nil {
                return
            }
            {
                let (build_error, ok) = try_as<BuildError>(r)
                if ok {
                    b.err = build_error.err
                } else {
                    panic(r)
                }
            }
        }()
    }
    f(arg)
}

function (mutable b: &Builder).add_length_prefixed(len_len: integer, is_asn1: boolean, f: BuilderContinuation) {
    if b.err != nil {
        return
    }
    let offset = b.result.length()
    b.add(([byte])::with_length(len_len)...)
    if b.in_continuation == nil {
        b.in_continuation = new(boolean)
    }
    b.child = &Builder { result: b.result, fixed_size: b.fixed_size, offset: offset, pending_len_len: len_len, pending_is_asn1: is_asn1, in_continuation: b.in_continuation }
    b.call_continuation(f, b.child)
    b.flush_child()
    if b.child != nil {
        panic("cryptobyte: internal error")
    }
}

function (mutable b: &Builder).flush_child() {
    if b.child == nil {
        return
    }
    b.child.flush_child()
    let mutable child = b.child
    b.child = nil
    if child.err != nil {
        b.err = child.err
        return
    }
    let mutable length = child.result.length() - child.pending_len_len - child.offset
    if length < 0 {
        panic("cryptobyte: internal error")
    }
    if child.pending_is_asn1 {
        if child.pending_len_len != 1 {
            panic("cryptobyte: internal error")
        }
        let mutable len_len: uint8 = 0
        let mutable len_byte: uint8 = 0
        if (length as int64) > 0xfffffffe {
            b.err = errors::new("pending ASN.1 child too long")
            return
        } else if length > 0xffffff {
            len_len = 5
            len_byte = 0x80 | 4
        } else if length > 0xffff {
            len_len = 4
            len_byte = 0x80 | 3
        } else if length > 0xff {
            len_len = 3
            len_byte = 0x80 | 2
        } else if length > 0x7f {
            len_len = 2
            len_byte = 0x80 | 1
        } else {
            len_len = 1
            len_byte = (length as uint8)
            length = 0
        }
        child.result[child.offset] = len_byte
        let extra_bytes = ((len_len - 1) as integer)
        if extra_bytes != 0 {
            child.add(([byte])::with_length(extra_bytes)...)
            let child_start = child.offset + child.pending_len_len
            child.result[child_start + extra_bytes..].copy_from(child.result[child_start..])
        }
        child.offset += 1
        child.pending_len_len = extra_bytes
    }
    let mutable l = length
    {
        let mutable i = child.pending_len_len - 1
        while i >= 0 {
            child.result[child.offset + i] = (l as uint8)
            l >>= 8
            i -= 1
        }
    }
    if l != 0 {
        b.err = fmt::errorf("cryptobyte: pending child length %d exceeds %d-byte length prefix", length, child.pending_len_len)
        return
    }
    if b.fixed_size and (&b.result[0] != &child.result[0]) {
        panic("cryptobyte: BuilderContinuation reallocated a fixed-size buffer")
    }
    b.result = child.result
}

function (mutable b: &Builder).add(bytes: [byte]...) {
    if b.err != nil {
        return
    }
    if b.child != nil {
        panic("cryptobyte: attempted write while child is pending")
    }
    if (b.result.length() + bytes.length()) < bytes.length() {
        b.err = errors::new("cryptobyte: length overflow")
    }
    if b.fixed_size and ((b.result.length() + bytes.length()) > b.result.capacity()) {
        b.err = errors::new("cryptobyte: Builder is exceeding its fixed-size buffer")
        return
    }
    b.result = b.result.extend(bytes)
}

// Unwrite rolls back non-negative n bytes written directly to the Builder.
// An attempt by a child builder passed to a continuation to unwrite bytes
// from its parent will panic.
export function (mutable b: &Builder).unwrite(n: integer) {
    if b.err != nil {
        return
    }
    if b.child != nil {
        panic("cryptobyte: attempted unwrite while child is pending")
    }
    let length = b.result.length() - b.pending_len_len - b.offset
    if length < 0 {
        panic("cryptobyte: internal error")
    }
    if n < 0 {
        panic("cryptobyte: attempted to unwrite negative number of bytes")
    }
    if n > length {
        panic("cryptobyte: attempted to unwrite more than was written")
    }
    b.result = b.result[..<b.result.length() - n]
}

// A MarshalingValue marshals itself into a Builder.
export interface MarshalingValue {
    function marshal(b: &Builder) -> Error
}

// AddValue calls Marshal on v, passing a pointer to the builder to append to.
// If Marshal returns an error, it is set on the Builder so that subsequent
// appends don't have an effect.
export function (mutable b: &Builder).add_value(v: MarshalingValue) {
    let err = v.marshal(b)
    if err != nil {
        b.err = err
    }
}
