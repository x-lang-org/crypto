// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module blake2b

import encoding.binary
import errors
import io

// XOF defines the interface to hash functions that
// support arbitrary-length output.
//
// New callers should prefer the standard library [hash.XOF].
export interface XOF extends io::Writer, io::Reader {
    function clone() -> XOF
    function reset()
}

// OutputLengthUnknown can be used as the size argument to NewXOF to indicate
// the length of the output is not known in advance.
export const OUTPUT_LENGTH_UNKNOWN = 0

// magicUnknownOutputLength is a magic value for the output size that indicates
// an unknown number of output bytes.
const MAGIC_UNKNOWN_OUTPUT_LENGTH = (1 << 32) - 1

// maxOutputLength is the absolute maximum number of bytes to produce when the
// number of output bytes is unknown.
const MAX_OUTPUT_LENGTH = (1 << 32) * 64

// NewXOF creates a new variable-output-length hash. The hash either produce a
// known number of bytes (1 <= size < 2**32-1), or an unknown number of bytes
// (size == OutputLengthUnknown). In the latter case, an absolute limit of
// 256GiB applies.
//
// A non-nil key turns the hash into a MAC. The key must between
// zero and 32 bytes long.
//
// The result can be safely interface-upgraded to [hash.XOF].
export function new_xof(mutable size: uint32, key: [byte]) -> (XOF, Error) {
    if key.length() > SIZE {
        return (nil, err_key_size)
    }
    if size == MAGIC_UNKNOWN_OUTPUT_LENGTH {
        return (nil, errors::new("blake2b: XOF length too large"))
    }
    if size == OUTPUT_LENGTH_UNKNOWN {
        size = MAGIC_UNKNOWN_OUTPUT_LENGTH
    }
    let x = &Xof { d: Digest { size_field: SIZE, key_len: key.length() }, length: size }
    x.d.key[..].copy_from(key)
    x.reset()
    return (x, nil)
}

struct Xof {
    d: Digest,
    length: uint32,
    remaining: uint64,
    cfg: [byte; SIZE],
    root: [byte; SIZE],
    block: [byte; SIZE],
    offset: integer,
    node_offset: uint32,
    read_mode: boolean,
}

export function (x: &Xof).write(p: [byte]) -> (integer, Error) {
    if x.read_mode {
        panic("blake2b: write to XOF after read")
    }
    return x.d.write(p)
}

export function (x: &Xof).clone() -> XOF {
    let clone = *x
    return &clone
}

export function (x: &Xof).block_size() -> integer {
    return x.d.block_size()
}

export function (mutable x: &Xof).reset() {
    x.cfg[0] = (SIZE as byte)
    binary::little_endian.put_uint32(x.cfg[4..], (SIZE as uint32))
    binary::little_endian.put_uint32(x.cfg[12..], x.length)
    x.cfg[17] = (SIZE as byte)
    x.d.reset()
    x.d.h[1] ^= (x.length as uint64) << 32
    x.remaining = (x.length as uint64)
    if x.remaining == MAGIC_UNKNOWN_OUTPUT_LENGTH {
        x.remaining = MAX_OUTPUT_LENGTH
    }
    (x.offset, x.node_offset) = (0, 0)
    x.read_mode = false
}

export function (mutable x: &Xof).read(mutable p: [byte]) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    if not x.read_mode {
        x.d.finalize(&x.root)
        x.read_mode = true
    }
    if x.remaining == 0 {
        return (0, io::eof)
    }
    n = p.length()
    if (n as uint64) > x.remaining {
        n = (x.remaining as integer)
        p = p[..<n]
    }
    if x.offset > 0 {
        let block_remaining = SIZE - x.offset
        if n < block_remaining {
            x.offset += p.copy_from(x.block[x.offset..])
            x.remaining -= (n as uint64)
            return (n, nil)
        }
        p.copy_from(x.block[x.offset..])
        p = p[block_remaining..]
        x.offset = 0
        x.remaining -= (block_remaining as uint64)
    }
    while p.length() >= SIZE {
        binary::little_endian.put_uint32(x.cfg[8..], x.node_offset)
        x.node_offset += 1
        x.d.init_config(&x.cfg)
        x.d.write(x.root[..])
        x.d.finalize(&x.block)
        p.copy_from(x.block[..])
        p = p[SIZE..]
        x.remaining -= (SIZE as uint64)
    }
    {
        let todo = p.length()
        if todo > 0 {
            if x.remaining < (SIZE as uint64) {
                x.cfg[0] = (x.remaining as byte)
            }
            binary::little_endian.put_uint32(x.cfg[8..], x.node_offset)
            x.node_offset += 1
            x.d.init_config(&x.cfg)
            x.d.write(x.root[..])
            x.d.finalize(&x.block)
            x.offset = p.copy_from(x.block[..<todo])
            x.remaining -= (todo as uint64)
        }
    }
    return (n, nil)
}

function (mutable d: &Digest).init_config(cfg: &[byte; SIZE]) {
    (d.offset, d.c[0], d.c[1]) = (0, 0, 0)
    for i in 0..<d.h.length() {
        d.h[i] = iv[i] ^ binary::little_endian.uint64(cfg[i * 8..])
    }
}
