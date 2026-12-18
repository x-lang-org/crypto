// Copyright 2014 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module sha3

import crypto.subtle
import encoding.binary
import errors
import hash
import unsafe
import "golang.org/x/sys/cpu"

const DSBYTE_KECCAK = 0b00000001
// rateK[c] is the rate in bytes for Keccak[c] where c is the capacity in
// bits. Given the sponge size is 1600 bits, the rate is 1600 - c bits.
const RATE_K256 = (1600 - 256) / 8
const RATE_K512 = (1600 - 512) / 8
const RATE_K1024 = (1600 - 1024) / 8

// NewLegacyKeccak256 creates a new Keccak-256 hash.
//
// Only use this function if you require compatibility with an existing cryptosystem
// that uses non-standard padding. All other users should use New256 instead.
export function new_legacy_keccak256() -> hash::Hash {
    return &State { rate: RATE_K512, output_len: 32, dsbyte: DSBYTE_KECCAK }
}

// NewLegacyKeccak512 creates a new Keccak-512 hash.
//
// Only use this function if you require compatibility with an existing cryptosystem
// that uses non-standard padding. All other users should use New512 instead.
export function new_legacy_keccak512() -> hash::Hash {
    return &State { rate: RATE_K1024, output_len: 64, dsbyte: DSBYTE_KECCAK }
}

// spongeDirection indicates the direction bytes are flowing through the sponge.
type SpongeDirection = integer

// spongeAbsorbing indicates that the sponge is absorbing input.
const SPONGE_ABSORBING: SpongeDirection = 0
// spongeSqueezing indicates that the sponge is being squeezed.
const SPONGE_SQUEEZING: SpongeDirection = 1

struct State {
    a: [byte; 1600 / 8],
    n: integer,
    rate: integer,
    dsbyte: byte,
    output_len: integer,
    state: SpongeDirection,
}

// BlockSize returns the rate of sponge underlying this hash function.
export function (d: &State).block_size() -> integer {
    return d.rate
}

// Size returns the output size of the hash function in bytes.
export function (d: &State).size() -> integer {
    return d.output_len
}

// Reset clears the internal state by zeroing the sponge state and
// the buffer indexes, and setting Sponge.state to absorbing.
export function (mutable d: &State).reset() {
    for i in 0..<d.a.length() {
        d.a[i] = 0
    }
    d.state = SPONGE_ABSORBING
    d.n = 0
}

function (d: &State).clone_1() -> &State {
    let ret = *d
    return &ret
}

// permute applies the KeccakF-1600 permutation.
function (mutable d: &State).permute() {
    let mutable a: &[uint64; 25] = nil
    if cpu::IS_BIG_ENDIAN {
        a = new(([uint64; 25])::zero())
        for i in 0..<a.length() {
            a[i] = binary::little_endian.uint64(d.a[i * 8..])
        }
    } else {
        a = (((&d.a) as unsafe::Pointer) as (&[uint64; 25]))
    }
    keccak_f1600(a)
    d.n = 0
    if cpu::IS_BIG_ENDIAN {
        for i_1 in 0..<a.length() {
            binary::little_endian.put_uint64(d.a[i_1 * 8..], a[i_1])
        }
    }
}

// pads appends the domain separation bits in dsbyte, applies
// the multi-bitrate 10..1 padding rule, and permutes the state.
function (mutable d: &State).pad_and_permute() {
    d.a[d.n] ^= d.dsbyte
    d.a[d.rate - 1] ^= 0x80
    d.permute()
    d.state = SPONGE_SQUEEZING
}

// Write absorbs more data into the hash's state. It panics if any
// output has already been read.
export function (mutable d: &State).write(mutable p: [byte]) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    if d.state != SPONGE_ABSORBING {
        panic("sha3: Write after Read")
    }
    n = p.length()
    while p.length() > 0 {
        let x = subtle::xor_bytes(d.a[d.n..<d.rate], d.a[d.n..<d.rate], p)
        d.n += x
        p = p[x..]
        if d.n == d.rate {
            d.permute()
        }
    }
    return (n, nil)
}

// Read squeezes an arbitrary number of bytes from the sponge.
export function (mutable d: &State).read(mutable out: [byte]) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    if d.state == SPONGE_ABSORBING {
        d.pad_and_permute()
    }
    n = out.length()
    while out.length() > 0 {
        if d.n == d.rate {
            d.permute()
        }
        let x = out.copy_from(d.a[d.n..<d.rate])
        d.n += x
        out = out[x..]
    }
    return (n, nil)
}

// Sum applies padding to the hash state and then squeezes out the desired
// number of output bytes. It panics if any output has already been read.
export function (d: &State).sum(in: [byte]) -> [byte] {
    if d.state != SPONGE_ABSORBING {
        panic("sha3: Sum after Read")
    }
    let dup = d.clone_1()
    let hash_1 = ([byte])::with_length_and_capacity(dup.output_len, 64)
    dup.read(hash_1)
    return in.extend(hash_1)
}

const MAGIC_KECCAK = "sha\x0b"
// magic || rate || main state || n || sponge direction
const MARSHALED_SIZE = MAGIC_KECCAK.length() + 1 + 200 + 1 + 1

export function (d: &State).marshal_binary() -> ([byte], Error) {
    return d.append_binary(([byte])::with_capacity(MARSHALED_SIZE))
}

export function (d: &State).append_binary(mutable b: [byte]) -> ([byte], Error) {
    when d.dsbyte is {
        DSBYTE_KECCAK => {
            b = b.extend(MAGIC_KECCAK)
        }
        _ => {
            panic("unknown dsbyte")
        }
    }
    b = b.appending((d.rate as byte))
    b = b.extend(d.a[..])
    b = b.appending_all([(d.n as byte), (d.state as byte)])
    return (b, nil)
}

export function (mutable d: &State).unmarshal_binary(mutable b: [byte]) -> Error {
    if b.length() != MARSHALED_SIZE {
        return errors::new("sha3: invalid hash state")
    }
    let magic = (b[..<MAGIC_KECCAK.length()] as string)
    b = b[MAGIC_KECCAK.length()..]
    when {
        ((magic == MAGIC_KECCAK) and (d.dsbyte == DSBYTE_KECCAK)) => {
        }
        _ => {
            return errors::new("sha3: invalid hash state identifier")
        }
    }
    let rate = (b[0] as integer)
    b = b[1..]
    if rate != d.rate {
        return errors::new("sha3: invalid hash state function")
    }
    d.a[..].copy_from(b)
    b = b[d.a.length()..]
    let (n, state) = ((b[0] as integer), (b[1] as SpongeDirection))
    if n > d.rate {
        return errors::new("sha3: invalid hash state")
    }
    d.n = n
    if (state != SPONGE_ABSORBING) and (state != SPONGE_SQUEEZING) {
        return errors::new("sha3: invalid hash state")
    }
    d.state = state
    return nil
}
