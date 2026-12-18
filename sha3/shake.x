// Copyright 2014 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module sha3

import crypto.sha3
import hash
import io

// ShakeHash defines the interface to hash functions that support
// arbitrary-length output. When used as a plain [hash.Hash], it
// produces minimum-length outputs that provide full-strength generic
// security.
export interface ShakeHash extends hash::Hash, io::Reader {
    function clone() -> ShakeHash
}

// NewShake128 creates a new SHAKE128 variable-output-length ShakeHash.
// Its generic security strength is 128 bits against all attacks if at
// least 32 bytes of its output are used.
export function new_shake128() -> ShakeHash {
    return &ShakeWrapper { SHAKE: sha3::new_shake128(), output_len: 32, squeezing: false, new_shake: sha3::new_shake128 }
}

// NewShake256 creates a new SHAKE256 variable-output-length ShakeHash.
// Its generic security strength is 256 bits against all attacks if
// at least 64 bytes of its output are used.
export function new_shake256() -> ShakeHash {
    return &ShakeWrapper { SHAKE: sha3::new_shake256(), output_len: 64, squeezing: false, new_shake: sha3::new_shake256 }
}

// NewCShake128 creates a new instance of cSHAKE128 variable-output-length ShakeHash,
// a customizable variant of SHAKE128.
// N is used to define functions based on cSHAKE, it can be empty when plain cSHAKE is
// desired. S is a customization byte string used for domain separation - two cSHAKE
// computations on same input with different S yield unrelated outputs.
// When N and S are both empty, this is equivalent to NewShake128.
export function new_c_shake128(n: [byte], s: [byte]) -> ShakeHash {
    return &ShakeWrapper { SHAKE: sha3::new_cshake128(n, s), output_len: 32, squeezing: false, new_shake: function() -> &sha3::SHAKE {
        return sha3::new_cshake128(n, s)
    } }
}

// NewCShake256 creates a new instance of cSHAKE256 variable-output-length ShakeHash,
// a customizable variant of SHAKE256.
// N is used to define functions based on cSHAKE, it can be empty when plain cSHAKE is
// desired. S is a customization byte string used for domain separation - two cSHAKE
// computations on same input with different S yield unrelated outputs.
// When N and S are both empty, this is equivalent to NewShake256.
export function new_c_shake256(n: [byte], s: [byte]) -> ShakeHash {
    return &ShakeWrapper { SHAKE: sha3::new_cshake256(n, s), output_len: 64, squeezing: false, new_shake: function() -> &sha3::SHAKE {
        return sha3::new_cshake256(n, s)
    } }
}

// ShakeSum128 writes an arbitrary-length digest of data into hash.
export function shake_sum128(hash_1: [byte], data: [byte]) {
    let h = new_shake128()
    h.write(data)
    h.read(hash_1)
}

// ShakeSum256 writes an arbitrary-length digest of data into hash.
export function shake_sum256(hash_1: [byte], data: [byte]) {
    let h = new_shake256()
    h.write(data)
    h.read(hash_1)
}

// shakeWrapper adds the Size, Sum, and Clone methods to a sha3.SHAKE
// to implement the ShakeHash interface.
struct ShakeWrapper {
    export &sha3::SHAKE,
    output_len: integer,
    squeezing: boolean,
    new_shake: () -> &sha3::SHAKE,
}

export function (mutable w: &ShakeWrapper).read(p: [byte]) -> (integer, Error) {
    w.squeezing = true
    return w.SHAKE.read(p)
}

export function (w: &ShakeWrapper).clone() -> ShakeHash {
    let s = w.new_shake()
    let (b, err) = w.marshal_binary()
    if err != nil {
        panic(err)
    }
    {
        let err_1 = s.unmarshal_binary(b)
        if err_1 != nil {
            panic(err_1)
        }
    }
    return &ShakeWrapper { SHAKE: s, output_len: w.output_len, squeezing: w.squeezing, new_shake: w.new_shake }
}

export function (w: &ShakeWrapper).size() -> integer {
    return w.output_len
}

export function (w: &ShakeWrapper).sum(b: [byte]) -> [byte] {
    if w.squeezing {
        panic("sha3: Sum after Read")
    }
    let out = ([byte])::with_length(w.output_len)
    let s = w.clone()
    s.read(out)
    return b.extend(out)
}
