// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module blake2b

import crypto
import hash

function init() {
    let new_hash256 = function() -> hash::Hash {
        let (h, _) = new256(nil)
        return h
    }
    let new_hash384 = function() -> hash::Hash {
        let (h_1, _) = new384(nil)
        return h_1
    }
    let new_hash512 = function() -> hash::Hash {
        let (h_2, _) = new512(nil)
        return h_2
    }
    crypto::register_hash(crypto::BLAKE2B_256, new_hash256)
    crypto::register_hash(crypto::BLAKE2B_384, new_hash384)
    crypto::register_hash(crypto::BLAKE2B_512, new_hash512)
}
