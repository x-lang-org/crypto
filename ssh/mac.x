// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import crypto.fips140
import crypto.hmac
import crypto.sha1
import crypto.sha256
import crypto.sha512
import hash
import slices

struct MacMode {
    key_size: integer,
    etm: boolean,
    new: (key: [byte]) -> hash::Hash,
}

// truncatingMAC wraps around a hash.Hash and truncates the output digest to
// a given size.
struct TruncatingMAC {
    length: integer,
    hmac: hash::Hash,
}

export function (t: TruncatingMAC).write(data: [byte]) -> (integer, Error) {
    return t.hmac.write(data)
}

export function (t: TruncatingMAC).sum(in: [byte]) -> [byte] {
    let out = t.hmac.sum(in)
    return out[..<in.length() + t.length]
}

export function (t: TruncatingMAC).reset() {
    t.hmac.reset()
}

export function (t: TruncatingMAC).size() -> integer {
    return t.length
}

export function (t: TruncatingMAC).block_size() -> integer {
    return t.hmac.block_size()
}

// macModes defines the supported MACs. MACs not included are not supported
// and will not be negotiated, even if explicitly configured. When FIPS mode is
// enabled, only FIPS-approved algorithms are included.
let mutable mac_modes = ({string: &MacMode})::new()

function init() {
    mac_modes[HMACSHA512_ETM] = &MacMode { key_size: 64, etm: true, new: function(key: [byte]) -> hash::Hash {
        return hmac::new(sha512::new, key)
    } }
    mac_modes[HMACSHA256_ETM] = &MacMode { key_size: 32, etm: true, new: function(key_1: [byte]) -> hash::Hash {
        return hmac::new(sha256::new, key_1)
    } }
    mac_modes[HMACSHA512] = &MacMode { key_size: 64, etm: false, new: function(key_2: [byte]) -> hash::Hash {
        return hmac::new(sha512::new, key_2)
    } }
    mac_modes[HMACSHA256] = &MacMode { key_size: 32, etm: false, new: function(key_3: [byte]) -> hash::Hash {
        return hmac::new(sha256::new, key_3)
    } }
    if fips140::enabled() {
        default_ma_cs = slices::delete_func(default_ma_cs, function(algo: string) -> boolean {
            let (_, ok) = mac_modes[algo]
            return not ok
        })
        return
    }
    mac_modes[HMACSHA1] = &MacMode { key_size: 20, etm: false, new: function(key_4: [byte]) -> hash::Hash {
        return hmac::new(sha1::new, key_4)
    } }
    mac_modes[INSECURE_HMACSHA196] = &MacMode { key_size: 20, etm: false, new: function(key_5: [byte]) -> hash::Hash {
        return TruncatingMAC { length: 12, hmac: hmac::new(sha1::new, key_5) }
    } }
}
