// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module norm

struct ValueRange {
    value: uint16,
    lo: byte,
    hi: byte,
}

struct SparseBlocks {
    values: [ValueRange],
    offset: [uint16],
}

let nfc_sparse = SparseBlocks { values: nfc_sparse_values[..], offset: nfc_sparse_offset[..] }

let nfkc_sparse = SparseBlocks { values: nfkc_sparse_values[..], offset: nfkc_sparse_offset[..] }

let nfc_data = new_nfc_trie(0)
let nfkc_data = new_nfkc_trie(0)

// lookup determines the type of block n and looks up the value for b.
// For n < t.cutoff, the block is a simple lookup table. Otherwise, the block
// is a list of ranges with an accompanying value. Given a matching range r,
// the value for b is by r.value + (b - r.lo) * stride.
function (t: &SparseBlocks).lookup(n: uint32, b: byte) -> uint16 {
    let offset = t.offset[n]
    let header = t.values[offset]
    let mutable lo = offset + 1
    let mutable hi = lo + (header.lo as uint16)
    while lo < hi {
        let m = lo + ((hi - lo) / 2)
        let r = t.values[m]
        if (r.lo <= b) and (b <= r.hi) {
            return r.value + (((b - r.lo) as uint16) * header.value)
        }
        if b < r.lo {
            hi = m
        } else {
            lo = m + 1
        }
    }
    return 0
}
