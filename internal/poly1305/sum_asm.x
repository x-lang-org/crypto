// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build gc && !purego && (amd64 || loong64 || ppc64 || ppc64le || riscv64)

module poly1305

//x:noescape
extern function update(state: &MacState, msg: [byte])

// mac is a wrapper for macGeneric that redirects calls that would have gone to
// updateGeneric to update.
//
// Its Write and Sum methods are otherwise identical to the macGeneric ones, but
// using function pointers would carry a major performance cost.
struct Mac {
    private MacGeneric,
}

export function (mutable h: &Mac).write(mutable p: [byte]) -> (integer, Error) {
    let nn = p.length()
    if h.offset > 0 {
        let n = h.buffer[h.offset..].copy_from(p)
        if (h.offset + n) < TAG_SIZE {
            h.offset += n
            return (nn, nil)
        }
        p = p[n..]
        h.offset = 0
        update(&h.MacState, h.buffer[..])
    }
    {
        let n_1 = p.length() - (p.length() % TAG_SIZE)
        if n_1 > 0 {
            update(&h.MacState, p[..<n_1])
            p = p[n_1..]
        }
    }
    if p.length() > 0 {
        h.offset += h.buffer[h.offset..].copy_from(p)
    }
    return (nn, nil)
}

export function (h: &Mac).sum(out: &[byte; 16]) {
    let state = h.MacState
    if h.offset > 0 {
        update(&state, h.buffer[..<h.offset])
    }
    finalize(out, &state.h, &state.s)
}
