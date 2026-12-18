// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build gc && !purego

module poly1305

import "golang.org/x/sys/cpu"

// updateVX is an assembly implementation of Poly1305 that uses vector
// instructions. It must only be called if the vector facility (vx) is
// available.
//
//x:noescape
extern function update_vx(state: &MacState, msg: [byte])

// mac is a replacement for macGeneric that uses a larger buffer and redirects
// calls that would have gone to updateGeneric to updateVX if the vector
// facility is installed.
//
// A larger buffer is required for good performance because the vector
// implementation has a higher fixed cost per call than the generic
// implementation.
struct Mac {
    private MacState,
    buffer: [byte; 16 * TAG_SIZE],
    offset: integer,
}

export function (mutable h: &Mac).write(mutable p: [byte]) -> (integer, Error) {
    let nn = p.length()
    if h.offset > 0 {
        let n = h.buffer[h.offset..].copy_from(p)
        if (h.offset + n) < h.buffer.length() {
            h.offset += n
            return (nn, nil)
        }
        p = p[n..]
        h.offset = 0
        if cpu::s390_x.has_vx {
            update_vx(&h.MacState, h.buffer[..])
        } else {
            update_generic(&h.MacState, h.buffer[..])
        }
    }
    let tail = p.length() % h.buffer.length()
    let body = p.length() - tail
    if body > 0 {
        if cpu::s390_x.has_vx {
            update_vx(&h.MacState, p[..<body])
        } else {
            update_generic(&h.MacState, p[..<body])
        }
    }
    h.offset = h.buffer[..].copy_from(p[body..])
    return (nn, nil)
}

export function (h: &Mac).sum(out: &[byte; TAG_SIZE]) {
    let state = h.MacState
    let remainder = h.buffer[..<h.offset]
    if cpu::s390_x.has_vx and (remainder.length() > (2 * TAG_SIZE)) {
        update_vx(&state, remainder)
    } else if remainder.length() > 0 {
        update_generic(&state, remainder)
    }
    finalize(out, &state.h, &state.s)
}
