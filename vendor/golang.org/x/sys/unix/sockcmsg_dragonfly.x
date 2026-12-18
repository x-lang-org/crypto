// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module unix

// Round the length of a raw sockaddr up to align it properly.
function cmsg_align_of(salen: integer) -> integer {
    let mutable salign = SIZEOF_PTR
    if (SIZEOF_PTR == 8) and not supports_abi(DRAGONFLY_ABI_CHANGE_VERSION) {
        salign = 4
    }
    return ((salen + salign) - 1) & ~(salign - 1)
}
