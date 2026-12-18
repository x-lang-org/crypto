// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build aix || darwin || freebsd || linux || netbsd || openbsd || solaris || zos

module unix

import runtime

// Round the length of a raw sockaddr up to align it properly.
function cmsg_align_of(salen: integer) -> integer {
    let mutable salign = SIZEOF_PTR
    when runtime::GOOS is {
        "aix" => {
            salign = 1
        }
        "darwin" | "ios" | "illumos" | "solaris" => {
            if SIZEOF_PTR == 8 {
                salign = 4
            }
        }
        "netbsd" | "openbsd" => {
            if runtime::GOARCH == "arm" {
                salign = 8
            }
            if (runtime::GOOS == "netbsd") and (runtime::GOARCH == "arm64") {
                salign = 16
            }
        }
        "zos" => {
            salign = SIZEOF_INT
        }
    }
    return ((salen + salign) - 1) & ~(salign - 1)
}
