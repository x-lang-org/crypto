// Copyright 2021 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// illumos system calls not present on Solaris.

//x:build amd64 && illumos

module unix

import unsafe

function bytes2iovec(bs: [[byte]]) -> [Iovec] {
    let mutable iovecs = ([Iovec])::with_length(bs.length())
    for (i, b) in bs {
        iovecs[i].set_len(b.length())
        if b.length() > 0 {
            iovecs[i].base = &b[0]
        } else {
            iovecs[i].base = (((&zero) as unsafe::Pointer) as (&byte))
        }
    }
    return iovecs
}

export function readv(fd: integer, iovs: [[byte]]) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    let iovecs = bytes2iovec(iovs)
    (n, err) = readv_1(fd, iovecs)
    return (n, err)
}

export function preadv(fd: integer, iovs: [[byte]], off: int64) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    let iovecs = bytes2iovec(iovs)
    (n, err) = preadv_1(fd, iovecs, off)
    return (n, err)
}

export function writev(fd: integer, iovs: [[byte]]) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    let iovecs = bytes2iovec(iovs)
    (n, err) = writev_1(fd, iovecs)
    return (n, err)
}

export function pwritev(fd: integer, iovs: [[byte]], off: int64) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    let iovecs = bytes2iovec(iovs)
    (n, err) = pwritev_1(fd, iovecs, off)
    return (n, err)
}

export function accept4(fd: integer, flags: integer) -> (integer, Sockaddr, Error) {
    let mutable nfd: integer = 0
    _ = nfd
    let mutable sa: Sockaddr = nil
    _ = sa
    let mutable err: Error = nil
    _ = err
    let rsa: RawSockaddrAny = RawSockaddrAny {}
    let len_1: Socklen = SIZEOF_SOCKADDR_ANY
    (nfd, err) = accept4_2(fd, &rsa, &len_1, flags)
    if err != nil {
        return (nfd, sa, err)
    }
    if len_1 > SIZEOF_SOCKADDR_ANY {
        panic("RawSockaddrAny too small")
    }
    (sa, err) = any_to_sockaddr(fd, &rsa)
    if err != nil {
        close(nfd)
        nfd = 0
    }
    return (nfd, sa, err)
}
