// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build freebsd || netbsd

module unix

import strings
import unsafe

function xattrnamespace(fullattr: string) -> (integer, string, Error) {
    let mutable attr: string = ""
    _ = attr
    let s = strings::index_byte(fullattr, '.')
    if s == -1 {
        return (-1, "", ENOATTR)
    }
    let namespace = fullattr[0..<s]
    attr = fullattr[s + 1..]
    when namespace is {
        "user" => {
            return (EXTATTR_NAMESPACE_USER, attr, nil)
        }
        "system" => {
            return (EXTATTR_NAMESPACE_SYSTEM, attr, nil)
        }
        _ => {
            return (-1, "", ENOATTR)
        }
    }
}

function initxattrdest(dest: [byte], idx: integer) -> unsafe::Pointer {
    if dest.length() > idx {
        return ((&dest[idx]) as unsafe::Pointer)
    }
    if dest != nil {
        return ((&zero) as unsafe::Pointer)
    }
    return nil
}

export function getxattr_2(file: string, attr: string, dest: [byte]) -> (integer, Error) {
    let mutable err: Error = nil
    _ = err
    let d = initxattrdest(dest, 0)
    let destsize = dest.length()
    let (nsid, a, _tmp) = xattrnamespace(attr)
    err = _tmp
    if err != nil {
        return (-1, err)
    }
    return extattr_get_file_1(file, nsid, a, d, destsize)
}

export function fgetxattr_2(fd: integer, attr: string, dest: [byte]) -> (integer, Error) {
    let mutable err: Error = nil
    _ = err
    let d = initxattrdest(dest, 0)
    let destsize = dest.length()
    let (nsid, a, _tmp) = xattrnamespace(attr)
    err = _tmp
    if err != nil {
        return (-1, err)
    }
    return extattr_get_fd_1(fd, nsid, a, d, destsize)
}

export function lgetxattr_1(link_1: string, attr: string, dest: [byte]) -> (integer, Error) {
    let mutable err: Error = nil
    _ = err
    let d = initxattrdest(dest, 0)
    let destsize = dest.length()
    let (nsid, a, _tmp) = xattrnamespace(attr)
    err = _tmp
    if err != nil {
        return (-1, err)
    }
    return extattr_get_link_1(link_1, nsid, a, d, destsize)
}

export function fsetxattr_2(fd: integer, attr: string, data: [byte], flags: integer) -> Error {
    let mutable err: Error = nil
    _ = err
    let mutable d: unsafe::Pointer = nil
    if data.length() > 0 {
        d = ((&data[0]) as unsafe::Pointer)
    }
    let datasiz = data.length()
    let (nsid, a, _tmp) = xattrnamespace(attr)
    err = _tmp
    if err != nil {
        return err
    }
    (_, err) = extattr_set_fd_1(fd, nsid, a, d, datasiz)
    return err
}

export function setxattr_2(file: string, attr: string, data: [byte], flags: integer) -> Error {
    let mutable err: Error = nil
    _ = err
    let mutable d: unsafe::Pointer = nil
    if data.length() > 0 {
        d = ((&data[0]) as unsafe::Pointer)
    }
    let datasiz = data.length()
    let (nsid, a, _tmp) = xattrnamespace(attr)
    err = _tmp
    if err != nil {
        return err
    }
    (_, err) = extattr_set_file_1(file, nsid, a, d, datasiz)
    return err
}

export function lsetxattr_1(link_1: string, attr: string, data: [byte], flags: integer) -> Error {
    let mutable err: Error = nil
    _ = err
    let mutable d: unsafe::Pointer = nil
    if data.length() > 0 {
        d = ((&data[0]) as unsafe::Pointer)
    }
    let datasiz = data.length()
    let (nsid, a, _tmp) = xattrnamespace(attr)
    err = _tmp
    if err != nil {
        return err
    }
    (_, err) = extattr_set_link_1(link_1, nsid, a, d, datasiz)
    return err
}

export function removexattr_2(file: string, attr: string) -> Error {
    let mutable err: Error = nil
    _ = err
    let (nsid, a, _tmp) = xattrnamespace(attr)
    err = _tmp
    if err != nil {
        return err
    }
    err = extattr_delete_file(file, nsid, a)
    return err
}

export function fremovexattr_2(fd: integer, attr: string) -> Error {
    let mutable err: Error = nil
    _ = err
    let (nsid, a, _tmp) = xattrnamespace(attr)
    err = _tmp
    if err != nil {
        return err
    }
    err = extattr_delete_fd(fd, nsid, a)
    return err
}

export function lremovexattr_1(link_1: string, attr: string) -> Error {
    let mutable err: Error = nil
    _ = err
    let (nsid, a, _tmp) = xattrnamespace(attr)
    err = _tmp
    if err != nil {
        return err
    }
    err = extattr_delete_link(link_1, nsid, a)
    return err
}

export function listxattr_2(file: string, dest: [byte]) -> (integer, Error) {
    let destsiz = dest.length()
    let (mutable s, mutable pos) = (0, 0)
    for nsid in ([integer; 2]) { EXTATTR_NAMESPACE_USER, EXTATTR_NAMESPACE_SYSTEM } {
        let (stmp, e) = listxattr_ns(file, nsid, dest[pos..])
        if e != nil {
            if (e == EPERM) and (nsid != EXTATTR_NAMESPACE_USER) {
                continue
            }
            return (s, e)
        }
        s += stmp
        pos = s
        if pos > destsiz {
            pos = destsiz
        }
    }
    return (s, nil)
}

export function listxattr_ns(file: string, nsid: integer, dest: [byte]) -> (integer, Error) {
    let d = initxattrdest(dest, 0)
    let destsiz = dest.length()
    let (s, e) = extattr_list_file_1(file, nsid, d, destsiz)
    if e != nil {
        return (0, e)
    }
    return (s, nil)
}

export function flistxattr_2(fd: integer, dest: [byte]) -> (integer, Error) {
    let destsiz = dest.length()
    let (mutable s, mutable pos) = (0, 0)
    for nsid in ([integer; 2]) { EXTATTR_NAMESPACE_USER, EXTATTR_NAMESPACE_SYSTEM } {
        let (stmp, e) = flistxattr_ns(fd, nsid, dest[pos..])
        if e != nil {
            if (e == EPERM) and (nsid != EXTATTR_NAMESPACE_USER) {
                continue
            }
            return (s, e)
        }
        s += stmp
        pos = s
        if pos > destsiz {
            pos = destsiz
        }
    }
    return (s, nil)
}

export function flistxattr_ns(fd: integer, nsid: integer, dest: [byte]) -> (integer, Error) {
    let d = initxattrdest(dest, 0)
    let destsiz = dest.length()
    let (s, e) = extattr_list_fd_1(fd, nsid, d, destsiz)
    if e != nil {
        return (0, e)
    }
    return (s, nil)
}

export function llistxattr_1(link_1: string, dest: [byte]) -> (integer, Error) {
    let destsiz = dest.length()
    let (mutable s, mutable pos) = (0, 0)
    for nsid in ([integer; 2]) { EXTATTR_NAMESPACE_USER, EXTATTR_NAMESPACE_SYSTEM } {
        let (stmp, e) = llistxattr_ns(link_1, nsid, dest[pos..])
        if e != nil {
            if (e == EPERM) and (nsid != EXTATTR_NAMESPACE_USER) {
                continue
            }
            return (s, e)
        }
        s += stmp
        pos = s
        if pos > destsiz {
            pos = destsiz
        }
    }
    return (s, nil)
}

export function llistxattr_ns(link_1: string, nsid: integer, dest: [byte]) -> (integer, Error) {
    let d = initxattrdest(dest, 0)
    let destsiz = dest.length()
    let (s, e) = extattr_list_link_1(link_1, nsid, d, destsiz)
    if e != nil {
        return (0, e)
    }
    return (s, nil)
}
