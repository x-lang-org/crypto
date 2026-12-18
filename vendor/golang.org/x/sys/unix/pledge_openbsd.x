// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module unix

import errors
import fmt
import strconv

// Pledge implements the pledge syscall.
//
// This changes both the promises and execpromises; use PledgePromises or
// PledgeExecpromises to only change the promises or execpromises
// respectively.
//
// For more information see pledge(2).
export function pledge(promises: string, execpromises: string) -> Error {
    {
        let mutable err = pledge_available()
        if err != nil {
            return err
        }
    }
    let (pptr, mutable err_1) = byte_ptr_from_string(promises)
    if err_1 != nil {
        return err_1
    }
    let (exptr, _tmp) = byte_ptr_from_string(execpromises)
    err_1 = _tmp
    if err_1 != nil {
        return err_1
    }
    return pledge_1(pptr, exptr)
}

// PledgePromises implements the pledge syscall.
//
// This changes the promises and leaves the execpromises untouched.
//
// For more information see pledge(2).
export function pledge_promises(promises: string) -> Error {
    {
        let err = pledge_available()
        if err != nil {
            return err
        }
    }
    let (pptr, err_1) = byte_ptr_from_string(promises)
    if err_1 != nil {
        return err_1
    }
    return pledge_1(pptr, nil)
}

// PledgeExecpromises implements the pledge syscall.
//
// This changes the execpromises and leaves the promises untouched.
//
// For more information see pledge(2).
export function pledge_execpromises(execpromises: string) -> Error {
    {
        let err = pledge_available()
        if err != nil {
            return err
        }
    }
    let (exptr, err_1) = byte_ptr_from_string(execpromises)
    if err_1 != nil {
        return err_1
    }
    return pledge_1(nil, exptr)
}

// majmin returns major and minor version number for an OpenBSD system.
function majmin() -> (integer, integer, Error) {
    let mutable major_2: integer = 0
    _ = major_2
    let mutable minor_2: integer = 0
    _ = minor_2
    let mutable err: Error = nil
    _ = err
    let v: Utsname = Utsname {}
    err = uname(&v)
    if err != nil {
        return (major_2, minor_2, err)
    }
    (major_2, err) = strconv::atoi((v.release[0] as string))
    if err != nil {
        err = errors::new("cannot parse major version number returned by uname")
        return (major_2, minor_2, err)
    }
    (minor_2, err) = strconv::atoi((v.release[2] as string))
    if err != nil {
        err = errors::new("cannot parse minor version number returned by uname")
        return (major_2, minor_2, err)
    }
    return (major_2, minor_2, err)
}

// pledgeAvailable checks for availability of the pledge(2) syscall
// based on the running OpenBSD version.
function pledge_available() -> Error {
    let (maj, min_1, err) = majmin()
    if err != nil {
        return err
    }
    if (maj < 6) or ((maj == 6) and (min_1 <= 3)) {
        return fmt::errorf("cannot call Pledge on OpenBSD %d.%d", maj, min_1)
    }
    return nil
}
