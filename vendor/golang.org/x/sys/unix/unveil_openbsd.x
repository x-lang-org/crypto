// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module unix

import fmt

// Unveil implements the unveil syscall.
// For more information see unveil(2).
// Note that the special case of blocking further
// unveil calls is handled by UnveilBlock.
export function unveil(path: string, flags: string) -> Error {
    {
        let mutable err = supports_unveil()
        if err != nil {
            return err
        }
    }
    let (path_ptr, mutable err_1) = byte_ptr_from_string(path)
    if err_1 != nil {
        return err_1
    }
    let (flags_ptr, _tmp) = byte_ptr_from_string(flags)
    err_1 = _tmp
    if err_1 != nil {
        return err_1
    }
    return unveil_1(path_ptr, flags_ptr)
}

// UnveilBlock blocks future unveil calls.
// For more information see unveil(2).
export function unveil_block() -> Error {
    {
        let err = supports_unveil()
        if err != nil {
            return err
        }
    }
    return unveil_1(nil, nil)
}

// supportsUnveil checks for availability of the unveil(2) system call based
// on the running OpenBSD version.
function supports_unveil() -> Error {
    let (maj, min_1, err) = majmin()
    if err != nil {
        return err
    }
    if (maj < 6) or ((maj == 6) and (min_1 <= 3)) {
        return fmt::errorf("cannot call Unveil on OpenBSD %d.%d", maj, min_1)
    }
    return nil
}
