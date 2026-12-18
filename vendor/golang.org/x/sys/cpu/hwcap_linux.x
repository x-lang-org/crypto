// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module cpu

import os

const AT_HWCAP = 16
const AT_HWCAP2 = 26
const PROC_AUXV = "/proc/self/auxv"
const UINT_SIZE = ((32 << (~(0 as uint) >> 63)) as integer)

// For those platforms don't have a 'cpuid' equivalent we use HWCAP/HWCAP2
// These are initialized in cpu_$GOARCH.go
// and should not be changed after they are initialized.
let mutable hw_cap: uint

let mutable hw_cap2: uint

function read_hwcap() -> Error {
    {
        let mutable a = get_auxv()
        if a.length() > 0 {
            while a.length() >= 2 {
                let (mutable tag, mutable val) = (a[0], (a[1] as uint))
                a = a[2..]
                when tag is {
                    AT_HWCAP => {
                        hw_cap = val
                    }
                    AT_HWCAP2 => {
                        hw_cap2 = val
                    }
                }
            }
            return nil
        }
    }
    let (mutable buf, err) = os::read_file(PROC_AUXV)
    if err != nil {
        return err
    }
    let bo = host_byte_order()
    while buf.length() >= (2 * (UINT_SIZE / 8)) {
        let mutable tag_1: uint = 0
        let mutable val_1: uint = 0
        when UINT_SIZE is {
            32 => {
                tag_1 = (bo.uint32(buf[0..]) as uint)
                val_1 = (bo.uint32(buf[4..]) as uint)
                buf = buf[8..]
            }
            64 => {
                tag_1 = (bo.uint64(buf[0..]) as uint)
                val_1 = (bo.uint64(buf[8..]) as uint)
                buf = buf[16..]
            }
        }
        when tag_1 is {
            AT_HWCAP => {
                hw_cap = val_1
            }
            AT_HWCAP2 => {
                hw_cap2 = val_1
            }
        }
    }
    return nil
}
