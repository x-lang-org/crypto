// Copyright 2022 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build linux && arm64

module cpu

import errors
import io
import os
import strings

function read_linux_proc_cpu_info() -> Error {
    let (f, mutable err) = os::open("/proc/cpuinfo")
    if err != nil {
        return err
    }
    defer f.close()
    let buf: [byte; 1 << 10] = ([byte; 1 << 10])::zero()
    let (n, _tmp) = io::read_full(f, buf[..])
    err = _tmp
    if (err != nil) and (err != io::err_unexpected_eof) {
        return err
    }
    let mutable in = (buf[..<n] as string)
    const FEATURES = "\nFeatures	: "
    let i = strings::index(in, FEATURES)
    if i == -1 {
        return errors::new("no CPU features found")
    }
    in = in[i + FEATURES.length()..]
    {
        let i_1 = strings::index(in, "\n")
        if i_1 != -1 {
            in = in[..<i_1]
        }
    }
    let mutable m = ({string: &boolean})::new()
    init_options()
    for o in options {
        m[o.name] = o.feature
    }
    m["evtstrm"] = &arm64.has_evtstrm
    for f_1 in strings::fields(in) {
        {
            let (p, ok) = m[f_1]
            if ok {
                *p = true
            }
        }
    }
    return nil
}
