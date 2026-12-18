// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module autocert

import context
import os
import path.filepath
import reflect
import testing

// make sure DirCache satisfies Cache interface
let _: Cache = ("/" as DirCache)

export function test_dir_cache(t: &testing::T) {
    let (mutable dir, mutable err) = os::mkdir_temp("", "autocert")
    if err != nil {
        t.fatal(err)
    }
    defer os::remove_all(dir)
    dir = filepath::join(dir, "certs")
    let cache = (dir as DirCache)
    let ctx = context::background()
    {
        let (_, mutable err_1) = cache.get(ctx, "nonexistent")
        if err_1 != err_cache_miss {
            t.errorf("get: %v; want ErrCacheMiss", err_1)
        }
    }
    let b1 = ([byte]) { 1 }
    {
        let mutable err_2 = cache.put(ctx, "dummy", b1)
        if err_2 != nil {
            t.fatalf("put: %v", err_2)
        }
    }
    let (b2, _tmp) = cache.get(ctx, "dummy")
    err = _tmp
    if err != nil {
        t.fatalf("get: %v", err)
    }
    if not reflect::deep_equal(b1, b2) {
        t.errorf("b1 = %v; want %v", b1, b2)
    }
    let name = filepath::join(dir, "dummy")
    {
        let (_, mutable err_3) = os::stat(name)
        if err_3 != nil {
            t.error(err_3)
        }
    }
    let (tmp, _tmp_1) = filepath::glob(name + "?*")
    err = _tmp_1
    if err != nil {
        t.error(err)
    }
    if tmp != nil {
        t.errorf("temp file exists: %s", tmp)
    }
    {
        let mutable err_4 = cache.delete(ctx, "dummy")
        if err_4 != nil {
            t.fatalf("delete: %v", err_4)
        }
    }
    {
        let (_, mutable err_5) = cache.get(ctx, "dummy")
        if err_5 != err_cache_miss {
            t.errorf("get: %v; want ErrCacheMiss", err_5)
        }
    }
}
