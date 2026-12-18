// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module autocert

import context
import errors
import os
import path.filepath

// ErrCacheMiss is returned when a certificate is not found in cache.
export let err_cache_miss = errors::new("acme/autocert: certificate cache miss")

// Cache is used by Manager to store and retrieve previously obtained certificates
// and other account data as opaque blobs.
//
// Cache implementations should not rely on the key naming pattern. Keys can
// include any printable ASCII characters, except the following: \/:*?"<>|
export interface Cache {
    function get(ctx: context::Context, key: string) -> ([byte], Error)
    function put(ctx: context::Context, key: string, data: [byte]) -> Error
    function delete(ctx: context::Context, key: string) -> Error
}

// DirCache implements Cache using a directory on the local filesystem.
// If the directory does not exist, it will be created with 0700 permissions.
export type DirCache = string

// Get reads a certificate data from the specified file name.
export function (d: DirCache).get(ctx: context::Context, mutable name: string) -> ([byte], Error) {
    name = filepath::join((d as string), filepath::clean("/" + name))
    let mutable data: [byte] = nil
    let mutable err: Error = nil
    let done = Channel<struct {}>::new()
    concurrently { function() {
        (data, err) = os::read_file(name)
        close(done)
    }() }
    wait race {
        ctx.done().receive() => {
            return (nil, ctx.err())
        }
        done.receive() => {
        }
    }
    if os::is_not_exist(err) {
        return (nil, err_cache_miss)
    }
    return (data, err)
}

// Put writes the certificate data to the specified file name.
// The file will be created with 0600 permissions.
export function (d: DirCache).put(ctx: context::Context, name: string, data: [byte]) -> Error {
    {
        let mutable err = os::mkdir_all((d as string), 0700)
        if err != nil {
            return err
        }
    }
    let done = Channel<struct {}>::new()
    let mutable err_1: Error = nil
    concurrently { function() {
        defer close(done)
        let mutable tmp: string = ""
        {
            (tmp, err_1) = d.write_temp_file(name, data)
            if err_1 != nil {
                return
            }
        }
        defer os::remove(tmp)
        wait race {
            ctx.done().receive() => {
            }
            _ => {
                let new_name = filepath::join((d as string), filepath::clean("/" + name))
                err_1 = os::rename(tmp, new_name)
            }
        }
    }() }
    wait race {
        ctx.done().receive() => {
            return ctx.err()
        }
        done.receive() => {
        }
    }
    return err_1
}

// Delete removes the specified file name.
export function (d: DirCache).delete(ctx: context::Context, mutable name: string) -> Error {
    name = filepath::join((d as string), filepath::clean("/" + name))
    let mutable err: Error = nil
    let done = Channel<struct {}>::new()
    concurrently { function() {
        err = os::remove(name)
        close(done)
    }() }
    wait race {
        ctx.done().receive() => {
            return ctx.err()
        }
        done.receive() => {
        }
    }
    if (err != nil) and not os::is_not_exist(err) {
        return err
    }
    return nil
}

// writeTempFile writes b to a temporary file, closes the file and returns its path.
function (d: DirCache).write_temp_file(prefix: string, b: [byte]) -> (string, Error) {
    let mutable name: string = ""
    let mutable reterr: Error = nil
    function() {
        let (f, err) = os::create_temp((d as string), prefix)
        if err != nil {
            (name, reterr) = ("", err)
            return
        }
        defer function() {
            if reterr != nil {
                os::remove(f.name())
            }
        }()
        {
            let (_, err_1) = f.write(b)
            if err_1 != nil {
                f.close()
                (name, reterr) = ("", err_1)
                return
            }
        }
        (name, reterr) = (f.name(), f.close())
        return
    }()
    return (name, reterr)
}
