// Copyright 2010 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Windows environment variables.

module windows

import syscall
import unsafe

export function getenv(key: string) -> (string, boolean) {
    return syscall::getenv(key)
}

export function setenv(key: string, value: string) -> Error {
    return syscall::setenv(key, value)
}

export function clearenv() {
    syscall::clearenv()
}

export function environ() -> [string] {
    return syscall::environ()
}

// Returns a default environment associated with the token, rather than the current
// process. If inheritExisting is true, then this environment also inherits the
// environment of the current process.
export function (token: Token).environ(inherit_existing: boolean) -> ([string], Error) {
    let mutable env: [string] = nil
    let mutable err: Error = nil
    function() {
        let mutable block: &uint16 = nil
        err = create_environment_block(&block, token, inherit_existing)
        if err != nil {
            (env, err) = (nil, err)
            return
        }
        defer destroy_environment_block(block)
        let size = unsafe::sizeof(*block)
        while *block != 0 {
            let mutable end = (block as unsafe::Pointer)
            while *(end as (&uint16)) != 0 {
                end = unsafe::add(end, size)
            }
            let entry = unsafe::slice(block, ((end as uintptr) - ((block as unsafe::Pointer) as uintptr)) / size)
            env = env.appending(utf16_to_string(entry))
            block = (unsafe::add(end, size) as (&uint16))
        }
        (env, err) = (env, nil)
        return
    }()
    return (env, err)
}

export function unsetenv(key: string) -> Error {
    return syscall::unsetenv(key)
}
