// Copyright 2021 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build (darwin && !ios) || linux || zos

module unix

import unsafe

// SysvShmAttach attaches the Sysv shared memory segment associated with the
// shared memory identifier id.
export function sysv_shm_attach(id: integer, mutable addr: uintptr, flag: integer) -> ([byte], Error) {
    let (_tmp, errno) = shmat(id, addr, flag)
    addr = _tmp
    if errno != nil {
        return (nil, errno)
    }
    let info: SysvShmDesc = SysvShmDesc {}
    let (_, err) = sysv_shm_ctl(id, IPC_STAT, &info)
    if err != nil {
        shmdt(addr)
        return (nil, err)
    }
    let b = unsafe::slice(((addr as unsafe::Pointer) as (&byte)), (info.segsz as integer))
    return (b, nil)
}

// SysvShmDetach unmaps the shared memory slice returned from SysvShmAttach.
//
// It is not safe to use the slice after calling this function.
export function sysv_shm_detach(data: [byte]) -> Error {
    if data.length() == 0 {
        return EINVAL
    }
    return shmdt((((&data[0]) as unsafe::Pointer) as uintptr))
}

// SysvShmGet returns the Sysv shared memory identifier associated with key.
// If the IPC_CREAT flag is specified a new segment is created.
export function sysv_shm_get(key: integer, size: integer, flag: integer) -> (integer, Error) {
    return shmget(key, size, flag)
}
