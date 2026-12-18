// Copyright 2023 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build linux || netbsd

module unix

import unsafe

struct MremapMmapper {
    private Mmapper,
    mremap_field: (oldaddr: uintptr, oldlength: uintptr, newlength: uintptr, flags: integer, newaddr: uintptr) -> (uintptr, Error),
}

let mapper = &MremapMmapper { Mmapper: Mmapper { active: ({&byte: [byte]})::new(), mmap_field: mmap_1, munmap_field: munmap_1 }, mremap_field: mremap_1 }

export function (mutable m: &MremapMmapper).mremap(old_data: [byte], new_length: integer, flags: integer) -> ([byte], Error) {
    if (new_length <= 0) or (old_data.length() == 0) or (old_data.length() != old_data.capacity()) or ((flags & MREMAP_FIXED_1) != 0) {
        return (nil, EINVAL)
    }
    let p_old = &old_data[old_data.capacity() - 1]
    m.lock()
    defer m.unlock()
    let b_old = m.active[p_old]
    if (b_old == nil) or (&b_old[0] != &old_data[0]) {
        return (nil, EINVAL)
    }
    let (new_addr, errno) = m.mremap_field((((&b_old[0]) as unsafe::Pointer) as uintptr), (b_old.length() as uintptr), (new_length as uintptr), flags, 0)
    if errno != nil {
        return (nil, errno)
    }
    let b_new = unsafe::slice(((new_addr as unsafe::Pointer) as (&byte)), new_length)
    let p_new = &b_new[b_new.capacity() - 1]
    if (flags & MREMAP_DONTUNMAP_1) == 0 {
        m.active.remove(p_old)
    }
    m.active[p_new] = b_new
    return (b_new, nil)
}

export function mremap(old_data: [byte], new_length: integer, flags: integer) -> ([byte], Error) {
    return mapper.mremap(old_data, new_length, flags)
}

export function mremap_ptr(old_addr: unsafe::Pointer, old_size: uintptr, new_addr: unsafe::Pointer, new_size: uintptr, flags: integer) -> (unsafe::Pointer, Error) {
    let mutable err: Error = nil
    _ = err
    let (xaddr, _tmp) = mapper.mremap_field((old_addr as uintptr), old_size, new_size, flags, (new_addr as uintptr))
    err = _tmp
    return ((xaddr as unsafe::Pointer), err)
}
