// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module windows

import sync
import sync.atomic
import syscall
import unsafe

//x:linkname syscall_loadlibrary syscall.loadlibrary
extern function syscall_loadlibrary(filename: &uint16) -> (Handle, Errno)

//x:linkname syscall_getprocaddress syscall.getprocaddress
extern function syscall_getprocaddress(handle: Handle, procname: &uint8) -> (uintptr, Errno)

// DLLError describes reasons for DLL load failures.
export struct DLLError {
    export err: Error `json:"Err" xml:"Err,xdefault"`,
    export obj_name: string `json:"ObjName" xml:"ObjName,xdefault"`,
    export msg: string `json:"Msg" xml:"Msg,xdefault"`,
}

export function (e: &DLLError).error() -> string {
    return e.msg
}

export function (e: &DLLError).unwrap() -> Error {
    return e.err
}

// A DLL implements access to a single DLL.
export struct DLL {
    export name: string `json:"Name" xml:"Name,xdefault"`,
    export handle: Handle `json:"Handle" xml:"Handle,xdefault"`,
}

// LoadDLL loads DLL file into memory.
//
// Warning: using LoadDLL without an absolute path name is subject to
// DLL preloading attacks. To safely load a system DLL, use [NewLazySystemDLL],
// or use [LoadLibraryEx] directly.
export function load_dll(name: string) -> (&DLL, Error) {
    let mutable err: Error = nil
    _ = err
    let (namep, _tmp) = utf16_ptr_from_string(name)
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    let (h, e) = syscall_loadlibrary(namep)
    if e != 0 {
        return (nil, &DLLError { err: e, obj_name: name, msg: "Failed to load " + name + ": " + e.error() })
    }
    let d = &DLL { name: name, handle: h }
    return (d, nil)
}

// MustLoadDLL is like LoadDLL but panics if load operation fails.
export function must_load_dll(name: string) -> &DLL {
    let (d, e) = load_dll(name)
    if e != nil {
        panic(e)
    }
    return d
}

// FindProc searches DLL d for procedure named name and returns *Proc
// if found. It returns an error if search fails.
export function (d: &DLL).find_proc(name: string) -> (&Proc, Error) {
    let mutable err: Error = nil
    _ = err
    let (namep, _tmp) = byte_ptr_from_string(name)
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    let (a, e) = syscall_getprocaddress(d.handle, namep)
    if e != 0 {
        return (nil, &DLLError { err: e, obj_name: name, msg: "Failed to find " + name + " procedure in " + d.name + ": " + e.error() })
    }
    let p = &Proc { dll: d, name: name, addr_field: a }
    return (p, nil)
}

// MustFindProc is like FindProc but panics if search fails.
export function (d: &DLL).must_find_proc(name: string) -> &Proc {
    let (p, e) = d.find_proc(name)
    if e != nil {
        panic(e)
    }
    return p
}

// FindProcByOrdinal searches DLL d for procedure by ordinal and returns *Proc
// if found. It returns an error if search fails.
export function (d: &DLL).find_proc_by_ordinal(ordinal: uintptr) -> (&Proc, Error) {
    let (a, e) = get_proc_address_by_ordinal(d.handle, ordinal)
    let name = "#" + itoa((ordinal as integer))
    if e != nil {
        return (nil, &DLLError { err: e, obj_name: name, msg: "Failed to find " + name + " procedure in " + d.name + ": " + e.error() })
    }
    let p = &Proc { dll: d, name: name, addr_field: a }
    return (p, nil)
}

// MustFindProcByOrdinal is like FindProcByOrdinal but panics if search fails.
export function (d: &DLL).must_find_proc_by_ordinal(ordinal: uintptr) -> &Proc {
    let (p, e) = d.find_proc_by_ordinal(ordinal)
    if e != nil {
        panic(e)
    }
    return p
}

// Release unloads DLL d from memory.
export function (d: &DLL).release() -> Error {
    return free_library(d.handle)
}

// A Proc implements access to a procedure inside a DLL.
export struct Proc {
    export dll: &DLL `json:"Dll" xml:"Dll,xdefault"`,
    export name: string `json:"Name" xml:"Name,xdefault"`,
    addr_field: uintptr,
}

// Addr returns the address of the procedure represented by p.
// The return value can be passed to Syscall to run the procedure.
export function (p: &Proc).addr() -> uintptr {
    return p.addr_field
}

// Call executes procedure p with arguments a. It will panic, if more than 15 arguments
// are supplied.
//
// The returned error is always non-nil, constructed from the result of GetLastError.
// Callers must inspect the primary return value to decide whether an error occurred
// (according to the semantics of the specific function being called) before consulting
// the error. The error will be guaranteed to contain windows.Errno.
export function (p: &Proc).call(a: [uintptr]...) -> (uintptr, uintptr, Error) {
    return syscall::syscall_n(p.addr(), a...)
}

// A LazyDLL implements access to a single DLL.
// It will delay the load of the DLL until the first
// call to its Handle method or to one of its
// LazyProc's Addr method.
export struct LazyDLL {
    export name: string `json:"Name" xml:"Name,xdefault"`,
    export system: boolean `json:"System" xml:"System,xdefault"`,
    mu: sync::Mutex,
    dll: &DLL,
}

// Load loads DLL file d.Name into memory. It returns an error if fails.
// Load will not try to load DLL, if it is already loaded into memory.
export function (d: &LazyDLL).load() -> Error {
    if atomic::load_pointer((((&d.dll) as unsafe::Pointer) as (&unsafe::Pointer))) != nil {
        return nil
    }
    d.mu.lock()
    defer d.mu.unlock()
    if d.dll != nil {
        return nil
    }
    let mutable dll: &DLL = nil
    let mutable err: Error = nil
    if d.name == "kernel32.dll" {
        (dll, err) = load_dll(d.name)
    } else {
        (dll, err) = load_library_ex_2(d.name, d.system)
    }
    if err != nil {
        return err
    }
    atomic::store_pointer((((&d.dll) as unsafe::Pointer) as (&unsafe::Pointer)), (dll as unsafe::Pointer))
    return nil
}

// mustLoad is like Load but panics if search fails.
function (d: &LazyDLL).must_load() {
    let e = d.load()
    if e != nil {
        panic(e)
    }
}

// Handle returns d's module handle.
export function (d: &LazyDLL).handle() -> uintptr {
    d.must_load()
    return (d.dll.handle as uintptr)
}

// NewProc returns a LazyProc for accessing the named procedure in the DLL d.
export function (d: &LazyDLL).new_proc(name: string) -> &LazyProc {
    return &LazyProc { l: d, name: name }
}

// NewLazyDLL creates new LazyDLL associated with DLL file.
//
// Warning: using NewLazyDLL without an absolute path name is subject to
// DLL preloading attacks. To safely load a system DLL, use [NewLazySystemDLL].
export function new_lazy_dll(name: string) -> &LazyDLL {
    return &LazyDLL { name: name }
}

// NewLazySystemDLL is like NewLazyDLL, but will only
// search Windows System directory for the DLL if name is
// a base name (like "advapi32.dll").
export function new_lazy_system_dll(name: string) -> &LazyDLL {
    return &LazyDLL { name: name, system: true }
}

// A LazyProc implements access to a procedure inside a LazyDLL.
// It delays the lookup until the Addr method is called.
export struct LazyProc {
    export name: string `json:"Name" xml:"Name,xdefault"`,
    mu: sync::Mutex,
    l: &LazyDLL,
    proc: &Proc,
}

// Find searches DLL for procedure named p.Name. It returns
// an error if search fails. Find will not search procedure,
// if it is already found and loaded into memory.
export function (p: &LazyProc).find() -> Error {
    if atomic::load_pointer((((&p.proc) as unsafe::Pointer) as (&unsafe::Pointer))) == nil {
        p.mu.lock()
        defer p.mu.unlock()
        if p.proc == nil {
            let mutable e = p.l.load()
            if e != nil {
                return e
            }
            let (proc, _tmp) = p.l.dll.find_proc(p.name)
            e = _tmp
            if e != nil {
                return e
            }
            atomic::store_pointer((((&p.proc) as unsafe::Pointer) as (&unsafe::Pointer)), (proc as unsafe::Pointer))
        }
    }
    return nil
}

// mustFind is like Find but panics if search fails.
function (p: &LazyProc).must_find() {
    let e = p.find()
    if e != nil {
        panic(e)
    }
}

// Addr returns the address of the procedure represented by p.
// The return value can be passed to Syscall to run the procedure.
// It will panic if the procedure cannot be found.
export function (p: &LazyProc).addr() -> uintptr {
    p.must_find()
    return p.proc.addr()
}

// Call executes procedure p with arguments a. It will panic, if more than 15 arguments
// are supplied. It will also panic if the procedure cannot be found.
//
// The returned error is always non-nil, constructed from the result of GetLastError.
// Callers must inspect the primary return value to decide whether an error occurred
// (according to the semantics of the specific function being called) before consulting
// the error. The error will be guaranteed to contain windows.Errno.
export function (p: &LazyProc).call(a: [uintptr]...) -> (uintptr, uintptr, Error) {
    p.must_find()
    return p.proc.call(a...)
}

let mutable can_do_search_system32_once: struct { export sync::Once, v: boolean }

function init_can_do_search_system32() {
    can_do_search_system32_once.v = (modkernel32.new_proc("AddDllDirectory").find() == nil)
}

function can_do_search_system32() -> boolean {
    can_do_search_system32_once.do(init_can_do_search_system32)
    return can_do_search_system32_once.v
}

function is_base_name(name: string) -> boolean {
    for c in name {
        if (c == ':') or (c == '/') or (c == '\\') {
            return false
        }
    }
    return true
}

// loadLibraryEx wraps the Windows LoadLibraryEx function.
//
// See https://msdn.microsoft.com/en-us/library/windows/desktop/ms684179(v=vs.85).aspx
//
// If name is not an absolute path, LoadLibraryEx searches for the DLL
// in a variety of automatic locations unless constrained by flags.
// See: https://msdn.microsoft.com/en-us/library/ff919712%28VS.85%29.aspx
function load_library_ex_2(name: string, system: boolean) -> (&DLL, Error) {
    let mutable load_dll_1 = name
    let mutable flags: uintptr = 0
    if system {
        if can_do_search_system32() {
            flags = LOAD_LIBRARY_SEARCH_SYSTEM32
        } else if is_base_name(name) {
            let (systemdir, err) = get_system_directory()
            if err != nil {
                return (nil, err)
            }
            load_dll_1 = systemdir + "\\" + name
        }
    }
    let (h, err_1) = load_library_ex(load_dll_1, 0, flags)
    if err_1 != nil {
        return (nil, err_1)
    }
    return (&DLL { name: name, handle: h }, nil)
}
