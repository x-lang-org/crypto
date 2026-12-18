// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Windows system calls.

module windows

import errors as errorspkg
import fmt
import runtime
import sync
import syscall
import time
import unicode.utf16
import unsafe

export type Handle = uintptr
export type HWND = uintptr

export const INVALID_HANDLE = ~(0 as Handle)
export const INVALID_HWND = ~(0 as HWND)
// Flags for DefineDosDevice.
export const DDD_EXACT_MATCH_ON_REMOVE = 0x00000004
export const DDD_NO_BROADCAST_SYSTEM = 0x00000008
export const DDD_RAW_TARGET_PATH = 0x00000001
export const DDD_REMOVE_DEFINITION = 0x00000002
// Return values for GetDriveType.
export const DRIVE_UNKNOWN = 0
export const DRIVE_NO_ROOT_DIR = 1
export const DRIVE_REMOVABLE = 2
export const DRIVE_FIXED = 3
export const DRIVE_REMOTE = 4
export const DRIVE_CDROM = 5
export const DRIVE_RAMDISK = 6
// File system flags from GetVolumeInformation and GetVolumeInformationByHandle.
export const FILE_CASE_SENSITIVE_SEARCH = 0x00000001
export const FILE_CASE_PRESERVED_NAMES = 0x00000002
export const FILE_FILE_COMPRESSION = 0x00000010
export const FILE_DAX_VOLUME = 0x20000000
export const FILE_NAMED_STREAMS = 0x00040000
export const FILE_PERSISTENT_ACLS = 0x00000008
export const FILE_READ_ONLY_VOLUME = 0x00080000
export const FILE_SEQUENTIAL_WRITE_ONCE = 0x00100000
export const FILE_SUPPORTS_ENCRYPTION = 0x00020000
export const FILE_SUPPORTS_EXTENDED_ATTRIBUTES = 0x00800000
export const FILE_SUPPORTS_HARD_LINKS = 0x00400000
export const FILE_SUPPORTS_OBJECT_IDS = 0x00010000
export const FILE_SUPPORTS_OPEN_BY_FILE_ID = 0x01000000
export const FILE_SUPPORTS_REPARSE_POINTS = 0x00000080
export const FILE_SUPPORTS_SPARSE_FILES = 0x00000040
export const FILE_SUPPORTS_TRANSACTIONS = 0x00200000
export const FILE_SUPPORTS_USN_JOURNAL = 0x02000000
export const FILE_UNICODE_ON_DISK = 0x00000004
export const FILE_VOLUME_IS_COMPRESSED = 0x00008000
export const FILE_VOLUME_QUOTAS = 0x00000020
// Flags for LockFileEx.
export const LOCKFILE_FAIL_IMMEDIATELY = 0x00000001
export const LOCKFILE_EXCLUSIVE_LOCK = 0x00000002
// Return value of SleepEx and other APC functions
export const WAIT_IO_COMPLETION = 0x000000C0

// StringToUTF16 is deprecated. Use UTF16FromString instead.
// If s contains a NUL byte this function panics instead of
// returning an error.
export function string_to_utf16(s: string) -> [uint16] {
    let (a, err) = utf16_from_string(s)
    if err != nil {
        panic("windows: string with NUL passed to StringToUTF16")
    }
    return a
}

// UTF16FromString returns the UTF-16 encoding of the UTF-8 string
// s, with a terminating NUL added. If s contains a NUL byte at any
// location, it returns (nil, syscall.EINVAL).
export function utf16_from_string(s: string) -> ([uint16], Error) {
    return syscall::utf16_from_string(s)
}

// UTF16ToString returns the UTF-8 encoding of the UTF-16 sequence s,
// with a terminating NUL and any bytes after the NUL removed.
export function utf16_to_string(s: [uint16]) -> string {
    return syscall::utf16_to_string(s)
}

// StringToUTF16Ptr is deprecated. Use UTF16PtrFromString instead.
// If s contains a NUL byte this function panics instead of
// returning an error.
export function string_to_utf16_ptr(s: string) -> &uint16 {
    return &string_to_utf16(s)[0]
}

// UTF16PtrFromString returns pointer to the UTF-16 encoding of
// the UTF-8 string s, with a terminating NUL added. If s
// contains a NUL byte at any location, it returns (nil, syscall.EINVAL).
export function utf16_ptr_from_string(s: string) -> (&uint16, Error) {
    let (a, err) = utf16_from_string(s)
    if err != nil {
        return (nil, err)
    }
    return (&a[0], nil)
}

// UTF16PtrToString takes a pointer to a UTF-16 sequence and returns the corresponding UTF-8 encoded string.
// If the pointer is nil, it returns the empty string. It assumes that the UTF-16 sequence is terminated
// at a zero word; if the zero word is not present, the program may crash.
export function utf16_ptr_to_string(p: &uint16) -> string {
    if p == nil {
        return ""
    }
    if *p == 0 {
        return ""
    }
    let mutable n = 0
    {
        let mutable ptr = (p as unsafe::Pointer)
        while *(ptr as (&uint16)) != 0 {
            ptr = (((ptr as uintptr) + unsafe::sizeof(*p)) as unsafe::Pointer)
            n += 1
        }
    }
    return utf16_to_string(unsafe::slice(p, n))
}

export function getpagesize() -> integer {
    return 4096
}

// NewCallback converts a Go function to a function pointer conforming to the stdcall calling convention.
// This is useful when interoperating with Windows code requiring callbacks.
// The argument is expected to be a function with one uintptr-sized result. The function must not have arguments with size larger than the size of uintptr.
export function new_callback(fn: any) -> uintptr {
    return syscall::new_callback(fn)
}

// NewCallbackCDecl converts a Go function to a function pointer conforming to the cdecl calling convention.
// This is useful when interoperating with Windows code requiring callbacks.
// The argument is expected to be a function with one uintptr-sized result. The function must not have arguments with size larger than the size of uintptr.
export function new_callback_c_decl(fn: any) -> uintptr {
    return syscall::new_callback_c_decl(fn)
}

// GetCurrentProcess returns the handle for the current process.
// It is a pseudo handle that does not need to be closed.
// The returned error is always nil.
//
// Deprecated: use CurrentProcess for the same Handle without the nil
// error.
export function get_current_process() -> (Handle, Error) {
    return (current_process(), nil)
}

// CurrentProcess returns the handle for the current process.
// It is a pseudo handle that does not need to be closed.
export function current_process() -> Handle {
    return ((~((1 - 1) as uintptr)) as Handle)
}

// GetCurrentThread returns the handle for the current thread.
// It is a pseudo handle that does not need to be closed.
// The returned error is always nil.
//
// Deprecated: use CurrentThread for the same Handle without the nil
// error.
export function get_current_thread() -> (Handle, Error) {
    return (current_thread(), nil)
}

// CurrentThread returns the handle for the current thread.
// It is a pseudo handle that does not need to be closed.
export function current_thread() -> Handle {
    return ((~((2 - 1) as uintptr)) as Handle)
}

// GetProcAddressByOrdinal retrieves the address of the exported
// function from module by ordinal.
export function get_proc_address_by_ordinal(module_: Handle, ordinal: uintptr) -> (uintptr, Error) {
    let mutable proc: uintptr = 0
    _ = proc
    let mutable err: Error = nil
    _ = err
    let (r0, _, e1) = syscall::syscall_n(proc_get_proc_address.addr(), (module_ as uintptr), ordinal)
    proc = (r0 as uintptr)
    if proc == 0 {
        err = errno_err(e1)
    }
    return (proc, err)
}

export function exit(code: integer) {
    exit_process((code as uint32))
}

function make_inherit_sa() -> &SecurityAttributes {
    let mutable sa: SecurityAttributes = SecurityAttributes {}
    sa.length = (unsafe::sizeof(sa) as uint32)
    sa.inherit_handle = 1
    return &sa
}

export function open(path: string, mode: integer, perm: uint32) -> (Handle, Error) {
    let mutable err: Error = nil
    _ = err
    if path.length() == 0 {
        return (INVALID_HANDLE, ERROR_FILE_NOT_FOUND)
    }
    let (pathp, _tmp) = utf16_ptr_from_string(path)
    err = _tmp
    if err != nil {
        return (INVALID_HANDLE, err)
    }
    let mutable access: uint32 = 0
    when mode & (O_RDONLY | O_WRONLY | O_RDWR) is {
        O_RDONLY => {
            access = GENERIC_READ
        }
        O_WRONLY => {
            access = GENERIC_WRITE
        }
        O_RDWR => {
            access = GENERIC_READ | GENERIC_WRITE
        }
    }
    if (mode & O_CREAT) != 0 {
        access |= GENERIC_WRITE
    }
    if (mode & O_APPEND) != 0 {
        access &= ~(GENERIC_WRITE as uint32)
        access |= FILE_APPEND_DATA
    }
    let sharemode = ((FILE_SHARE_READ | FILE_SHARE_WRITE) as uint32)
    let mutable sa: &SecurityAttributes = nil
    if (mode & O_CLOEXEC) == 0 {
        sa = make_inherit_sa()
    }
    let mutable createmode: uint32 = 0
    when {
        ((mode & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL)) => {
            createmode = CREATE_NEW
        }
        ((mode & (O_CREAT | O_TRUNC)) == (O_CREAT | O_TRUNC)) => {
            createmode = CREATE_ALWAYS
        }
        ((mode & O_CREAT) == O_CREAT) => {
            createmode = OPEN_ALWAYS
        }
        ((mode & O_TRUNC) == O_TRUNC) => {
            createmode = TRUNCATE_EXISTING
        }
        _ => {
            createmode = OPEN_EXISTING
        }
    }
    let mutable attrs: uint32 = FILE_ATTRIBUTE_NORMAL
    if (perm & S_IWRITE) == 0 {
        attrs = FILE_ATTRIBUTE_READONLY
    }
    let (h, e) = create_file(pathp, access, sharemode, sa, createmode, attrs, 0)
    return (h, e)
}

export function read(fd: Handle, p: [byte]) -> (integer, Error) {
    let done: uint32 = 0
    let e = read_file(fd, p, &done, nil)
    if e != nil {
        if e == ERROR_BROKEN_PIPE {
            return (0, nil)
        }
        return (0, e)
    }
    return ((done as integer), nil)
}

export function write(fd: Handle, p: [byte]) -> (integer, Error) {
    if RACEENABLED {
        race_release_merge(((&io_sync) as unsafe::Pointer))
    }
    let done: uint32 = 0
    let e = write_file(fd, p, &done, nil)
    if e != nil {
        return (0, e)
    }
    return ((done as integer), nil)
}

export function read_file(fd: Handle, p: [byte], done: &uint32, overlapped: &Overlapped) -> Error {
    let err = read_file_1(fd, p, done, overlapped)
    if RACEENABLED {
        if *done > 0 {
            race_write_range(((&p[0]) as unsafe::Pointer), ((*done) as integer))
        }
        race_acquire(((&io_sync) as unsafe::Pointer))
    }
    return err
}

export function write_file(fd: Handle, p: [byte], done: &uint32, overlapped: &Overlapped) -> Error {
    if RACEENABLED {
        race_release_merge(((&io_sync) as unsafe::Pointer))
    }
    let err = write_file_1(fd, p, done, overlapped)
    if RACEENABLED and (*done > 0) {
        race_read_range(((&p[0]) as unsafe::Pointer), ((*done) as integer))
    }
    return err
}

let mutable io_sync: int64

export function seek(fd: Handle, offset: int64, whence: integer) -> (int64, Error) {
    let mutable w: uint32 = 0
    when whence is {
        0 => {
            w = FILE_BEGIN
        }
        1 => {
            w = FILE_CURRENT
        }
        2 => {
            w = FILE_END
        }
    }
    let hi = ((offset >> 32) as int32)
    let lo = (offset as int32)
    let (ft, _) = get_file_type(fd)
    if ft == FILE_TYPE_PIPE {
        return (0, syscall::EPIPE)
    }
    let (rlo, e) = set_file_pointer(fd, lo, &hi, w)
    if e != nil {
        return (0, e)
    }
    return (((hi as int64) << 32) + (rlo as int64), nil)
}

export function close(fd: Handle) -> Error {
    return close_handle(fd)
}

export let stdin = get_std_handle_1(STD_INPUT_HANDLE)
export let stdout = get_std_handle_1(STD_OUTPUT_HANDLE)
export let stderr = get_std_handle_1(STD_ERROR_HANDLE)

function get_std_handle_1(stdhandle: uint32) -> Handle {
    let (r, _) = get_std_handle(stdhandle)
    return r
}

export const IMPLEMENTS_GETWD = true

export function getwd() -> (string, Error) {
    let b = ([uint16])::with_length(300)
    let (n, e) = get_current_directory((b.length() as uint32), &b[0])
    if e != nil {
        return ("", e)
    }
    return ((utf16::decode(b[0..<n]) as string), nil)
}

export function chdir(path: string) -> Error {
    let mutable err: Error = nil
    _ = err
    let (pathp, _tmp) = utf16_ptr_from_string(path)
    err = _tmp
    if err != nil {
        return err
    }
    return set_current_directory(pathp)
}

export function mkdir(path: string, mode: uint32) -> Error {
    let mutable err: Error = nil
    _ = err
    let (pathp, _tmp) = utf16_ptr_from_string(path)
    err = _tmp
    if err != nil {
        return err
    }
    return create_directory(pathp, nil)
}

export function rmdir(path: string) -> Error {
    let mutable err: Error = nil
    _ = err
    let (pathp, _tmp) = utf16_ptr_from_string(path)
    err = _tmp
    if err != nil {
        return err
    }
    return remove_directory(pathp)
}

export function unlink(path: string) -> Error {
    let mutable err: Error = nil
    _ = err
    let (pathp, _tmp) = utf16_ptr_from_string(path)
    err = _tmp
    if err != nil {
        return err
    }
    return delete_file(pathp)
}

export function rename(oldpath: string, newpath: string) -> Error {
    let mutable err: Error = nil
    _ = err
    let (from, _tmp) = utf16_ptr_from_string(oldpath)
    err = _tmp
    if err != nil {
        return err
    }
    let (to, _tmp_1) = utf16_ptr_from_string(newpath)
    err = _tmp_1
    if err != nil {
        return err
    }
    return move_file_ex(from, to, MOVEFILE_REPLACE_EXISTING)
}

export function computer_name() -> (string, Error) {
    let n: uint32 = MAX_COMPUTERNAME_LENGTH + 1
    let b = ([uint16])::with_length(n)
    let e = get_computer_name(&b[0], &n)
    if e != nil {
        return ("", e)
    }
    return ((utf16::decode(b[0..<n]) as string), nil)
}

export function duration_since_boot() -> time::Duration {
    return (get_tick_count64() as time::Duration) * time::MILLISECOND
}

export function ftruncate(fd: Handle, length: int64) -> Error {
    struct FILE_END_OF_FILE_INFO_1 {
        export end_of_file: int64 `json:"EndOfFile" xml:"EndOfFile,xdefault"`,
    }
    let mutable info: FILE_END_OF_FILE_INFO_1 = FILE_END_OF_FILE_INFO_1 {}
    info.end_of_file = length
    return set_file_information_by_handle(fd, FILE_END_OF_FILE_INFO, (((&info) as unsafe::Pointer) as (&byte)), (unsafe::sizeof(info) as uint32))
}

export function gettimeofday(tv: &Timeval) -> Error {
    let ft: Filetime = Filetime {}
    get_system_time_as_file_time(&ft)
    *tv = nsec_to_timeval(ft.nanoseconds())
    return nil
}

export function pipe(mutable p: [Handle]) -> Error {
    if p.length() != 2 {
        return syscall::EINVAL
    }
    let r: Handle = 0
    let w: Handle = 0
    let e = create_pipe(&r, &w, make_inherit_sa(), 0)
    if e != nil {
        return e
    }
    p[0] = r
    p[1] = w
    return nil
}

export function utimes(path: string, tv: [Timeval]) -> Error {
    if tv.length() != 2 {
        return syscall::EINVAL
    }
    let (pathp, mutable e) = utf16_ptr_from_string(path)
    if e != nil {
        return e
    }
    let (h, _tmp) = create_file(pathp, FILE_WRITE_ATTRIBUTES, FILE_SHARE_WRITE, nil, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, 0)
    e = _tmp
    if e != nil {
        return e
    }
    defer close_handle(h)
    let a = nsec_to_filetime(tv[0].nanoseconds())
    let w = nsec_to_filetime(tv[1].nanoseconds())
    return set_file_time(h, nil, &a, &w)
}

export function utimes_nano(path: string, ts: [Timespec]) -> Error {
    if ts.length() != 2 {
        return syscall::EINVAL
    }
    let (pathp, mutable e) = utf16_ptr_from_string(path)
    if e != nil {
        return e
    }
    let (h, _tmp) = create_file(pathp, FILE_WRITE_ATTRIBUTES, FILE_SHARE_WRITE, nil, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, 0)
    e = _tmp
    if e != nil {
        return e
    }
    defer close_handle(h)
    let a = nsec_to_filetime(timespec_to_nsec(ts[0]))
    let w = nsec_to_filetime(timespec_to_nsec(ts[1]))
    return set_file_time(h, nil, &a, &w)
}

export function fsync(fd: Handle) -> Error {
    return flush_file_buffers(fd)
}

export function chmod(path: string, mode: uint32) -> Error {
    let (p, mutable e) = utf16_ptr_from_string(path)
    if e != nil {
        return e
    }
    let (mutable attrs, _tmp) = get_file_attributes(p)
    e = _tmp
    if e != nil {
        return e
    }
    if (mode & S_IWRITE) != 0 {
        attrs &= ~(FILE_ATTRIBUTE_READONLY as uint32)
    } else {
        attrs |= FILE_ATTRIBUTE_READONLY
    }
    return set_file_attributes(p, attrs)
}

export function load_get_system_time_precise_as_file_time() -> Error {
    return proc_get_system_time_precise_as_file_time.find()
}

export function load_cancel_io_ex() -> Error {
    return proc_cancel_io_ex.find()
}

export function load_set_file_completion_notification_modes() -> Error {
    return proc_set_file_completion_notification_modes.find()
}

export function wait_for_multiple_objects(handles: [Handle], wait_all: boolean, wait_milliseconds: uint32) -> (uint32, Error) {
    let mutable handle_ptr: &Handle = nil
    if handles.length() > 0 {
        handle_ptr = &handles[0]
    }
    return wait_for_multiple_objects_1((handles.length() as uint32), ((handle_ptr as unsafe::Pointer) as uintptr), wait_all, wait_milliseconds)
}

const SOCKET_ERROR = ((~(0 as uint32)) as uintptr)

// For testing: clients can set this flag to force
// creation of IPv6 sockets to return EAFNOSUPPORT.
export let mutable socket_disable_i_pv6: boolean

export struct RawSockaddrInet4 {
    export family: uint16 `json:"Family" xml:"Family,xdefault"`,
    export port: uint16 `json:"Port" xml:"Port,xdefault"`,
    export addr: [byte; 4] `json:"Addr" xml:"Addr,xdefault"`,
    export zero: [uint8; 8] `json:"Zero" xml:"Zero,xdefault"`,
}

export struct RawSockaddrInet6 {
    export family: uint16 `json:"Family" xml:"Family,xdefault"`,
    export port: uint16 `json:"Port" xml:"Port,xdefault"`,
    export flowinfo: uint32 `json:"Flowinfo" xml:"Flowinfo,xdefault"`,
    export addr: [byte; 16] `json:"Addr" xml:"Addr,xdefault"`,
    export scope_id: uint32 `json:"Scope_id" xml:"Scope_id,xdefault"`,
}

// RawSockaddrInet is a union that contains an IPv4, an IPv6 address, or an address family. See
// https://learn.microsoft.com/en-us/windows/win32/api/ws2ipdef/ns-ws2ipdef-sockaddr_inet.
//
// A [*RawSockaddrInet] may be converted to a [*RawSockaddrInet4] or [*RawSockaddrInet6] using
// unsafe, depending on the address family.
export struct RawSockaddrInet {
    export family: uint16 `json:"Family" xml:"Family,xdefault"`,
    export port: uint16 `json:"Port" xml:"Port,xdefault"`,
    export data: [uint32; 6] `json:"Data" xml:"Data,xdefault"`,
}

export struct RawSockaddr {
    export family: uint16 `json:"Family" xml:"Family,xdefault"`,
    export data: [int8; 14] `json:"Data" xml:"Data,xdefault"`,
}

export struct RawSockaddrAny {
    export addr: RawSockaddr `json:"Addr" xml:"Addr,xdefault"`,
    export pad: [int8; 100] `json:"Pad" xml:"Pad,xdefault"`,
}

export interface Sockaddr {
    private function sockaddr_1() -> (unsafe::Pointer, int32, Error)
}

export struct SockaddrInet4 {
    export port: integer `json:"Port" xml:"Port,xdefault"`,
    export addr: [byte; 4] `json:"Addr" xml:"Addr,xdefault"`,
    raw: RawSockaddrInet4,
}

function (mutable sa: &SockaddrInet4).sockaddr_1() -> (unsafe::Pointer, int32, Error) {
    if (sa.port < 0) or (sa.port > 0xFFFF) {
        return (nil, 0, syscall::EINVAL)
    }
    sa.raw.family = AF_INET
    let mutable p = (((&sa.raw.port) as unsafe::Pointer) as (&[byte; 2]))
    p[0] = ((sa.port >> 8) as byte)
    p[1] = (sa.port as byte)
    sa.raw.addr = sa.addr
    return (((&sa.raw) as unsafe::Pointer), (unsafe::sizeof(sa.raw) as int32), nil)
}

export struct SockaddrInet6 {
    export port: integer `json:"Port" xml:"Port,xdefault"`,
    export zone_id: uint32 `json:"ZoneId" xml:"ZoneId,xdefault"`,
    export addr: [byte; 16] `json:"Addr" xml:"Addr,xdefault"`,
    raw: RawSockaddrInet6,
}

function (mutable sa: &SockaddrInet6).sockaddr_1() -> (unsafe::Pointer, int32, Error) {
    if (sa.port < 0) or (sa.port > 0xFFFF) {
        return (nil, 0, syscall::EINVAL)
    }
    sa.raw.family = AF_INET6
    let mutable p = (((&sa.raw.port) as unsafe::Pointer) as (&[byte; 2]))
    p[0] = ((sa.port >> 8) as byte)
    p[1] = (sa.port as byte)
    sa.raw.scope_id = sa.zone_id
    sa.raw.addr = sa.addr
    return (((&sa.raw) as unsafe::Pointer), (unsafe::sizeof(sa.raw) as int32), nil)
}

export struct RawSockaddrUnix {
    export family: uint16 `json:"Family" xml:"Family,xdefault"`,
    export path: [int8; UNIX_PATH_MAX] `json:"Path" xml:"Path,xdefault"`,
}

export struct SockaddrUnix {
    export name: string `json:"Name" xml:"Name,xdefault"`,
    raw: RawSockaddrUnix,
}

function (mutable sa: &SockaddrUnix).sockaddr_1() -> (unsafe::Pointer, int32, Error) {
    let name = sa.name
    let n = name.length()
    if n > sa.raw.path.length() {
        return (nil, 0, syscall::EINVAL)
    }
    if (n == sa.raw.path.length()) and (name[0] != '@') {
        return (nil, 0, syscall::EINVAL)
    }
    sa.raw.family = AF_UNIX
    {
        let mutable i = 0
        while i < n {
            sa.raw.path[i] = (name[i] as int8)
            i += 1
        }
    }
    let mutable sl = (2 as int32)
    if n > 0 {
        sl += (n as int32) + 1
    }
    if (sa.raw.path[0] == '@') or ((sa.raw.path[0] == 0) and (sl > 3)) {
        sa.raw.path[0] = 0
        sl -= 1
    }
    return (((&sa.raw) as unsafe::Pointer), sl, nil)
}

export struct RawSockaddrBth {
    export address_family: [byte; 2] `json:"AddressFamily" xml:"AddressFamily,xdefault"`,
    export bt_addr: [byte; 8] `json:"BtAddr" xml:"BtAddr,xdefault"`,
    export service_class_id: [byte; 16] `json:"ServiceClassId" xml:"ServiceClassId,xdefault"`,
    export port: [byte; 4] `json:"Port" xml:"Port,xdefault"`,
}

export struct SockaddrBth {
    export bt_addr: uint64 `json:"BtAddr" xml:"BtAddr,xdefault"`,
    export service_class_id: GUID `json:"ServiceClassId" xml:"ServiceClassId,xdefault"`,
    export port: uint32 `json:"Port" xml:"Port,xdefault"`,
    raw: RawSockaddrBth,
}

function (mutable sa: &SockaddrBth).sockaddr_1() -> (unsafe::Pointer, int32, Error) {
    let family = AF_BTH
    sa.raw = RawSockaddrBth { address_family: *(((&family) as unsafe::Pointer) as (&[byte; 2])), bt_addr: *(((&sa.bt_addr) as unsafe::Pointer) as (&[byte; 8])), port: *(((&sa.port) as unsafe::Pointer) as (&[byte; 4])), service_class_id: *(((&sa.service_class_id) as unsafe::Pointer) as (&[byte; 16])) }
    return (((&sa.raw) as unsafe::Pointer), (unsafe::sizeof(sa.raw) as int32), nil)
}

export function (rsa: &RawSockaddrAny).sockaddr() -> (Sockaddr, Error) {
    when rsa.addr.family is {
        AF_UNIX => {
            let mutable pp = ((rsa as unsafe::Pointer) as (&RawSockaddrUnix))
            let mutable sa = &SockaddrUnix {}
            if pp.path[0] == 0 {
                pp.path[0] = '@'
            }
            let mutable n = 0
            while (n < pp.path.length()) and (pp.path[n] != 0) {
                n += 1
            }
            sa.name = (unsafe::slice((((&pp.path[0]) as unsafe::Pointer) as (&byte)), n) as string)
            return (sa, nil)
        }
        AF_INET => {
            let mutable pp_1 = ((rsa as unsafe::Pointer) as (&RawSockaddrInet4))
            let mutable sa_1 = &SockaddrInet4 {}
            let p = (((&pp_1.port) as unsafe::Pointer) as (&[byte; 2]))
            sa_1.port = ((p[0] as integer) << 8) + (p[1] as integer)
            sa_1.addr = pp_1.addr
            return (sa_1, nil)
        }
        AF_INET6 => {
            let mutable pp_2 = ((rsa as unsafe::Pointer) as (&RawSockaddrInet6))
            let mutable sa_2 = &SockaddrInet6 {}
            let p_1 = (((&pp_2.port) as unsafe::Pointer) as (&[byte; 2]))
            sa_2.port = ((p_1[0] as integer) << 8) + (p_1[1] as integer)
            sa_2.zone_id = pp_2.scope_id
            sa_2.addr = pp_2.addr
            return (sa_2, nil)
        }
    }
    return (nil, syscall::EAFNOSUPPORT)
}

export function socket(domain: integer, typ: integer, proto: integer) -> (Handle, Error) {
    if (domain == AF_INET6) and socket_disable_i_pv6 {
        return (INVALID_HANDLE, syscall::EAFNOSUPPORT)
    }
    return socket_1((domain as int32), (typ as int32), (proto as int32))
}

export function setsockopt_int(fd: Handle, level: integer, opt: integer, value: integer) -> Error {
    let v = (value as int32)
    return setsockopt(fd, (level as int32), (opt as int32), (((&v) as unsafe::Pointer) as (&byte)), (unsafe::sizeof(v) as int32))
}

export function bind(fd: Handle, sa: Sockaddr) -> Error {
    let mutable err: Error = nil
    _ = err
    let (ptr, n, _tmp) = sa.sockaddr_1()
    err = _tmp
    if err != nil {
        return err
    }
    return bind_1(fd, ptr, n)
}

export function connect(fd: Handle, sa: Sockaddr) -> Error {
    let mutable err: Error = nil
    _ = err
    let (ptr, n, _tmp) = sa.sockaddr_1()
    err = _tmp
    if err != nil {
        return err
    }
    return connect_1(fd, ptr, n)
}

export function get_best_interface_ex(sa: Sockaddr, pdw_best_if_index: &uint32) -> Error {
    let mutable err: Error = nil
    _ = err
    let (ptr, _, _tmp) = sa.sockaddr_1()
    err = _tmp
    if err != nil {
        return err
    }
    return get_best_interface_ex_1(ptr, pdw_best_if_index)
}

export function getsockname(fd: Handle) -> (Sockaddr, Error) {
    let mutable err: Error = nil
    _ = err
    let rsa: RawSockaddrAny = RawSockaddrAny {}
    let l = (unsafe::sizeof(rsa) as int32)
    {
        err = getsockname_1(fd, &rsa, &l)
        if err != nil {
            return (nil, err)
        }
    }
    return rsa.sockaddr()
}

export function getpeername(fd: Handle) -> (Sockaddr, Error) {
    let mutable err: Error = nil
    _ = err
    let rsa: RawSockaddrAny = RawSockaddrAny {}
    let l = (unsafe::sizeof(rsa) as int32)
    {
        err = getpeername_1(fd, &rsa, &l)
        if err != nil {
            return (nil, err)
        }
    }
    return rsa.sockaddr()
}

export function listen(s: Handle, n: integer) -> Error {
    return listen_1(s, (n as int32))
}

export function shutdown(fd: Handle, how: integer) -> Error {
    return shutdown_1(fd, (how as int32))
}

export function wsa_sendto(s: Handle, bufs: &WSABuf, bufcnt: uint32, sent: &uint32, flags: uint32, to: Sockaddr, overlapped: &Overlapped, croutine: &byte) -> Error {
    let mutable err: Error = nil
    _ = err
    let mutable rsa: unsafe::Pointer = nil
    let mutable l: int32 = 0
    if to != nil {
        (rsa, l, err) = to.sockaddr_1()
        if err != nil {
            return err
        }
    }
    return wsa_send_to(s, bufs, bufcnt, sent, flags, ((rsa as unsafe::Pointer) as (&RawSockaddrAny)), l, overlapped, croutine)
}

export function load_get_addr_info() -> Error {
    return proc_get_addr_info_w.find()
}

let mutable connect_ex_func: struct { once: sync::Once, addr: uintptr, err: Error }

export function load_connect_ex() -> Error {
    connect_ex_func.once.do(function() {
        let mutable s: Handle = 0
        (s, connect_ex_func.err) = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        if connect_ex_func.err != nil {
            return
        }
        defer close_handle(s)
        let n: uint32 = 0
        connect_ex_func.err = wsa_ioctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, (((&wsaid_connectex) as unsafe::Pointer) as (&byte)), (unsafe::sizeof(wsaid_connectex) as uint32), (((&connect_ex_func.addr) as unsafe::Pointer) as (&byte)), (unsafe::sizeof(connect_ex_func.addr) as uint32), &n, nil, 0)
    })
    return connect_ex_func.err
}

function connect_ex_1(s: Handle, name: unsafe::Pointer, namelen: int32, send_buf: &byte, send_data_len: uint32, bytes_sent: &uint32, overlapped: &Overlapped) -> Error {
    let mutable err: Error = nil
    _ = err
    let (r1, _, e1) = syscall::syscall_n(connect_ex_func.addr, (s as uintptr), (name as uintptr), (namelen as uintptr), ((send_buf as unsafe::Pointer) as uintptr), (send_data_len as uintptr), ((bytes_sent as unsafe::Pointer) as uintptr), ((overlapped as unsafe::Pointer) as uintptr))
    if r1 == 0 {
        if e1 != 0 {
            err = (e1 as Error)
        } else {
            err = syscall::EINVAL
        }
    }
    return err
}

export function connect_ex(fd: Handle, sa: Sockaddr, send_buf: &byte, send_data_len: uint32, bytes_sent: &uint32, overlapped: &Overlapped) -> Error {
    let mutable err = load_connect_ex()
    if err != nil {
        return errorspkg::new("failed to find ConnectEx: " + err.error())
    }
    let (ptr, n, _tmp) = sa.sockaddr_1()
    err = _tmp
    if err != nil {
        return err
    }
    return connect_ex_1(fd, ptr, n, send_buf, send_data_len, bytes_sent, overlapped)
}

let mutable send_recv_msg_func: struct { once: sync::Once, send_addr: uintptr, recv_addr: uintptr, err: Error }

function load_wsa_send_recv_msg() -> Error {
    send_recv_msg_func.once.do(function() {
        let mutable s: Handle = 0
        (s, send_recv_msg_func.err) = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        if send_recv_msg_func.err != nil {
            return
        }
        defer close_handle(s)
        let n: uint32 = 0
        send_recv_msg_func.err = wsa_ioctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, (((&wsaid_wsarecvmsg) as unsafe::Pointer) as (&byte)), (unsafe::sizeof(wsaid_wsarecvmsg) as uint32), (((&send_recv_msg_func.recv_addr) as unsafe::Pointer) as (&byte)), (unsafe::sizeof(send_recv_msg_func.recv_addr) as uint32), &n, nil, 0)
        if send_recv_msg_func.err != nil {
            return
        }
        send_recv_msg_func.err = wsa_ioctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, (((&wsaid_wsasendmsg) as unsafe::Pointer) as (&byte)), (unsafe::sizeof(wsaid_wsasendmsg) as uint32), (((&send_recv_msg_func.send_addr) as unsafe::Pointer) as (&byte)), (unsafe::sizeof(send_recv_msg_func.send_addr) as uint32), &n, nil, 0)
    })
    return send_recv_msg_func.err
}

export function wsa_send_msg(fd: Handle, msg: &WSAMsg, flags: uint32, bytes_sent: &uint32, overlapped: &Overlapped, croutine: &byte) -> Error {
    let mutable err = load_wsa_send_recv_msg()
    if err != nil {
        return err
    }
    let (r1, _, e1) = syscall::syscall_n(send_recv_msg_func.send_addr, (fd as uintptr), ((msg as unsafe::Pointer) as uintptr), (flags as uintptr), ((bytes_sent as unsafe::Pointer) as uintptr), ((overlapped as unsafe::Pointer) as uintptr), ((croutine as unsafe::Pointer) as uintptr))
    if r1 == SOCKET_ERROR {
        err = errno_err(e1)
    }
    return err
}

export function wsa_recv_msg(fd: Handle, msg: &WSAMsg, bytes_received: &uint32, overlapped: &Overlapped, croutine: &byte) -> Error {
    let mutable err = load_wsa_send_recv_msg()
    if err != nil {
        return err
    }
    let (r1, _, e1) = syscall::syscall_n(send_recv_msg_func.recv_addr, (fd as uintptr), ((msg as unsafe::Pointer) as uintptr), ((bytes_received as unsafe::Pointer) as uintptr), ((overlapped as unsafe::Pointer) as uintptr), ((croutine as unsafe::Pointer) as uintptr))
    if r1 == SOCKET_ERROR {
        err = errno_err(e1)
    }
    return err
}

// Invented structures to support what package os expects.
export struct Rusage {
    export creation_time: Filetime `json:"CreationTime" xml:"CreationTime,xdefault"`,
    export exit_time: Filetime `json:"ExitTime" xml:"ExitTime,xdefault"`,
    export kernel_time: Filetime `json:"KernelTime" xml:"KernelTime,xdefault"`,
    export user_time: Filetime `json:"UserTime" xml:"UserTime,xdefault"`,
}

export struct WaitStatus {
    export exit_code: uint32 `json:"ExitCode" xml:"ExitCode,xdefault"`,
}

export function (w: WaitStatus).exited() -> boolean {
    return true
}

export function (w: WaitStatus).exit_status() -> integer {
    return (w.exit_code as integer)
}

export function (w: WaitStatus).signal() -> Signal {
    return -1
}

export function (w: WaitStatus).core_dump() -> boolean {
    return false
}

export function (w: WaitStatus).stopped() -> boolean {
    return false
}

export function (w: WaitStatus).continued() -> boolean {
    return false
}

export function (w: WaitStatus).stop_signal() -> Signal {
    return -1
}

export function (w: WaitStatus).signaled() -> boolean {
    return false
}

export function (w: WaitStatus).trap_cause() -> integer {
    return -1
}

// Timespec is an invented structure on Windows, but here for
// consistency with the corresponding package for other operating systems.
export struct Timespec {
    export sec: int64 `json:"Sec" xml:"Sec,xdefault"`,
    export nsec: int64 `json:"Nsec" xml:"Nsec,xdefault"`,
}

export function timespec_to_nsec(ts: Timespec) -> int64 {
    return ((ts.sec as int64) * 1e9) + (ts.nsec as int64)
}

export function nsec_to_timespec(nsec: int64) -> Timespec {
    let mutable ts: Timespec = Timespec {}
    _ = ts
    ts.sec = nsec / 1e9
    ts.nsec = nsec % 1e9
    return ts
}

export function accept(fd: Handle) -> (Handle, Sockaddr, Error) {
    return (0, nil, syscall::EWINDOWS)
}

export function recvfrom(fd: Handle, p: [byte], flags: integer) -> (integer, Sockaddr, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable from: Sockaddr = nil
    _ = from
    let mutable err: Error = nil
    _ = err
    let rsa: RawSockaddrAny = RawSockaddrAny {}
    let l = (unsafe::sizeof(rsa) as int32)
    let (n32, _tmp) = recvfrom_1(fd, p, (flags as int32), &rsa, &l)
    err = _tmp
    n = (n32 as integer)
    if err != nil {
        return (n, from, err)
    }
    (from, err) = rsa.sockaddr()
    return (n, from, err)
}

export function sendto(fd: Handle, p: [byte], flags: integer, to: Sockaddr) -> Error {
    let mutable err: Error = nil
    _ = err
    let (ptr, l, _tmp) = to.sockaddr_1()
    err = _tmp
    if err != nil {
        return err
    }
    return sendto_1(fd, p, (flags as int32), ptr, l)
}

export function setsockopt_timeval(fd: Handle, level: integer, opt: integer, tv: &Timeval) -> Error {
    return syscall::EWINDOWS
}

export struct Linger {
    export onoff: int32 `json:"Onoff" xml:"Onoff,xdefault"`,
    export linger: int32 `json:"Linger" xml:"Linger,xdefault"`,
}

struct SysLinger {
    export onoff: uint16 `json:"Onoff" xml:"Onoff,xdefault"`,
    export linger: uint16 `json:"Linger" xml:"Linger,xdefault"`,
}

export struct IPMreq {
    export multiaddr: [byte; 4] `json:"Multiaddr" xml:"Multiaddr,xdefault"`,
    export interface: [byte; 4] `json:"Interface" xml:"Interface,xdefault"`,
}

export struct IPv6Mreq {
    export multiaddr: [byte; 16] `json:"Multiaddr" xml:"Multiaddr,xdefault"`,
    export interface: uint32 `json:"Interface" xml:"Interface,xdefault"`,
}

export function getsockopt_int(fd: Handle, level: integer, opt: integer) -> (integer, Error) {
    let v = (0 as int32)
    let l = (unsafe::sizeof(v) as int32)
    let err = getsockopt(fd, (level as int32), (opt as int32), (((&v) as unsafe::Pointer) as (&byte)), &l)
    return ((v as integer), err)
}

export function setsockopt_linger(fd: Handle, level: integer, opt: integer, l: &Linger) -> Error {
    let sys = SysLinger { onoff: (l.onoff as uint16), linger: (l.linger as uint16) }
    return setsockopt(fd, (level as int32), (opt as int32), (((&sys) as unsafe::Pointer) as (&byte)), (unsafe::sizeof(sys) as int32))
}

export function setsockopt_inet4_addr(fd: Handle, level: integer, opt: integer, value: [byte; 4]) -> Error {
    return setsockopt(fd, (level as int32), (opt as int32), (((&value[0]) as unsafe::Pointer) as (&byte)), 4)
}

export function setsockopt_ip_mreq(fd: Handle, level: integer, opt: integer, mreq: &IPMreq) -> Error {
    return setsockopt(fd, (level as int32), (opt as int32), ((mreq as unsafe::Pointer) as (&byte)), (unsafe::sizeof(*mreq) as int32))
}

export function setsockopt_i_pv6_mreq(fd: Handle, level: integer, opt: integer, mreq: &IPv6Mreq) -> Error {
    return syscall::EWINDOWS
}

export function enum_processes(process_ids: [uint32], bytes_returned: &uint32) -> Error {
    let mutable p: &uint32 = nil
    if process_ids.length() > 0 {
        p = &process_ids[0]
    }
    let size = ((process_ids.length() * 4) as uint32)
    return enum_processes_1(p, size, bytes_returned)
}

export function getpid() -> integer {
    return (get_current_process_id() as integer)
}

export function find_first_file(name: &uint16, data: &Win32finddata) -> (Handle, Error) {
    let mutable handle: Handle = 0
    _ = handle
    let mutable err: Error = nil
    _ = err
    let data1: Win32finddata1 = Win32finddata1 {}
    (handle, err) = find_first_file1(name, &data1)
    if err == nil {
        copy_find_data(data, &data1)
    }
    return (handle, err)
}

export function find_next_file(handle: Handle, data: &Win32finddata) -> Error {
    let mutable err: Error = nil
    _ = err
    let data1: Win32finddata1 = Win32finddata1 {}
    err = find_next_file1(handle, &data1)
    if err == nil {
        copy_find_data(data, &data1)
    }
    return err
}

function get_process_entry(pid: integer) -> (&ProcessEntry32, Error) {
    let (snapshot, mutable err) = create_toolhelp32_snapshot(TH32_CS_SNAPPROCESS, 0)
    if err != nil {
        return (nil, err)
    }
    defer close_handle(snapshot)
    let mutable proc_entry: ProcessEntry32 = ProcessEntry32 {}
    proc_entry.size = (unsafe::sizeof(proc_entry) as uint32)
    {
        err = process32_first(snapshot, &proc_entry)
        if err != nil {
            return (nil, err)
        }
    }
    loop {
        if proc_entry.process_id == (pid as uint32) {
            return (&proc_entry, nil)
        }
        err = process32_next(snapshot, &proc_entry)
        if err != nil {
            return (nil, err)
        }
    }
}

export function getppid() -> integer {
    let (pe, err) = get_process_entry(getpid())
    if err != nil {
        return -1
    }
    return (pe.parent_process_id as integer)
}

// TODO(brainman): fix all needed for os
export function fchdir(fd: Handle) -> Error {
    return syscall::EWINDOWS
}

export function link(oldpath: string, newpath: string) -> Error {
    return syscall::EWINDOWS
}

export function symlink(path: string, link_1: string) -> Error {
    return syscall::EWINDOWS
}

export function fchmod(fd: Handle, mode: uint32) -> Error {
    return syscall::EWINDOWS
}

export function chown(path: string, uid: integer, gid: integer) -> Error {
    return syscall::EWINDOWS
}

export function lchown(path: string, uid: integer, gid: integer) -> Error {
    return syscall::EWINDOWS
}

export function fchown(fd: Handle, uid: integer, gid: integer) -> Error {
    return syscall::EWINDOWS
}

export function getuid() -> integer {
    return -1
}

export function geteuid() -> integer {
    return -1
}

export function getgid() -> integer {
    return -1
}

export function getegid() -> integer {
    return -1
}

export function getgroups() -> ([integer], Error) {
    return (nil, syscall::EWINDOWS)
}

export function load_create_symbolic_link() -> Error {
    return proc_create_symbolic_link_w.find()
}

// Readlink returns the destination of the named symbolic link.
export function readlink(path: string, buf: [byte]) -> (integer, Error) {
    let mutable n: integer = 0
    let mutable err: Error = nil
    function() {
        let (fd, _tmp) = create_file(string_to_utf16_ptr(path), GENERIC_READ, 0, nil, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, 0)
        err = _tmp
        if err != nil {
            (n, err) = (-1, err)
            return
        }
        defer close_handle(fd)
        let rdbbuf = ([byte])::with_length(MAXIMUM_REPARSE_DATA_BUFFER_SIZE)
        let bytes_returned: uint32 = 0
        err = device_io_control(fd, FSCTL_GET_REPARSE_POINT, nil, 0, &rdbbuf[0], (rdbbuf.length() as uint32), &bytes_returned, nil)
        if err != nil {
            (n, err) = (-1, err)
            return
        }
        let rdb = (((&rdbbuf[0]) as unsafe::Pointer) as (&ReparseDataBuffer))
        let mutable s: string = ""
        when rdb.reparse_tag is {
            IO_REPARSE_TAG_SYMLINK => {
                let data = (((&rdb.reparse_buffer) as unsafe::Pointer) as (&SymbolicLinkReparseBuffer))
                let p = (((&data.path_buffer[0]) as unsafe::Pointer) as (&[uint16; 0xffff]))
                s = utf16_to_string(p[data.print_name_offset / 2..<(data.print_name_length - data.print_name_offset) / 2])
            }
            IO_REPARSE_TAG_MOUNT_POINT => {
                let data_1 = (((&rdb.reparse_buffer) as unsafe::Pointer) as (&MountPointReparseBuffer))
                let p_1 = (((&data_1.path_buffer[0]) as unsafe::Pointer) as (&[uint16; 0xffff]))
                s = utf16_to_string(p_1[data_1.print_name_offset / 2..<(data_1.print_name_length - data_1.print_name_offset) / 2])
            }
            _ => {
                (n, err) = (-1, syscall::ENOENT)
                return
            }
        }
        n = buf.copy_from((s as [byte]))
        (n, err) = (n, nil)
        return
    }()
    return (n, err)
}

// GUIDFromString parses a string in the form of
// "{XXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}" into a GUID.
export function guid_from_string(str: string) -> (GUID, Error) {
    let guid = GUID {}
    let (str16, mutable err) = syscall::utf16_ptr_from_string(str)
    if err != nil {
        return (guid, err)
    }
    err = clsid_from_string(str16, &guid)
    if err != nil {
        return (guid, err)
    }
    return (guid, nil)
}

// GenerateGUID creates a new random GUID.
export function generate_guid() -> (GUID, Error) {
    let guid = GUID {}
    let err = co_create_guid(&guid)
    if err != nil {
        return (guid, err)
    }
    return (guid, nil)
}

// String returns the canonical string form of the GUID,
// in the form of "{XXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}".
export function (guid: GUID).string() -> string {
    let str: [uint16; 100] = ([uint16; 100])::zero()
    let chars = string_from_guid2(&guid, &str[0], (str.length() as int32))
    if chars <= 1 {
        return ""
    }
    return (utf16::decode(str[..<chars - 1]) as string)
}

// KnownFolderPath returns a well-known folder path for the current user, specified by one of
// the FOLDERID_ constants, and chosen and optionally created based on a KF_ flag.
export function known_folder_path(folder_id: &KNOWNFOLDERID, flags: uint32) -> (string, Error) {
    return (0 as Token).known_folder_path(folder_id, flags)
}

// KnownFolderPath returns a well-known folder path for the user token, specified by one of
// the FOLDERID_ constants, and chosen and optionally created based on a KF_ flag.
export function (t: Token).known_folder_path(folder_id: &KNOWNFOLDERID, flags: uint32) -> (string, Error) {
    let p: &uint16 = nil
    let err = sh_get_known_folder_path(folder_id, flags, t, &p)
    if err != nil {
        return ("", err)
    }
    defer co_task_mem_free((p as unsafe::Pointer))
    return (utf16_ptr_to_string(p), nil)
}

// RtlGetVersion returns the version of the underlying operating system, ignoring
// manifest semantics but is affected by the application compatibility layer.
export function rtl_get_version() -> &OsVersionInfoEx {
    let mutable info = &OsVersionInfoEx {}
    info.os_version_info_size = (unsafe::sizeof(*info) as uint32)
    _ = rtl_get_version_1(info)
    return info
}

// RtlGetNtVersionNumbers returns the version of the underlying operating system,
// ignoring manifest semantics and the application compatibility layer.
export function rtl_get_nt_version_numbers() -> (uint32, uint32, uint32) {
    let mutable major_version: uint32 = 0
    _ = major_version
    let mutable minor_version: uint32 = 0
    _ = minor_version
    let mutable build_number: uint32 = 0
    _ = build_number
    rtl_get_nt_version_numbers_1(&major_version, &minor_version, &build_number)
    build_number &= 0xffff
    return (major_version, minor_version, build_number)
}

// GetProcessPreferredUILanguages retrieves the process preferred UI languages.
export function get_process_preferred_ui_languages(flags: uint32) -> ([string], Error) {
    return get_ui_languages(flags, get_process_preferred_ui_languages_1)
}

// GetThreadPreferredUILanguages retrieves the thread preferred UI languages for the current thread.
export function get_thread_preferred_ui_languages(flags: uint32) -> ([string], Error) {
    return get_ui_languages(flags, get_thread_preferred_ui_languages_1)
}

// GetUserPreferredUILanguages retrieves information about the user preferred UI languages.
export function get_user_preferred_ui_languages(flags: uint32) -> ([string], Error) {
    return get_ui_languages(flags, get_user_preferred_ui_languages_1)
}

// GetSystemPreferredUILanguages retrieves the system preferred UI languages.
export function get_system_preferred_ui_languages(flags: uint32) -> ([string], Error) {
    return get_ui_languages(flags, get_system_preferred_ui_languages_1)
}

function get_ui_languages(flags: uint32, f: (flags: uint32, num_languages: &uint32, buf: &uint16, buf_size: &uint32) -> Error) -> ([string], Error) {
    let size = (128 as uint32)
    loop {
        let num_languages: uint32 = 0
        let mutable buf = ([uint16])::with_length(size)
        let err = f(flags, &num_languages, &buf[0], &size)
        if err == ERROR_INSUFFICIENT_BUFFER {
            continue
        }
        if err != nil {
            return (nil, err)
        }
        buf = buf[..<size]
        if (num_languages == 0) or (buf.length() == 0) {
            return (([string])::with_length(0), nil)
        }
        if buf[buf.length() - 1] == 0 {
            buf = buf[..<buf.length() - 1]
        }
        let mutable languages = ([string])::with_capacity(num_languages)
        let mutable from = 0
        for (i, c) in buf {
            if c == 0 {
                languages = languages.appending((utf16::decode(buf[from..<i]) as string))
                from = i + 1
            }
        }
        return (languages, nil)
    }
}

export function set_console_cursor_position(console: Handle, position: Coord) -> Error {
    return set_console_cursor_position_1(console, *((((&position) as unsafe::Pointer) as (&uint32))))
}

export function get_startup_info(startup_info: &StartupInfo) -> Error {
    get_startup_info_1(startup_info)
    return nil
}

export function (s: NTStatus).errno() -> syscall::Errno {
    return rtl_nt_status_to_dos_error_no_teb(s)
}

function lang_id(pri: uint16, sub: uint16) -> uint32 {
    return ((sub as uint32) << 10) | (pri as uint32)
}

export function (s: NTStatus).error() -> string {
    let b = ([uint16])::with_length(300)
    let (mutable n, err) = format_message(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_ARGUMENT_ARRAY, modntdll.handle(), (s as uint32), lang_id(LANG_ENGLISH, SUBLANG_ENGLISH_US), b, nil)
    if err != nil {
        return fmt::sprintf("NTSTATUS 0x%08x", (s as uint32))
    }
    while (n > 0) and ((b[n - 1] == '\n') or (b[n - 1] == '\r')) {
        n -= 1
    }
    return (utf16::decode(b[..<n]) as string)
}

// NewNTUnicodeString returns a new NTUnicodeString structure for use with native
// NT APIs that work over the NTUnicodeString type. Note that most Windows APIs
// do not use NTUnicodeString, and instead UTF16PtrFromString should be used for
// the more common *uint16 string type.
export function new_nt_unicode_string(s: string) -> (&NTUnicodeString, Error) {
    let (s16, err) = utf16_from_string(s)
    if err != nil {
        return (nil, err)
    }
    let n = s16.length() * 2
    if n > ((1 << 16) - 1) {
        return (nil, syscall::EINVAL)
    }
    return (&NTUnicodeString { length: (n as uint16) - 2, maximum_length: (n as uint16), buffer: &s16[0] }, nil)
}

// Slice returns a uint16 slice that aliases the data in the NTUnicodeString.
export function (s: &NTUnicodeString).slice() -> [uint16] {
    return unsafe::slice(s.buffer, s.maximum_length / 2)[..<s.length / 2]
}

export function (s: &NTUnicodeString).string() -> string {
    return utf16_to_string(s.slice())
}

// NewNTString returns a new NTString structure for use with native
// NT APIs that work over the NTString type. Note that most Windows APIs
// do not use NTString, and instead UTF16PtrFromString should be used for
// the more common *uint16 string type.
export function new_nt_string(s: string) -> (&NTString, Error) {
    let nts: NTString = NTString {}
    let (s8, err) = byte_slice_from_string(s)
    if err != nil {
        return (nil, err)
    }
    if s8.length() > MAX_USHORT {
        return (nil, syscall::EINVAL)
    }
    rtl_init_string(&nts, &s8[0])
    return (&nts, nil)
}

// Slice returns a byte slice that aliases the data in the NTString.
export function (s: &NTString).slice() -> [byte] {
    let slice = unsafe::slice(s.buffer, s.maximum_length)
    return slice[..<s.length]
}

export function (s: &NTString).string() -> string {
    return byte_slice_to_string(s.slice())
}

// FindResource resolves a resource of the given name and resource type.
export function find_resource(module_: Handle, name: ResourceIDOrString, res_type: ResourceIDOrString) -> (Handle, Error) {
    let mutable name_ptr: uintptr = 0
    let mutable res_type_ptr: uintptr = 0
    let name16: &uint16 = nil
    let res_type16: &uint16 = nil
    let mutable err: Error = nil
    let resolve_ptr = function(i: any, keep: &&uint16) -> (uintptr, Error) {
        when i is {
            string as v => {
                (*keep, err) = utf16_ptr_from_string(v)
                if err != nil {
                    return (0, err)
                }
                return ((((*keep) as unsafe::Pointer) as uintptr), nil)
            }
            ResourceID as v => {
                return ((v as uintptr), nil)
            }
        }
        return (0, errorspkg::new("parameter must be a ResourceID or a string"))
    }
    (name_ptr, err) = resolve_ptr(name, &name16)
    if err != nil {
        return (0, err)
    }
    (res_type_ptr, err) = resolve_ptr(res_type, &res_type16)
    if err != nil {
        return (0, err)
    }
    let (res_info, _tmp) = find_resource_1(module_, name_ptr, res_type_ptr)
    err = _tmp
    runtime::keep_alive(name16)
    runtime::keep_alive(res_type16)
    return (res_info, err)
}

export function load_resource_data(module_: Handle, res_info: Handle) -> ([byte], Error) {
    let mutable data: [byte] = nil
    _ = data
    let mutable err: Error = nil
    _ = err
    let (size, _tmp) = sizeof_resource(module_, res_info)
    err = _tmp
    if err != nil {
        return (data, err)
    }
    let (res_data, _tmp_1) = load_resource(module_, res_info)
    err = _tmp_1
    if err != nil {
        return (data, err)
    }
    let (ptr, _tmp_2) = lock_resource(res_data)
    err = _tmp_2
    if err != nil {
        return (data, err)
    }
    data = unsafe::slice(((ptr as unsafe::Pointer) as (&byte)), size)
    return (data, err)
}

// PSAPI_WORKING_SET_EX_BLOCK contains extended working set information for a page.
export type PSAPI_WORKING_SET_EX_BLOCK = uint64

// Valid returns the validity of this page.
// If this bit is 1, the subsequent members are valid; otherwise they should be ignored.
export function (b: PSAPI_WORKING_SET_EX_BLOCK).valid() -> boolean {
    return (b & 1) != 0
}

// ShareCount is the number of processes that share this page. The maximum value of this member is 7.
export function (b: PSAPI_WORKING_SET_EX_BLOCK).share_count() -> uint64 {
    return b.int_field(1, 3)
}

// Win32Protection is the memory protection attributes of the page. For a list of values, see
// https://docs.microsoft.com/en-us/windows/win32/memory/memory-protection-constants
export function (b: PSAPI_WORKING_SET_EX_BLOCK).win32_protection() -> uint64 {
    return b.int_field(4, 11)
}

// Shared returns the shared status of this page.
// If this bit is 1, the page can be shared.
export function (b: PSAPI_WORKING_SET_EX_BLOCK).shared() -> boolean {
    return (b & (1 << 15)) != 0
}

// Node is the NUMA node. The maximum value of this member is 63.
export function (b: PSAPI_WORKING_SET_EX_BLOCK).node() -> uint64 {
    return b.int_field(16, 6)
}

// Locked returns the locked status of this page.
// If this bit is 1, the virtual page is locked in physical memory.
export function (b: PSAPI_WORKING_SET_EX_BLOCK).locked() -> boolean {
    return (b & (1 << 22)) != 0
}

// LargePage returns the large page status of this page.
// If this bit is 1, the page is a large page.
export function (b: PSAPI_WORKING_SET_EX_BLOCK).large_page() -> boolean {
    return (b & (1 << 23)) != 0
}

// Bad returns the bad status of this page.
// If this bit is 1, the page is has been reported as bad.
export function (b: PSAPI_WORKING_SET_EX_BLOCK).bad() -> boolean {
    return (b & (1 << 31)) != 0
}

// intField extracts an integer field in the PSAPI_WORKING_SET_EX_BLOCK union.
function (b: PSAPI_WORKING_SET_EX_BLOCK).int_field(start: integer, length: integer) -> uint64 {
    let mutable mask: PSAPI_WORKING_SET_EX_BLOCK = 0
    {
        let mutable pos = start
        while pos < (start + length) {
            mask |= (1 << pos)
            pos += 1
        }
    }
    let masked = b & mask
    return ((masked >> start) as uint64)
}

// PSAPI_WORKING_SET_EX_INFORMATION contains extended working set information for a process.
export struct PSAPI_WORKING_SET_EX_INFORMATION {
    export virtual_address: Pointer `json:"VirtualAddress" xml:"VirtualAddress,xdefault"`,
    export virtual_attributes: PSAPI_WORKING_SET_EX_BLOCK `json:"VirtualAttributes" xml:"VirtualAttributes,xdefault"`,
}

// CreatePseudoConsole creates a windows pseudo console.
export function create_pseudo_console(size: Coord, in: Handle, out: Handle, flags: uint32, pconsole: &Handle) -> Error {
    return create_pseudo_console_1(*((((&size) as unsafe::Pointer) as (&uint32))), in, out, flags, pconsole)
}

// ResizePseudoConsole resizes the internal buffers of the pseudo console to the width and height specified in `size`.
export function resize_pseudo_console(pconsole: Handle, size: Coord) -> Error {
    return resize_pseudo_console_1(pconsole, *((((&size) as unsafe::Pointer) as (&uint32))))
}

// DCB constants. See https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-dcb.
export const CBR110 = 110
export const CBR300 = 300
export const CBR600 = 600
export const CBR1200 = 1200
export const CBR2400 = 2400
export const CBR4800 = 4800
export const CBR9600 = 9600
export const CBR14400 = 14400
export const CBR19200 = 19200
export const CBR38400 = 38400
export const CBR57600 = 57600
export const CBR115200 = 115200
export const CBR128000 = 128000
export const CBR256000 = 256000
export const DTR_CONTROL_DISABLE = 0x00000000
export const DTR_CONTROL_ENABLE = 0x00000010
export const DTR_CONTROL_HANDSHAKE = 0x00000020
export const RTS_CONTROL_DISABLE = 0x00000000
export const RTS_CONTROL_ENABLE = 0x00001000
export const RTS_CONTROL_HANDSHAKE = 0x00002000
export const RTS_CONTROL_TOGGLE = 0x00003000
export const NOPARITY = 0
export const ODDPARITY = 1
export const EVENPARITY = 2
export const MARKPARITY = 3
export const SPACEPARITY = 4
export const ONESTOPBIT = 0
export const ONE5_STOPBITS = 1
export const TWOSTOPBITS = 2

// EscapeCommFunction constants. See https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-escapecommfunction.
export const SETXOFF = 1
export const SETXON = 2
export const SETRTS = 3
export const CLRRTS = 4
export const SETDTR = 5
export const CLRDTR = 6
export const SETBREAK = 8
export const CLRBREAK = 9

// PurgeComm constants. See https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-purgecomm.
export const PURGE_TXABORT = 0x0001
export const PURGE_RXABORT = 0x0002
export const PURGE_TXCLEAR = 0x0004
export const PURGE_RXCLEAR = 0x0008

// SetCommMask constants. See https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-setcommmask.
export const EV_RXCHAR = 0x0001
export const EV_RXFLAG = 0x0002
export const EV_TXEMPTY = 0x0004
export const EV_CTS = 0x0008
export const EV_DSR = 0x0010
export const EV_RLSD = 0x0020
export const EV_BREAK = 0x0040
export const EV_ERR = 0x0080
export const EV_RING = 0x0100
