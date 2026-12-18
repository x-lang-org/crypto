// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

module unix

import bytes
import sort
import sync as sync_pkg
import syscall as syscall_pkg
import unsafe

export let stdin = 0
export let stdout = 1
export let stderr = 2

// Do the interface allocations only once for common
// Errno values.
let err_eagain: Error = syscall_pkg::EAGAIN
let err_einval: Error = syscall_pkg::EINVAL
let err_enoent: Error = syscall_pkg::ENOENT

let mutable signal_name_map_once: sync_pkg::Once
let mutable signal_name_map: {string: syscall_pkg::Signal}

// errnoErr returns common boxed Errno values, to prevent
// allocations at runtime.
function errno_err(e: syscall_pkg::Errno) -> Error {
    when e is {
        0 => {
            return nil
        }
        EAGAIN => {
            return err_eagain
        }
        EINVAL => {
            return err_einval
        }
        ENOENT => {
            return err_enoent
        }
    }
    return e
}

// ErrnoName returns the error name for error number e.
export function errno_name(e: syscall_pkg::Errno) -> string {
    let i_1 = sort::search(error_list.length(), function(i: integer) -> boolean {
        return error_list[i].num >= e
    })
    if (i_1 < error_list.length()) and (error_list[i_1].num == e) {
        return error_list[i_1].name
    }
    return ""
}

// SignalName returns the signal name for signal number s.
export function signal_name(s: syscall_pkg::Signal) -> string {
    let i_1 = sort::search(signal_list.length(), function(i: integer) -> boolean {
        return signal_list[i].num >= s
    })
    if (i_1 < signal_list.length()) and (signal_list[i_1].num == s) {
        return signal_list[i_1].name
    }
    return ""
}

// SignalNum returns the syscall.Signal for signal named s,
// or 0 if a signal with such name is not found.
// The signal name should start with "SIG".
export function signal_num(s: string) -> syscall_pkg::Signal {
    signal_name_map_once.do(function() {
        signal_name_map = ({string: syscall_pkg::Signal})::with_capacity(signal_list.length())
        for signal in signal_list {
            signal_name_map[signal.name] = signal.num
        }
    })
    return signal_name_map[s]
}

// clen returns the index of the first NULL byte in n or len(n) if n contains no NULL byte.
function clen(n: [byte]) -> integer {
    let mutable i = bytes::index_byte(n, 0)
    if i == -1 {
        i = n.length()
    }
    return i
}

struct Mmapper {
    export sync_pkg::Mutex,
    active: {&byte: [byte]},
    mmap_field: (addr: uintptr, length: uintptr, prot: integer, flags: integer, fd: integer, offset: int64) -> (uintptr, Error),
    munmap_field: (addr: uintptr, length: uintptr) -> Error,
}

export function (mutable m: &Mmapper).mmap(fd: integer, offset: int64, length: integer, prot: integer, flags: integer) -> ([byte], Error) {
    if length <= 0 {
        return (nil, EINVAL)
    }
    let (addr, errno) = m.mmap_field(0, (length as uintptr), prot, flags, fd, offset)
    if errno != nil {
        return (nil, errno)
    }
    let b = unsafe::slice(((addr as unsafe::Pointer) as (&byte)), length)
    let p = &b[b.capacity() - 1]
    m.lock()
    defer m.unlock()
    m.active[p] = b
    return (b, nil)
}

export function (m: &Mmapper).munmap(data: [byte]) -> Error {
    if (data.length() == 0) or (data.length() != data.capacity()) {
        return EINVAL
    }
    let p = &data[data.capacity() - 1]
    m.lock()
    defer m.unlock()
    let b = m.active[p]
    if (b == nil) or (&b[0] != &data[0]) {
        return EINVAL
    }
    {
        let errno = m.munmap_field((((&b[0]) as unsafe::Pointer) as uintptr), (b.length() as uintptr))
        if errno != nil {
            return errno
        }
    }
    m.active.remove(p)
    return nil
}

export function mmap(fd: integer, offset: int64, length: integer, prot: integer, flags: integer) -> ([byte], Error) {
    return mapper.mmap(fd, offset, length, prot, flags)
}

export function munmap(b: [byte]) -> Error {
    return mapper.munmap(b)
}

export function mmap_ptr(fd: integer, offset: int64, addr: unsafe::Pointer, length: uintptr, prot: integer, flags: integer) -> (unsafe::Pointer, Error) {
    let mutable err: Error = nil
    _ = err
    let (xaddr, _tmp) = mapper.mmap_field((addr as uintptr), length, prot, flags, fd, offset)
    err = _tmp
    return ((xaddr as unsafe::Pointer), err)
}

export function munmap_ptr(addr: unsafe::Pointer, length: uintptr) -> Error {
    return mapper.munmap_field((addr as uintptr), length)
}

export function read(fd: integer, p: [byte]) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    (n, err) = read_1(fd, p)
    if RACEENABLED {
        if n > 0 {
            race_write_range(((&p[0]) as unsafe::Pointer), n)
        }
        if err == nil {
            race_acquire(((&io_sync) as unsafe::Pointer))
        }
    }
    return (n, err)
}

export function write(fd: integer, p: [byte]) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    if RACEENABLED {
        race_release_merge(((&io_sync) as unsafe::Pointer))
    }
    (n, err) = write_1(fd, p)
    if RACEENABLED and (n > 0) {
        race_read_range(((&p[0]) as unsafe::Pointer), n)
    }
    return (n, err)
}

export function pread(fd: integer, p: [byte], offset: int64) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    (n, err) = pread_1(fd, p, offset)
    if RACEENABLED {
        if n > 0 {
            race_write_range(((&p[0]) as unsafe::Pointer), n)
        }
        if err == nil {
            race_acquire(((&io_sync) as unsafe::Pointer))
        }
    }
    return (n, err)
}

export function pwrite(fd: integer, p: [byte], offset: int64) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    if RACEENABLED {
        race_release_merge(((&io_sync) as unsafe::Pointer))
    }
    (n, err) = pwrite_1(fd, p, offset)
    if RACEENABLED and (n > 0) {
        race_read_range(((&p[0]) as unsafe::Pointer), n)
    }
    return (n, err)
}

// For testing: clients can set this flag to force
// creation of IPv6 sockets to return EAFNOSUPPORT.
export let mutable socket_disable_i_pv6: boolean

// Sockaddr represents a socket address.
export interface Sockaddr {
    private function sockaddr() -> (unsafe::Pointer, Socklen, Error)
}

// SockaddrInet4 implements the Sockaddr interface for AF_INET type sockets.
export struct SockaddrInet4 {
    export port: integer `json:"Port" xml:"Port,xdefault"`,
    export addr: [byte; 4] `json:"Addr" xml:"Addr,xdefault"`,
    raw: RawSockaddrInet4,
}

// SockaddrInet6 implements the Sockaddr interface for AF_INET6 type sockets.
export struct SockaddrInet6 {
    export port: integer `json:"Port" xml:"Port,xdefault"`,
    export zone_id: uint32 `json:"ZoneId" xml:"ZoneId,xdefault"`,
    export addr: [byte; 16] `json:"Addr" xml:"Addr,xdefault"`,
    raw: RawSockaddrInet6,
}

// SockaddrUnix implements the Sockaddr interface for AF_UNIX type sockets.
export struct SockaddrUnix {
    export name: string `json:"Name" xml:"Name,xdefault"`,
    raw: RawSockaddrUnix,
}

export function bind(fd: integer, sa: Sockaddr) -> Error {
    let mutable err: Error = nil
    _ = err
    let (ptr, n, _tmp) = sa.sockaddr()
    err = _tmp
    if err != nil {
        return err
    }
    return bind_1(fd, ptr, n)
}

export function connect(fd: integer, sa: Sockaddr) -> Error {
    let mutable err: Error = nil
    _ = err
    let (ptr, n, _tmp) = sa.sockaddr()
    err = _tmp
    if err != nil {
        return err
    }
    return connect_1(fd, ptr, n)
}

export function getpeername(fd: integer) -> (Sockaddr, Error) {
    let mutable err: Error = nil
    _ = err
    let rsa: RawSockaddrAny = RawSockaddrAny {}
    let len_1: Socklen = SIZEOF_SOCKADDR_ANY
    {
        err = getpeername_1(fd, &rsa, &len_1)
        if err != nil {
            return (nil, err)
        }
    }
    return any_to_sockaddr(fd, &rsa)
}

export function getsockopt_byte(fd: integer, level: integer, opt: integer) -> (byte, Error) {
    let mutable err: Error = nil
    _ = err
    let n: byte = 0
    let vallen = (1 as Socklen)
    err = getsockopt(fd, level, opt, ((&n) as unsafe::Pointer), &vallen)
    return (n, err)
}

export function getsockopt_int(fd: integer, level: integer, opt: integer) -> (integer, Error) {
    let mutable err: Error = nil
    _ = err
    let n: int32 = 0
    let vallen = (4 as Socklen)
    err = getsockopt(fd, level, opt, ((&n) as unsafe::Pointer), &vallen)
    return ((n as integer), err)
}

export function getsockopt_inet4_addr(fd: integer, level: integer, opt: integer) -> ([byte; 4], Error) {
    let mutable value: [byte; 4] = ([byte; 4])::zero()
    _ = value
    let mutable err: Error = nil
    _ = err
    let vallen = (4 as Socklen)
    err = getsockopt(fd, level, opt, ((&value[0]) as unsafe::Pointer), &vallen)
    return (value, err)
}

export function getsockopt_ip_mreq(fd: integer, level: integer, opt: integer) -> (&IPMreq, Error) {
    let value: IPMreq = IPMreq {}
    let vallen = (SIZEOF_IP_MREQ as Socklen)
    let err = getsockopt(fd, level, opt, ((&value) as unsafe::Pointer), &vallen)
    return (&value, err)
}

export function getsockopt_i_pv6_mreq(fd: integer, level: integer, opt: integer) -> (&IPv6Mreq, Error) {
    let value: IPv6Mreq = IPv6Mreq {}
    let vallen = (SIZEOF_I_PV6_MREQ as Socklen)
    let err = getsockopt(fd, level, opt, ((&value) as unsafe::Pointer), &vallen)
    return (&value, err)
}

export function getsockopt_i_pv6_mtu_info(fd: integer, level: integer, opt: integer) -> (&IPv6MTUInfo, Error) {
    let value: IPv6MTUInfo = IPv6MTUInfo {}
    let vallen = (SIZEOF_I_PV6_MTU_INFO as Socklen)
    let err = getsockopt(fd, level, opt, ((&value) as unsafe::Pointer), &vallen)
    return (&value, err)
}

export function getsockopt_icm_pv6_filter(fd: integer, level: integer, opt: integer) -> (&ICMPv6Filter, Error) {
    let value: ICMPv6Filter = ICMPv6Filter {}
    let vallen = (SIZEOF_ICM_PV6_FILTER as Socklen)
    let err = getsockopt(fd, level, opt, ((&value) as unsafe::Pointer), &vallen)
    return (&value, err)
}

export function getsockopt_linger(fd: integer, level: integer, opt: integer) -> (&Linger, Error) {
    let linger: Linger = Linger {}
    let vallen = (SIZEOF_LINGER as Socklen)
    let err = getsockopt(fd, level, opt, ((&linger) as unsafe::Pointer), &vallen)
    return (&linger, err)
}

export function getsockopt_timeval(fd: integer, level: integer, opt: integer) -> (&Timeval, Error) {
    let tv: Timeval = Timeval {}
    let vallen = (unsafe::sizeof(tv) as Socklen)
    let err = getsockopt(fd, level, opt, ((&tv) as unsafe::Pointer), &vallen)
    return (&tv, err)
}

export function getsockopt_uint64(fd: integer, level: integer, opt: integer) -> (uint64, Error) {
    let mutable err: Error = nil
    _ = err
    let n: uint64 = 0
    let vallen = (8 as Socklen)
    err = getsockopt(fd, level, opt, ((&n) as unsafe::Pointer), &vallen)
    return (n, err)
}

export function recvfrom(fd: integer, p: [byte], flags: integer) -> (integer, Sockaddr, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable from: Sockaddr = nil
    _ = from
    let mutable err: Error = nil
    _ = err
    let rsa: RawSockaddrAny = RawSockaddrAny {}
    let len_1: Socklen = SIZEOF_SOCKADDR_ANY
    {
        (n, err) = recvfrom_1(fd, p, flags, &rsa, &len_1)
        if err != nil {
            return (n, from, err)
        }
    }
    if rsa.addr.family != AF_UNSPEC {
        (from, err) = any_to_sockaddr(fd, &rsa)
    }
    return (n, from, err)
}

// Recvmsg receives a message from a socket using the recvmsg system call. The
// received non-control data will be written to p, and any "out of band"
// control data will be written to oob. The flags are passed to recvmsg.
//
// The results are:
//   - n is the number of non-control data bytes read into p
//   - oobn is the number of control data bytes read into oob; this may be interpreted using [ParseSocketControlMessage]
//   - recvflags is flags returned by recvmsg
//   - from is the address of the sender
//
// If the underlying socket type is not SOCK_DGRAM, a received message
// containing oob data and a single '\0' of non-control data is treated as if
// the message contained only control data, i.e. n will be zero on return.
export function recvmsg(fd: integer, p: [byte], oob: [byte], flags: integer) -> (integer, integer, integer, Sockaddr, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable oobn: integer = 0
    _ = oobn
    let mutable recvflags: integer = 0
    _ = recvflags
    let mutable from: Sockaddr = nil
    _ = from
    let mutable err: Error = nil
    _ = err
    let mutable iov: [Iovec; 1] = ([Iovec; 1])::zero()
    if p.length() > 0 {
        iov[0].base = &p[0]
        iov[0].set_len(p.length())
    }
    let rsa: RawSockaddrAny = RawSockaddrAny {}
    {
        (n, oobn, recvflags, err) = recvmsg_raw(fd, iov[..], oob, flags, &rsa)
        if err != nil {
            return (n, oobn, recvflags, from, err)
        }
    }
    if rsa.addr.family != AF_UNSPEC {
        (from, err) = any_to_sockaddr(fd, &rsa)
    }
    return (n, oobn, recvflags, from, err)
}

// RecvmsgBuffers receives a message from a socket using the recvmsg system
// call. This function is equivalent to Recvmsg, but non-control data read is
// scattered into the buffers slices.
export function recvmsg_buffers(fd: integer, buffers: [[byte]], oob: [byte], flags: integer) -> (integer, integer, integer, Sockaddr, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable oobn: integer = 0
    _ = oobn
    let mutable recvflags: integer = 0
    _ = recvflags
    let mutable from: Sockaddr = nil
    _ = from
    let mutable err: Error = nil
    _ = err
    let mutable iov = ([Iovec])::with_length(buffers.length())
    for i in 0..<buffers.length() {
        if buffers[i].length() > 0 {
            iov[i].base = &buffers[i][0]
            iov[i].set_len(buffers[i].length())
        } else {
            iov[i].base = (((&zero) as unsafe::Pointer) as (&byte))
        }
    }
    let rsa: RawSockaddrAny = RawSockaddrAny {}
    {
        (n, oobn, recvflags, err) = recvmsg_raw(fd, iov, oob, flags, &rsa)
        if err != nil {
            return (n, oobn, recvflags, from, err)
        }
    }
    if rsa.addr.family != AF_UNSPEC {
        (from, err) = any_to_sockaddr(fd, &rsa)
    }
    return (n, oobn, recvflags, from, err)
}

// Sendmsg sends a message on a socket to an address using the sendmsg system
// call. This function is equivalent to SendmsgN, but does not return the
// number of bytes actually sent.
export function sendmsg(fd: integer, p: [byte], oob: [byte], to: Sockaddr, flags: integer) -> Error {
    let mutable err: Error = nil
    _ = err
    (_, err) = sendmsg_n(fd, p, oob, to, flags)
    return err
}

// SendmsgN sends a message on a socket to an address using the sendmsg system
// call. p contains the non-control data to send, and oob contains the "out of
// band" control data. The flags are passed to sendmsg. The number of
// non-control bytes actually written to the socket is returned.
//
// Some socket types do not support sending control data without accompanying
// non-control data. If p is empty, and oob contains control data, and the
// underlying socket type is not SOCK_DGRAM, p will be treated as containing a
// single '\0' and the return value will indicate zero bytes sent.
//
// The Go function Recvmsg, if called with an empty p and a non-empty oob,
// will read and ignore this additional '\0'.  If the message is received by
// code that does not use Recvmsg, or that does not use Go at all, that code
// will need to be written to expect and ignore the additional '\0'.
//
// If you need to send non-empty oob with p actually empty, and if the
// underlying socket type supports it, you can do so via a raw system call as
// follows:
//
//	msg := &unix.Msghdr{
//	    Control: &oob[0],
//	}
//	msg.SetControllen(len(oob))
//	n, _, errno := unix.Syscall(unix.SYS_SENDMSG, uintptr(fd), uintptr(unsafe.Pointer(msg)), flags)
export function sendmsg_n(fd: integer, p: [byte], oob: [byte], to: Sockaddr, flags: integer) -> (integer, Error) {
    let mutable err: Error = nil
    _ = err
    let mutable iov: [Iovec; 1] = ([Iovec; 1])::zero()
    if p.length() > 0 {
        iov[0].base = &p[0]
        iov[0].set_len(p.length())
    }
    let mutable ptr: unsafe::Pointer = nil
    let mutable salen: Socklen = 0
    if to != nil {
        (ptr, salen, err) = to.sockaddr()
        if err != nil {
            return (0, err)
        }
    }
    return sendmsg_n_1(fd, iov[..], oob, ptr, salen, flags)
}

// SendmsgBuffers sends a message on a socket to an address using the sendmsg
// system call. This function is equivalent to SendmsgN, but the non-control
// data is gathered from buffers.
export function sendmsg_buffers(fd: integer, buffers: [[byte]], oob: [byte], to: Sockaddr, flags: integer) -> (integer, Error) {
    let mutable err: Error = nil
    _ = err
    let mutable iov = ([Iovec])::with_length(buffers.length())
    for i in 0..<buffers.length() {
        if buffers[i].length() > 0 {
            iov[i].base = &buffers[i][0]
            iov[i].set_len(buffers[i].length())
        } else {
            iov[i].base = (((&zero) as unsafe::Pointer) as (&byte))
        }
    }
    let mutable ptr: unsafe::Pointer = nil
    let mutable salen: Socklen = 0
    if to != nil {
        (ptr, salen, err) = to.sockaddr()
        if err != nil {
            return (0, err)
        }
    }
    return sendmsg_n_1(fd, iov, oob, ptr, salen, flags)
}

export function send(s: integer, buf: [byte], flags: integer) -> Error {
    return sendto_1(s, buf, flags, nil, 0)
}

export function sendto(fd: integer, p: [byte], flags: integer, to: Sockaddr) -> Error {
    let mutable err: Error = nil
    _ = err
    let mutable ptr: unsafe::Pointer = nil
    let mutable salen: Socklen = 0
    if to != nil {
        (ptr, salen, err) = to.sockaddr()
        if err != nil {
            return err
        }
    }
    return sendto_1(fd, p, flags, ptr, salen)
}

export function setsockopt_byte(fd: integer, level: integer, opt: integer, value: byte) -> Error {
    return setsockopt(fd, level, opt, ((&value) as unsafe::Pointer), 1)
}

export function setsockopt_int(fd: integer, level: integer, opt: integer, value: integer) -> Error {
    let n = (value as int32)
    return setsockopt(fd, level, opt, ((&n) as unsafe::Pointer), 4)
}

export function setsockopt_inet4_addr(fd: integer, level: integer, opt: integer, value: [byte; 4]) -> Error {
    return setsockopt(fd, level, opt, ((&value[0]) as unsafe::Pointer), 4)
}

export function setsockopt_ip_mreq(fd: integer, level: integer, opt: integer, mreq: &IPMreq) -> Error {
    return setsockopt(fd, level, opt, (mreq as unsafe::Pointer), SIZEOF_IP_MREQ)
}

export function setsockopt_i_pv6_mreq(fd: integer, level: integer, opt: integer, mreq: &IPv6Mreq) -> Error {
    return setsockopt(fd, level, opt, (mreq as unsafe::Pointer), SIZEOF_I_PV6_MREQ)
}

export function setsockopt_icm_pv6_filter(fd: integer, level: integer, opt: integer, filter: &ICMPv6Filter) -> Error {
    return setsockopt(fd, level, opt, (filter as unsafe::Pointer), SIZEOF_ICM_PV6_FILTER)
}

export function setsockopt_linger(fd: integer, level: integer, opt: integer, l: &Linger) -> Error {
    return setsockopt(fd, level, opt, (l as unsafe::Pointer), SIZEOF_LINGER)
}

export function setsockopt_string(fd: integer, level: integer, opt: integer, s: string) -> Error {
    let mutable p: unsafe::Pointer = nil
    if s.length() > 0 {
        p = ((&(s as [byte])[0]) as unsafe::Pointer)
    }
    return setsockopt(fd, level, opt, p, (s.length() as uintptr))
}

export function setsockopt_timeval(fd: integer, level: integer, opt: integer, tv: &Timeval) -> Error {
    return setsockopt(fd, level, opt, (tv as unsafe::Pointer), unsafe::sizeof(*tv))
}

export function setsockopt_uint64(fd: integer, level: integer, opt: integer, value: uint64) -> Error {
    return setsockopt(fd, level, opt, ((&value) as unsafe::Pointer), 8)
}

export function socket(domain: integer, typ: integer, proto: integer) -> (integer, Error) {
    let mutable fd: integer = 0
    _ = fd
    let mutable err: Error = nil
    _ = err
    if (domain == AF_INET6) and socket_disable_i_pv6 {
        return (-1, EAFNOSUPPORT)
    }
    (fd, err) = socket_1(domain, typ, proto)
    return (fd, err)
}

export function socketpair(domain: integer, typ: integer, proto: integer) -> ([integer; 2], Error) {
    let mutable fd: [integer; 2] = ([integer; 2])::zero()
    _ = fd
    let mutable err: Error = nil
    _ = err
    let fdx: [int32; 2] = ([int32; 2])::zero()
    err = socketpair_1(domain, typ, proto, &fdx)
    if err == nil {
        fd[0] = (fdx[0] as integer)
        fd[1] = (fdx[1] as integer)
    }
    return (fd, err)
}

let mutable io_sync: int64

export function close_on_exec(fd: integer) {
    fcntl_1(fd, F_SETFD, FD_CLOEXEC)
}

export function set_nonblock(fd: integer, nonblocking: boolean) -> Error {
    let mutable err: Error = nil
    _ = err
    let (mutable flag, _tmp) = fcntl_1(fd, F_GETFL, 0)
    err = _tmp
    if err != nil {
        return err
    }
    if ((flag & O_NONBLOCK) != 0) == nonblocking {
        return nil
    }
    if nonblocking {
        flag |= O_NONBLOCK
    } else {
        flag &= ~O_NONBLOCK
    }
    (_, err) = fcntl_1(fd, F_SETFL, flag)
    return err
}

// Exec calls execve(2), which replaces the calling executable in the process
// tree. argv0 should be the full path to an executable ("/bin/ls") and the
// executable name should also be the first argument in argv (["ls", "-l"]).
// envv are the environment variables that should be passed to the new
// process (["USER=go", "PWD=/tmp"]).
export function exec(argv0: string, argv: [string], envv: [string]) -> Error {
    return syscall_pkg::exec(argv0, argv, envv)
}

// Lutimes sets the access and modification times tv on path. If path refers to
// a symlink, it is not dereferenced and the timestamps are set on the symlink.
// If tv is nil, the access and modification times are set to the current time.
// Otherwise tv must contain exactly 2 elements, with access time as the first
// element and modification time as the second element.
export function lutimes_1(path: string, tv: [Timeval]) -> Error {
    if tv == nil {
        return utimes_nano_at_1(AT_FDCWD, path, nil, AT_SYMLINK_NOFOLLOW)
    }
    if tv.length() != 2 {
        return EINVAL
    }
    let ts = ([Timespec]) { nsec_to_timespec(timeval_to_nsec(tv[0])), nsec_to_timespec(timeval_to_nsec(tv[1])) }
    return utimes_nano_at_1(AT_FDCWD, path, ts, AT_SYMLINK_NOFOLLOW)
}

// emptyIovecs reports whether there are no bytes in the slice of Iovec.
function empty_iovecs(iov: [Iovec]) -> boolean {
    for i in 0..<iov.length() {
        if iov[i].len > 0 {
            return false
        }
    }
    return true
}

// Setrlimit sets a resource limit.
export function setrlimit(resource: integer, rlim: &Rlimit) -> Error {
    return syscall_pkg::setrlimit(resource, (rlim as (&syscall_pkg::Rlimit)))
}
