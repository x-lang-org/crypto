// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Linux system calls.
// This file is compiled as ordinary Go code,
// but it is also input to mksyscall,
// which parses the //sys lines and generates system call stubs.
// Note that sometimes we use a lowercase //sys name and
// wrap it in our own nicer implementation.

module unix

import encoding.binary
import runtime
import slices
import strconv
import syscall as syscall_pkg
import time as time_pkg
import unsafe

export function access(path: string, mode: uint32) -> Error {
    return faccessat_2(AT_FDCWD, path, mode, 0)
}

export function chmod(path: string, mode: uint32) -> Error {
    return fchmodat_2(AT_FDCWD, path, mode, 0)
}

export function chown(path: string, uid: integer, gid: integer) -> Error {
    return fchownat_1(AT_FDCWD, path, uid, gid, 0)
}

export function creat(path: string, mode: uint32) -> (integer, Error) {
    return open(path, O_CREAT | O_WRONLY | O_TRUNC, mode)
}

export function epoll_create_1(size: integer) -> (integer, Error) {
    if size <= 0 {
        return (-1, EINVAL)
    }
    return epoll_create1_1(0)
}

export function fanotify_mark(fd: integer, flags: uint, mask: uint64, dir_fd: integer, pathname: string) -> Error {
    let mutable err: Error = nil
    _ = err
    if pathname == "" {
        return fanotify_mark_1(fd, flags, mask, dir_fd, nil)
    }
    let (p, _tmp) = byte_ptr_from_string(pathname)
    err = _tmp
    if err != nil {
        return err
    }
    return fanotify_mark_1(fd, flags, mask, dir_fd, p)
}

export function fchmodat_2(dirfd_1: integer, path: string, mode: uint32, flags: integer) -> Error {
    if flags != 0 {
        let err = fchmodat2(dirfd_1, path, mode, flags)
        if err == ENOSYS {
            if (flags & ~((AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) as integer)) != 0 {
                return EINVAL
            } else if (flags & (AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) != 0 {
                return EOPNOTSUPP
            }
        }
        return err
    }
    return fchmodat_1(dirfd_1, path, mode)
}

export function inotify_init_1() -> (integer, Error) {
    return inotify_init1_1(0)
}

export function link(oldpath: string, newpath: string) -> Error {
    return linkat_1(AT_FDCWD, oldpath, AT_FDCWD, newpath, 0)
}

export function mkdir(path: string, mode: uint32) -> Error {
    return mkdirat_1(AT_FDCWD, path, mode)
}

export function mknod(path: string, mode: uint32, dev: integer) -> Error {
    return mknodat_1(AT_FDCWD, path, mode, dev)
}

export function open(path: string, mode: integer, perm: uint32) -> (integer, Error) {
    return openat_2(AT_FDCWD, path, mode | O_LARGEFILE, perm)
}

export function openat(dirfd_1: integer, path: string, flags: integer, mode: uint32) -> (integer, Error) {
    return openat_2(dirfd_1, path, flags | O_LARGEFILE, mode)
}

export function openat2(dirfd_1: integer, path: string, how: &OpenHow) -> (integer, Error) {
    return openat2_2(dirfd_1, path, how, SIZEOF_OPEN_HOW)
}

export function pipe(p: [integer]) -> Error {
    return pipe2_2(p, 0)
}

export function pipe2_2(mutable p: [integer], flags: integer) -> Error {
    if p.length() != 2 {
        return EINVAL
    }
    let pp: [C_int; 2] = ([C_int; 2])::zero()
    let err = pipe2_1(&pp, flags)
    if err == nil {
        p[0] = (pp[0] as integer)
        p[1] = (pp[1] as integer)
    }
    return err
}

export function ppoll(fds: [PollFd], timeout: &Timespec, sigmask: &Sigset_t) -> (integer, Error) {
    if fds.length() == 0 {
        return ppoll_1(nil, 0, timeout, sigmask)
    }
    return ppoll_1(&fds[0], fds.length(), timeout, sigmask)
}

export function poll(fds: [PollFd], timeout: integer) -> (integer, Error) {
    let mutable ts: &Timespec = nil
    if timeout >= 0 {
        ts = &Timespec {}
        *ts = nsec_to_timespec((timeout as int64) * 1e6)
    }
    return ppoll(fds, ts, nil)
}

export function readlink(path: string, buf: [byte]) -> (integer, Error) {
    return readlinkat_1(AT_FDCWD, path, buf)
}

export function rename(oldpath: string, newpath: string) -> Error {
    return renameat_1(AT_FDCWD, oldpath, AT_FDCWD, newpath)
}

export function rmdir(path: string) -> Error {
    return unlinkat_1(AT_FDCWD, path, AT_REMOVEDIR)
}

export function symlink(oldpath: string, newpath: string) -> Error {
    return symlinkat_1(oldpath, AT_FDCWD, newpath)
}

export function unlink(path: string) -> Error {
    return unlinkat_1(AT_FDCWD, path, 0)
}

export function utimes(path: string, tv: [Timeval]) -> Error {
    if tv == nil {
        let err = utimensat_1(AT_FDCWD, path, nil, 0)
        if err != ENOSYS {
            return err
        }
        return utimes_1(path, nil)
    }
    if tv.length() != 2 {
        return EINVAL
    }
    let mutable ts: [Timespec; 2] = ([Timespec; 2])::zero()
    ts[0] = nsec_to_timespec(timeval_to_nsec(tv[0]))
    ts[1] = nsec_to_timespec(timeval_to_nsec(tv[1]))
    let err_1 = utimensat_1(AT_FDCWD, path, (((&ts[0]) as unsafe::Pointer) as (&[Timespec; 2])), 0)
    if err_1 != ENOSYS {
        return err_1
    }
    return utimes_1(path, (((&tv[0]) as unsafe::Pointer) as (&[Timeval; 2])))
}

export function utimes_nano_1(path: string, ts: [Timespec]) -> Error {
    return utimes_nano_at_1(AT_FDCWD, path, ts, 0)
}

export function utimes_nano_at_1(dirfd_1: integer, path: string, ts: [Timespec], flags: integer) -> Error {
    if ts == nil {
        return utimensat_1(dirfd_1, path, nil, flags)
    }
    if ts.length() != 2 {
        return EINVAL
    }
    return utimensat_1(dirfd_1, path, (((&ts[0]) as unsafe::Pointer) as (&[Timespec; 2])), flags)
}

export function futimesat_2(dirfd_1: integer, path: string, tv: [Timeval]) -> Error {
    if tv == nil {
        return futimesat_1(dirfd_1, path, nil)
    }
    if tv.length() != 2 {
        return EINVAL
    }
    return futimesat_1(dirfd_1, path, (((&tv[0]) as unsafe::Pointer) as (&[Timeval; 2])))
}

export function futimes_2(fd: integer, tv: [Timeval]) -> Error {
    return utimes("/proc/self/fd/" + strconv::itoa(fd), tv)
}

export const IMPLEMENTS_GETWD = true

export function getwd() -> (string, Error) {
    let mutable err: Error = nil
    _ = err
    let buf: [byte; PATH_MAX] = ([byte; PATH_MAX])::zero()
    let (n, _tmp) = getcwd(buf[0..])
    err = _tmp
    if err != nil {
        return ("", err)
    }
    if (n < 1) or (n > buf.length()) or (buf[n - 1] != 0) {
        return ("", EINVAL)
    }
    if buf[0] != '/' {
        return ("", ENOENT)
    }
    return ((buf[0..<n - 1] as string), nil)
}

export function getgroups() -> ([integer], Error) {
    let mutable gids: [integer] = nil
    _ = gids
    let mutable err: Error = nil
    _ = err
    let (mutable n, _tmp) = getgroups_1(0, nil)
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    if n == 0 {
        return (nil, nil)
    }
    if (n < 0) or (n > (1 << 20)) {
        return (nil, EINVAL)
    }
    let a = ([Gid_t])::with_length(n)
    (n, err) = getgroups_1(n, &a[0])
    if err != nil {
        return (nil, err)
    }
    gids = ([integer])::with_length(n)
    for (i, v) in a[0..<n] {
        gids[i] = (v as integer)
    }
    return (gids, err)
}

export function setgroups(gids: [integer]) -> Error {
    if gids.length() == 0 {
        return setgroups_1(0, nil)
    }
    let mutable a = ([Gid_t])::with_length(gids.length())
    for (i, v) in gids {
        a[i] = (v as Gid_t)
    }
    return setgroups_1(a.length(), &a[0])
}

export type WaitStatus = uint32

const MASK = 0x7F
const CORE = 0x80
const EXITED = 0x00
const STOPPED = 0x7F
const SHIFT = 8

export function (w: WaitStatus).exited() -> boolean {
    return (w & MASK) == EXITED
}

export function (w: WaitStatus).signaled() -> boolean {
    return ((w & MASK) != STOPPED) and ((w & MASK) != EXITED)
}

export function (w: WaitStatus).stopped() -> boolean {
    return (w & 0xFF) == STOPPED
}

export function (w: WaitStatus).continued() -> boolean {
    return w == 0xFFFF
}

export function (w: WaitStatus).core_dump() -> boolean {
    return w.signaled() and ((w & CORE) != 0)
}

export function (w: WaitStatus).exit_status() -> integer {
    if not w.exited() {
        return -1
    }
    return ((w >> SHIFT) as integer) & 0xFF
}

export function (w: WaitStatus).signal() -> syscall_pkg::Signal {
    if not w.signaled() {
        return -1
    }
    return ((w & MASK) as syscall_pkg::Signal)
}

export function (w: WaitStatus).stop_signal() -> syscall_pkg::Signal {
    if not w.stopped() {
        return -1
    }
    return ((w >> SHIFT) as syscall_pkg::Signal) & 0xFF
}

export function (w: WaitStatus).trap_cause() -> integer {
    if w.stop_signal() != SIGTRAP {
        return -1
    }
    return ((w >> SHIFT) as integer) >> 8
}

export function wait4_2(pid: integer, wstatus: &WaitStatus, options: integer, rusage: &Rusage) -> (integer, Error) {
    let mutable wpid: integer = 0
    _ = wpid
    let mutable err: Error = nil
    _ = err
    let status: C_int = 0
    (wpid, err) = wait4_1(pid, &status, options, rusage)
    if wstatus != nil {
        *wstatus = (status as WaitStatus)
    }
    return (wpid, err)
}

export function mkfifo(path: string, mode: uint32) -> Error {
    return mknod(path, mode | S_IFIFO, 0)
}

export function mkfifoat_1(dirfd_1: integer, path: string, mode: uint32) -> Error {
    return mknodat_1(dirfd_1, path, mode | S_IFIFO, 0)
}

function (mutable sa: &SockaddrInet4).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    if (sa.port < 0) or (sa.port > 0xFFFF) {
        return (nil, 0, EINVAL)
    }
    sa.raw.family = AF_INET
    let mutable p = (((&sa.raw.port) as unsafe::Pointer) as (&[byte; 2]))
    p[0] = ((sa.port >> 8) as byte)
    p[1] = (sa.port as byte)
    sa.raw.addr = sa.addr
    return (((&sa.raw) as unsafe::Pointer), SIZEOF_SOCKADDR_INET4, nil)
}

function (mutable sa: &SockaddrInet6).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    if (sa.port < 0) or (sa.port > 0xFFFF) {
        return (nil, 0, EINVAL)
    }
    sa.raw.family = AF_INET6
    let mutable p = (((&sa.raw.port) as unsafe::Pointer) as (&[byte; 2]))
    p[0] = ((sa.port >> 8) as byte)
    p[1] = (sa.port as byte)
    sa.raw.scope_id = sa.zone_id
    sa.raw.addr = sa.addr
    return (((&sa.raw) as unsafe::Pointer), SIZEOF_SOCKADDR_INET6, nil)
}

function (mutable sa: &SockaddrUnix).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    let name = sa.name
    let n = name.length()
    if n > sa.raw.path.length() {
        return (nil, 0, EINVAL)
    }
    let is_abstract = (n > 0) and ((name[0] == '@') or (name[0] == '\x00'))
    if (n == sa.raw.path.length()) and not is_abstract {
        return (nil, 0, EINVAL)
    }
    sa.raw.family = AF_UNIX
    for i in 0..<n {
        sa.raw.path[i] = (name[i] as int8)
    }
    let mutable sl = ((2 + n) as Socklen)
    if is_abstract {
        sa.raw.path[0] = 0
    } else if n > 0 {
        sl += 1
    }
    return (((&sa.raw) as unsafe::Pointer), sl, nil)
}

// SockaddrLinklayer implements the Sockaddr interface for AF_PACKET type sockets.
export struct SockaddrLinklayer {
    export protocol: uint16 `json:"Protocol" xml:"Protocol,xdefault"`,
    export ifindex: integer `json:"Ifindex" xml:"Ifindex,xdefault"`,
    export hatype: uint16 `json:"Hatype" xml:"Hatype,xdefault"`,
    export pkttype: uint8 `json:"Pkttype" xml:"Pkttype,xdefault"`,
    export halen: uint8 `json:"Halen" xml:"Halen,xdefault"`,
    export addr: [byte; 8] `json:"Addr" xml:"Addr,xdefault"`,
    raw: RawSockaddrLinklayer,
}

function (mutable sa: &SockaddrLinklayer).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    if (sa.ifindex < 0) or (sa.ifindex > 0x7fffffff) {
        return (nil, 0, EINVAL)
    }
    sa.raw.family = AF_PACKET
    sa.raw.protocol = sa.protocol
    sa.raw.ifindex = (sa.ifindex as int32)
    sa.raw.hatype = sa.hatype
    sa.raw.pkttype = sa.pkttype
    sa.raw.halen = sa.halen
    sa.raw.addr = sa.addr
    return (((&sa.raw) as unsafe::Pointer), SIZEOF_SOCKADDR_LINKLAYER, nil)
}

// SockaddrNetlink implements the Sockaddr interface for AF_NETLINK type sockets.
export struct SockaddrNetlink {
    export family: uint16 `json:"Family" xml:"Family,xdefault"`,
    export pad: uint16 `json:"Pad" xml:"Pad,xdefault"`,
    export pid: uint32 `json:"Pid" xml:"Pid,xdefault"`,
    export groups: uint32 `json:"Groups" xml:"Groups,xdefault"`,
    raw: RawSockaddrNetlink,
}

function (mutable sa: &SockaddrNetlink).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    sa.raw.family = AF_NETLINK
    sa.raw.pad = sa.pad
    sa.raw.pid = sa.pid
    sa.raw.groups = sa.groups
    return (((&sa.raw) as unsafe::Pointer), SIZEOF_SOCKADDR_NETLINK, nil)
}

// SockaddrHCI implements the Sockaddr interface for AF_BLUETOOTH type sockets
// using the HCI protocol.
export struct SockaddrHCI {
    export dev: uint16 `json:"Dev" xml:"Dev,xdefault"`,
    export channel: uint16 `json:"Channel" xml:"Channel,xdefault"`,
    raw: RawSockaddrHCI,
}

function (mutable sa: &SockaddrHCI).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    sa.raw.family = AF_BLUETOOTH
    sa.raw.dev = sa.dev
    sa.raw.channel = sa.channel
    return (((&sa.raw) as unsafe::Pointer), SIZEOF_SOCKADDR_HCI, nil)
}

// SockaddrL2 implements the Sockaddr interface for AF_BLUETOOTH type sockets
// using the L2CAP protocol.
export struct SockaddrL2 {
    export psm: uint16 `json:"PSM" xml:"PSM,xdefault"`,
    export cid: uint16 `json:"CID" xml:"CID,xdefault"`,
    export addr: [uint8; 6] `json:"Addr" xml:"Addr,xdefault"`,
    export addr_type: uint8 `json:"AddrType" xml:"AddrType,xdefault"`,
    raw: RawSockaddrL2,
}

function (mutable sa: &SockaddrL2).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    sa.raw.family = AF_BLUETOOTH
    let mutable psm = (((&sa.raw.psm) as unsafe::Pointer) as (&[byte; 2]))
    psm[0] = (sa.psm as byte)
    psm[1] = ((sa.psm >> 8) as byte)
    for i in 0..<sa.addr.length() {
        sa.raw.bdaddr[i] = sa.addr[sa.addr.length() - 1 - i]
    }
    let mutable cid = (((&sa.raw.cid) as unsafe::Pointer) as (&[byte; 2]))
    cid[0] = (sa.cid as byte)
    cid[1] = ((sa.cid >> 8) as byte)
    sa.raw.bdaddr_type = sa.addr_type
    return (((&sa.raw) as unsafe::Pointer), SIZEOF_SOCKADDR_L2, nil)
}

// SockaddrRFCOMM implements the Sockaddr interface for AF_BLUETOOTH type sockets
// using the RFCOMM protocol.
//
// Server example:
//
//	fd, _ := Socket(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_RFCOMM)
//	_ = unix.Bind(fd, &unix.SockaddrRFCOMM{
//		Channel: 1,
//		Addr:    [6]uint8{0, 0, 0, 0, 0, 0}, // BDADDR_ANY or 00:00:00:00:00:00
//	})
//	_ = Listen(fd, 1)
//	nfd, sa, _ := Accept(fd)
//	fmt.Printf("conn addr=%v fd=%d", sa.(*unix.SockaddrRFCOMM).Addr, nfd)
//	Read(nfd, buf)
//
// Client example:
//
//	fd, _ := Socket(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_RFCOMM)
//	_ = Connect(fd, &SockaddrRFCOMM{
//		Channel: 1,
//		Addr:    [6]byte{0x11, 0x22, 0x33, 0xaa, 0xbb, 0xcc}, // CC:BB:AA:33:22:11
//	})
//	Write(fd, []byte(`hello`))
export struct SockaddrRFCOMM {
    export addr: [uint8; 6] `json:"Addr" xml:"Addr,xdefault"`,
    export channel: uint8 `json:"Channel" xml:"Channel,xdefault"`,
    raw: RawSockaddrRFCOMM,
}

function (mutable sa: &SockaddrRFCOMM).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    sa.raw.family = AF_BLUETOOTH
    sa.raw.channel = sa.channel
    sa.raw.bdaddr = sa.addr
    return (((&sa.raw) as unsafe::Pointer), SIZEOF_SOCKADDR_RFCOMM, nil)
}

// SockaddrCAN implements the Sockaddr interface for AF_CAN type sockets.
// The RxID and TxID fields are used for transport protocol addressing in
// (CAN_TP16, CAN_TP20, CAN_MCNET, and CAN_ISOTP), they can be left with
// zero values for CAN_RAW and CAN_BCM sockets as they have no meaning.
//
// The SockaddrCAN struct must be bound to the socket file descriptor
// using Bind before the CAN socket can be used.
//
//	// Read one raw CAN frame
//	fd, _ := Socket(AF_CAN, SOCK_RAW, CAN_RAW)
//	addr := &SockaddrCAN{Ifindex: index}
//	Bind(fd, addr)
//	frame := make([]byte, 16)
//	Read(fd, frame)
//
// The full SocketCAN documentation can be found in the linux kernel
// archives at: https://www.kernel.org/doc/Documentation/networking/can.txt
export struct SockaddrCAN {
    export ifindex: integer `json:"Ifindex" xml:"Ifindex,xdefault"`,
    export rx_id: uint32 `json:"RxID" xml:"RxID,xdefault"`,
    export tx_id: uint32 `json:"TxID" xml:"TxID,xdefault"`,
    raw: RawSockaddrCAN,
}

function (mutable sa: &SockaddrCAN).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    if (sa.ifindex < 0) or (sa.ifindex > 0x7fffffff) {
        return (nil, 0, EINVAL)
    }
    sa.raw.family = AF_CAN
    sa.raw.ifindex = (sa.ifindex as int32)
    let rx = (((&sa.rx_id) as unsafe::Pointer) as (&[byte; 4]))
    for i in 0..<4 {
        sa.raw.addr[i] = rx[i]
    }
    let tx = (((&sa.tx_id) as unsafe::Pointer) as (&[byte; 4]))
    for i_1 in 0..<4 {
        sa.raw.addr[i_1 + 4] = tx[i_1]
    }
    return (((&sa.raw) as unsafe::Pointer), SIZEOF_SOCKADDR_CAN, nil)
}

// SockaddrCANJ1939 implements the Sockaddr interface for AF_CAN using J1939
// protocol (https://en.wikipedia.org/wiki/SAE_J1939). For more information
// on the purposes of the fields, check the official linux kernel documentation
// available here: https://www.kernel.org/doc/Documentation/networking/j1939.rst
export struct SockaddrCANJ1939 {
    export ifindex: integer `json:"Ifindex" xml:"Ifindex,xdefault"`,
    export name: uint64 `json:"Name" xml:"Name,xdefault"`,
    export pgn: uint32 `json:"PGN" xml:"PGN,xdefault"`,
    export addr: uint8 `json:"Addr" xml:"Addr,xdefault"`,
    raw: RawSockaddrCAN,
}

function (mutable sa: &SockaddrCANJ1939).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    if (sa.ifindex < 0) or (sa.ifindex > 0x7fffffff) {
        return (nil, 0, EINVAL)
    }
    sa.raw.family = AF_CAN
    sa.raw.ifindex = (sa.ifindex as int32)
    let n = (((&sa.name) as unsafe::Pointer) as (&[byte; 8]))
    for i in 0..<8 {
        sa.raw.addr[i] = n[i]
    }
    let p = (((&sa.pgn) as unsafe::Pointer) as (&[byte; 4]))
    for i_1 in 0..<4 {
        sa.raw.addr[i_1 + 8] = p[i_1]
    }
    sa.raw.addr[12] = sa.addr
    return (((&sa.raw) as unsafe::Pointer), SIZEOF_SOCKADDR_CAN, nil)
}

// SockaddrALG implements the Sockaddr interface for AF_ALG type sockets.
// SockaddrALG enables userspace access to the Linux kernel's cryptography
// subsystem. The Type and Name fields specify which type of hash or cipher
// should be used with a given socket.
//
// To create a file descriptor that provides access to a hash or cipher, both
// Bind and Accept must be used. Once the setup process is complete, input
// data can be written to the socket, processed by the kernel, and then read
// back as hash output or ciphertext.
//
// Here is an example of using an AF_ALG socket with SHA1 hashing.
// The initial socket setup process is as follows:
//
//	// Open a socket to perform SHA1 hashing.
//	fd, _ := unix.Socket(unix.AF_ALG, unix.SOCK_SEQPACKET, 0)
//	addr := &unix.SockaddrALG{Type: "hash", Name: "sha1"}
//	unix.Bind(fd, addr)
//	// Note: unix.Accept does not work at this time; must invoke accept()
//	// manually using unix.Syscall.
//	hashfd, _, _ := unix.Syscall(unix.SYS_ACCEPT, uintptr(fd), 0, 0)
//
// Once a file descriptor has been returned from Accept, it may be used to
// perform SHA1 hashing. The descriptor is not safe for concurrent use, but
// may be re-used repeatedly with subsequent Write and Read operations.
//
// When hashing a small byte slice or string, a single Write and Read may
// be used:
//
//	// Assume hashfd is already configured using the setup process.
//	hash := os.NewFile(hashfd, "sha1")
//	// Hash an input string and read the results. Each Write discards
//	// previous hash state. Read always reads the current state.
//	b := make([]byte, 20)
//	for i := 0; i < 2; i++ {
//	    io.WriteString(hash, "Hello, world.")
//	    hash.Read(b)
//	    fmt.Println(hex.EncodeToString(b))
//	}
//	// Output:
//	// 2ae01472317d1935a84797ec1983ae243fc6aa28
//	// 2ae01472317d1935a84797ec1983ae243fc6aa28
//
// For hashing larger byte slices, or byte streams such as those read from
// a file or socket, use Sendto with MSG_MORE to instruct the kernel to update
// the hash digest instead of creating a new one for a given chunk and finalizing it.
//
//	// Assume hashfd and addr are already configured using the setup process.
//	hash := os.NewFile(hashfd, "sha1")
//	// Hash the contents of a file.
//	f, _ := os.Open("/tmp/linux-4.10-rc7.tar.xz")
//	b := make([]byte, 4096)
//	for {
//	    n, err := f.Read(b)
//	    if err == io.EOF {
//	        break
//	    }
//	    unix.Sendto(hashfd, b[:n], unix.MSG_MORE, addr)
//	}
//	hash.Read(b)
//	fmt.Println(hex.EncodeToString(b))
//	// Output: 85cdcad0c06eef66f805ecce353bec9accbeecc5
//
// For more information, see: http://www.chronox.de/crypto-API/crypto/userspace-if.html.
export struct SockaddrALG {
    export type: string `json:"Type" xml:"Type,xdefault"`,
    export name: string `json:"Name" xml:"Name,xdefault"`,
    export feature: uint32 `json:"Feature" xml:"Feature,xdefault"`,
    export mask: uint32 `json:"Mask" xml:"Mask,xdefault"`,
    raw: RawSockaddrALG,
}

function (mutable sa: &SockaddrALG).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    if sa.type.length() > (sa.raw.type.length() - 1) {
        return (nil, 0, EINVAL)
    }
    if sa.name.length() > (sa.raw.name.length() - 1) {
        return (nil, 0, EINVAL)
    }
    sa.raw.family = AF_ALG
    sa.raw.feat = sa.feature
    sa.raw.mask = sa.mask
    sa.raw.type[..].copy_from(sa.type)
    sa.raw.name[..].copy_from(sa.name)
    return (((&sa.raw) as unsafe::Pointer), SIZEOF_SOCKADDR_ALG, nil)
}

// SockaddrVM implements the Sockaddr interface for AF_VSOCK type sockets.
// SockaddrVM provides access to Linux VM sockets: a mechanism that enables
// bidirectional communication between a hypervisor and its guest virtual
// machines.
export struct SockaddrVM {
    export cid: uint32 `json:"CID" xml:"CID,xdefault"`,
    export port: uint32 `json:"Port" xml:"Port,xdefault"`,
    export flags: uint8 `json:"Flags" xml:"Flags,xdefault"`,
    raw: RawSockaddrVM,
}

function (mutable sa: &SockaddrVM).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    sa.raw.family = AF_VSOCK
    sa.raw.port = sa.port
    sa.raw.cid = sa.cid
    sa.raw.flags = sa.flags
    return (((&sa.raw) as unsafe::Pointer), SIZEOF_SOCKADDR_VM, nil)
}

export struct SockaddrXDP {
    export flags: uint16 `json:"Flags" xml:"Flags,xdefault"`,
    export ifindex: uint32 `json:"Ifindex" xml:"Ifindex,xdefault"`,
    export queue_id: uint32 `json:"QueueID" xml:"QueueID,xdefault"`,
    export shared_umem_fd: uint32 `json:"SharedUmemFD" xml:"SharedUmemFD,xdefault"`,
    raw: RawSockaddrXDP,
}

function (mutable sa: &SockaddrXDP).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    sa.raw.family = AF_XDP
    sa.raw.flags = sa.flags
    sa.raw.ifindex = sa.ifindex
    sa.raw.queue_id = sa.queue_id
    sa.raw.shared_umem_fd = sa.shared_umem_fd
    return (((&sa.raw) as unsafe::Pointer), SIZEOF_SOCKADDR_XDP, nil)
}

// This constant mirrors the #define of PX_PROTO_OE in
// linux/if_pppox.h. We're defining this by hand here instead of
// autogenerating through mkerrors.sh because including
// linux/if_pppox.h causes some declaration conflicts with other
// includes (linux/if_pppox.h includes linux/in.h, which conflicts
// with netinet/in.h). Given that we only need a single zero constant
// out of that file, it's cleaner to just define it by hand here.
const PX_PROTO_OE = 0

export struct SockaddrPPPoE {
    export sid: uint16 `json:"SID" xml:"SID,xdefault"`,
    export remote: [byte] `json:"Remote" xml:"Remote,xdefault"`,
    export dev: string `json:"Dev" xml:"Dev,xdefault"`,
    raw: RawSockaddrPPPoX,
}

function (sa: &SockaddrPPPoE).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    if sa.remote.length() != 6 {
        return (nil, 0, EINVAL)
    }
    if sa.dev.length() > (IFNAMSIZ - 1) {
        return (nil, 0, EINVAL)
    }
    *(((&sa.raw[0]) as unsafe::Pointer) as (&uint16)) = AF_PPPOX
    binary::big_endian.put_uint32(sa.raw[2..<6], PX_PROTO_OE)
    binary::big_endian.put_uint16(sa.raw[6..<8], sa.sid)
    sa.raw[8..<14].copy_from(sa.remote)
    clear(sa.raw[14..<14 + IFNAMSIZ])
    sa.raw[14..].copy_from(sa.dev)
    return (((&sa.raw) as unsafe::Pointer), SIZEOF_SOCKADDR_PP_PO_X, nil)
}

// SockaddrTIPC implements the Sockaddr interface for AF_TIPC type sockets.
// For more information on TIPC, see: http://tipc.sourceforge.net/.
export struct SockaddrTIPC {
    export scope: integer `json:"Scope" xml:"Scope,xdefault"`,
    export addr: TIPCAddr `json:"Addr" xml:"Addr,xdefault"`,
    raw: RawSockaddrTIPC,
}

// TIPCAddr is implemented by types that can be used as an address for
// SockaddrTIPC. It is only implemented by *TIPCSocketAddr, *TIPCServiceRange,
// and *TIPCServiceName.
export interface TIPCAddr {
    private function tipc_addrtype() -> uint8
    private function tipc_addr() -> [byte; 12]
}

function (sa: &TIPCSocketAddr).tipc_addr() -> [byte; 12] {
    let out: [byte; 12] = ([byte; 12])::zero()
    out[..].copy_from((*((sa as unsafe::Pointer) as (&[byte; unsafe::sizeof(TIPCSocketAddr {})])))[..])
    return out
}

function (sa: &TIPCSocketAddr).tipc_addrtype() -> uint8 {
    return TIPC_SOCKET_ADDR
}

function (sa: &TIPCServiceRange).tipc_addr() -> [byte; 12] {
    let out: [byte; 12] = ([byte; 12])::zero()
    out[..].copy_from((*((sa as unsafe::Pointer) as (&[byte; unsafe::sizeof(TIPCServiceRange {})])))[..])
    return out
}

function (sa: &TIPCServiceRange).tipc_addrtype() -> uint8 {
    return TIPC_SERVICE_RANGE
}

function (sa: &TIPCServiceName).tipc_addr() -> [byte; 12] {
    let out: [byte; 12] = ([byte; 12])::zero()
    out[..].copy_from((*((sa as unsafe::Pointer) as (&[byte; unsafe::sizeof(TIPCServiceName {})])))[..])
    return out
}

function (sa: &TIPCServiceName).tipc_addrtype() -> uint8 {
    return TIPC_SERVICE_ADDR
}

function (mutable sa: &SockaddrTIPC).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    if sa.addr == nil {
        return (nil, 0, EINVAL)
    }
    sa.raw.family = AF_TIPC
    sa.raw.scope = (sa.scope as int8)
    sa.raw.addrtype = sa.addr.tipc_addrtype()
    sa.raw.addr = sa.addr.tipc_addr()
    return (((&sa.raw) as unsafe::Pointer), SIZEOF_SOCKADDR_TIPC, nil)
}

// SockaddrL2TPIP implements the Sockaddr interface for IPPROTO_L2TP/AF_INET sockets.
export struct SockaddrL2TPIP {
    export addr: [byte; 4] `json:"Addr" xml:"Addr,xdefault"`,
    export conn_id: uint32 `json:"ConnId" xml:"ConnId,xdefault"`,
    raw: RawSockaddrL2TPIP,
}

function (mutable sa: &SockaddrL2TPIP).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    sa.raw.family = AF_INET
    sa.raw.conn_id = sa.conn_id
    sa.raw.addr = sa.addr
    return (((&sa.raw) as unsafe::Pointer), SIZEOF_SOCKADDR_L2_TPIP, nil)
}

// SockaddrL2TPIP6 implements the Sockaddr interface for IPPROTO_L2TP/AF_INET6 sockets.
export struct SockaddrL2TPIP6 {
    export addr: [byte; 16] `json:"Addr" xml:"Addr,xdefault"`,
    export zone_id: uint32 `json:"ZoneId" xml:"ZoneId,xdefault"`,
    export conn_id: uint32 `json:"ConnId" xml:"ConnId,xdefault"`,
    raw: RawSockaddrL2TPIP6,
}

function (mutable sa: &SockaddrL2TPIP6).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    sa.raw.family = AF_INET6
    sa.raw.conn_id = sa.conn_id
    sa.raw.scope_id = sa.zone_id
    sa.raw.addr = sa.addr
    return (((&sa.raw) as unsafe::Pointer), SIZEOF_SOCKADDR_L2_TPIP6, nil)
}

// SockaddrIUCV implements the Sockaddr interface for AF_IUCV sockets.
export struct SockaddrIUCV {
    export user_id: string `json:"UserID" xml:"UserID,xdefault"`,
    export name: string `json:"Name" xml:"Name,xdefault"`,
    raw: RawSockaddrIUCV,
}

function (mutable sa: &SockaddrIUCV).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    sa.raw.family = AF_IUCV
    for i in 0..<8 {
        sa.raw.nodeid[i] = ' '
        sa.raw.user_id[i] = ' '
        sa.raw.name[i] = ' '
    }
    if (sa.user_id.length() > 8) or (sa.name.length() > 8) {
        return (nil, 0, EINVAL)
    }
    for (i_1, b) in (sa.user_id[..] as [byte]) {
        sa.raw.user_id[i_1] = (b as int8)
    }
    for (i_2, b_1) in (sa.name[..] as [byte]) {
        sa.raw.name[i_2] = (b_1 as int8)
    }
    return (((&sa.raw) as unsafe::Pointer), SIZEOF_SOCKADDR_IUCV, nil)
}

export struct SockaddrNFC {
    export device_idx: uint32 `json:"DeviceIdx" xml:"DeviceIdx,xdefault"`,
    export target_idx: uint32 `json:"TargetIdx" xml:"TargetIdx,xdefault"`,
    export nfc_protocol: uint32 `json:"NFCProtocol" xml:"NFCProtocol,xdefault"`,
    raw: RawSockaddrNFC,
}

function (mutable sa: &SockaddrNFC).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    sa.raw.sa_family = AF_NFC
    sa.raw.dev_idx = sa.device_idx
    sa.raw.target_idx = sa.target_idx
    sa.raw.nfc_protocol = sa.nfc_protocol
    return (((&sa.raw) as unsafe::Pointer), SIZEOF_SOCKADDR_NFC, nil)
}

export struct SockaddrNFCLLCP {
    export device_idx: uint32 `json:"DeviceIdx" xml:"DeviceIdx,xdefault"`,
    export target_idx: uint32 `json:"TargetIdx" xml:"TargetIdx,xdefault"`,
    export nfc_protocol: uint32 `json:"NFCProtocol" xml:"NFCProtocol,xdefault"`,
    export destination_sap: uint8 `json:"DestinationSAP" xml:"DestinationSAP,xdefault"`,
    export source_sap: uint8 `json:"SourceSAP" xml:"SourceSAP,xdefault"`,
    export service_name: string `json:"ServiceName" xml:"ServiceName,xdefault"`,
    raw: RawSockaddrNFCLLCP,
}

function (mutable sa: &SockaddrNFCLLCP).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    sa.raw.sa_family = AF_NFC
    sa.raw.dev_idx = sa.device_idx
    sa.raw.target_idx = sa.target_idx
    sa.raw.nfc_protocol = sa.nfc_protocol
    sa.raw.dsap = sa.destination_sap
    sa.raw.ssap = sa.source_sap
    if sa.service_name.length() > sa.raw.service_name.length() {
        return (nil, 0, EINVAL)
    }
    sa.raw.service_name[..].copy_from(sa.service_name)
    sa.raw.set_service_name_len(sa.service_name.length())
    return (((&sa.raw) as unsafe::Pointer), SIZEOF_SOCKADDR_NFCLLCP, nil)
}

let socket_protocol = function(fd: integer) -> (integer, Error) {
    return getsockopt_int(fd, SOL_SOCKET, SO_PROTOCOL)
}

function any_to_sockaddr(fd: integer, rsa: &RawSockaddrAny) -> (Sockaddr, Error) {
    when rsa.addr.family is {
        AF_NETLINK => {
            let mutable pp = ((rsa as unsafe::Pointer) as (&RawSockaddrNetlink))
            let mutable sa = &SockaddrNetlink {}
            sa.family = pp.family
            sa.pad = pp.pad
            sa.pid = pp.pid
            sa.groups = pp.groups
            return (sa, nil)
        }
        AF_PACKET => {
            let mutable pp_1 = ((rsa as unsafe::Pointer) as (&RawSockaddrLinklayer))
            let mutable sa_1 = &SockaddrLinklayer {}
            sa_1.protocol = pp_1.protocol
            sa_1.ifindex = (pp_1.ifindex as integer)
            sa_1.hatype = pp_1.hatype
            sa_1.pkttype = pp_1.pkttype
            sa_1.halen = pp_1.halen
            sa_1.addr = pp_1.addr
            return (sa_1, nil)
        }
        AF_UNIX => {
            let mutable pp_2 = ((rsa as unsafe::Pointer) as (&RawSockaddrUnix))
            let mutable sa_2 = &SockaddrUnix {}
            if pp_2.path[0] == 0 {
                pp_2.path[0] = '@'
            }
            let mutable n = 0
            while (n < pp_2.path.length()) and (pp_2.path[n] != 0) {
                n += 1
            }
            sa_2.name = (unsafe::slice((((&pp_2.path[0]) as unsafe::Pointer) as (&byte)), n) as string)
            return (sa_2, nil)
        }
        AF_INET => {
            let (proto, err) = socket_protocol(fd)
            if err != nil {
                return (nil, err)
            }
            when proto is {
                IPPROTO_L2_TP => {
                    let mutable pp_3 = ((rsa as unsafe::Pointer) as (&RawSockaddrL2TPIP))
                    let mutable sa_3 = &SockaddrL2TPIP {}
                    sa_3.conn_id = pp_3.conn_id
                    sa_3.addr = pp_3.addr
                    return (sa_3, nil)
                }
                _ => {
                    let mutable pp_4 = ((rsa as unsafe::Pointer) as (&RawSockaddrInet4))
                    let mutable sa_4 = &SockaddrInet4 {}
                    let p = (((&pp_4.port) as unsafe::Pointer) as (&[byte; 2]))
                    sa_4.port = ((p[0] as integer) << 8) + (p[1] as integer)
                    sa_4.addr = pp_4.addr
                    return (sa_4, nil)
                }
            }
        }
        AF_INET6 => {
            let (proto_1, err_1) = socket_protocol(fd)
            if err_1 != nil {
                return (nil, err_1)
            }
            when proto_1 is {
                IPPROTO_L2_TP => {
                    let mutable pp_5 = ((rsa as unsafe::Pointer) as (&RawSockaddrL2TPIP6))
                    let mutable sa_5 = &SockaddrL2TPIP6 {}
                    sa_5.conn_id = pp_5.conn_id
                    sa_5.zone_id = pp_5.scope_id
                    sa_5.addr = pp_5.addr
                    return (sa_5, nil)
                }
                _ => {
                    let mutable pp_6 = ((rsa as unsafe::Pointer) as (&RawSockaddrInet6))
                    let mutable sa_6 = &SockaddrInet6 {}
                    let p_1 = (((&pp_6.port) as unsafe::Pointer) as (&[byte; 2]))
                    sa_6.port = ((p_1[0] as integer) << 8) + (p_1[1] as integer)
                    sa_6.zone_id = pp_6.scope_id
                    sa_6.addr = pp_6.addr
                    return (sa_6, nil)
                }
            }
        }
        AF_VSOCK => {
            let mutable pp_7 = ((rsa as unsafe::Pointer) as (&RawSockaddrVM))
            let mutable sa_7 = &SockaddrVM { cid: pp_7.cid, port: pp_7.port, flags: pp_7.flags }
            return (sa_7, nil)
        }
        AF_BLUETOOTH => {
            let (proto_2, err_2) = socket_protocol(fd)
            if err_2 != nil {
                return (nil, err_2)
            }
            when proto_2 is {
                BTPROTO_L2_CAP => {
                    let mutable pp_8 = ((rsa as unsafe::Pointer) as (&RawSockaddrL2))
                    let mutable sa_8 = &SockaddrL2 { psm: pp_8.psm, cid: pp_8.cid, addr: pp_8.bdaddr, addr_type: pp_8.bdaddr_type }
                    return (sa_8, nil)
                }
                BTPROTO_RFCOMM => {
                    let mutable pp_9 = ((rsa as unsafe::Pointer) as (&RawSockaddrRFCOMM))
                    let mutable sa_9 = &SockaddrRFCOMM { channel: pp_9.channel, addr: pp_9.bdaddr }
                    return (sa_9, nil)
                }
            }
        }
        AF_XDP => {
            let mutable pp_10 = ((rsa as unsafe::Pointer) as (&RawSockaddrXDP))
            let mutable sa_10 = &SockaddrXDP { flags: pp_10.flags, ifindex: pp_10.ifindex, queue_id: pp_10.queue_id, shared_umem_fd: pp_10.shared_umem_fd }
            return (sa_10, nil)
        }
        AF_PPPOX => {
            let mutable pp_11 = ((rsa as unsafe::Pointer) as (&RawSockaddrPPPoX))
            if binary::big_endian.uint32(pp_11[2..<6]) != PX_PROTO_OE {
                return (nil, EINVAL)
            }
            let mutable sa_11 = &SockaddrPPPoE { sid: binary::big_endian.uint16(pp_11[6..<8]), remote: pp_11[8..<14] }
            {
                let mutable i = 14
                while i < (14 + IFNAMSIZ) {
                    if pp_11[i] == 0 {
                        sa_11.dev = (pp_11[14..<i] as string)
                        break
                    }
                    i += 1
                }
            }
            return (sa_11, nil)
        }
        AF_TIPC => {
            let mutable pp_12 = ((rsa as unsafe::Pointer) as (&RawSockaddrTIPC))
            let mutable sa_12 = &SockaddrTIPC { scope: (pp_12.scope as integer) }
            when pp_12.addrtype is {
                TIPC_SERVICE_RANGE => {
                    sa_12.addr = (((&pp_12.addr) as unsafe::Pointer) as (&TIPCServiceRange))
                }
                TIPC_SERVICE_ADDR => {
                    sa_12.addr = (((&pp_12.addr) as unsafe::Pointer) as (&TIPCServiceName))
                }
                TIPC_SOCKET_ADDR => {
                    sa_12.addr = (((&pp_12.addr) as unsafe::Pointer) as (&TIPCSocketAddr))
                }
                _ => {
                    return (nil, EINVAL)
                }
            }
            return (sa_12, nil)
        }
        AF_IUCV => {
            let mutable pp_13 = ((rsa as unsafe::Pointer) as (&RawSockaddrIUCV))
            let mutable user: [byte; 8] = ([byte; 8])::zero()
            let mutable name: [byte; 8] = ([byte; 8])::zero()
            for i_1 in 0..<8 {
                user[i_1] = (pp_13.user_id[i_1] as byte)
                name[i_1] = (pp_13.name[i_1] as byte)
            }
            let mutable sa_13 = &SockaddrIUCV { user_id: (user[..] as string), name: (name[..] as string) }
            return (sa_13, nil)
        }
        AF_CAN => {
            let (proto_3, err_3) = socket_protocol(fd)
            if err_3 != nil {
                return (nil, err_3)
            }
            let mutable pp_14 = ((rsa as unsafe::Pointer) as (&RawSockaddrCAN))
            when proto_3 is {
                CAN_J1939 => {
                    let mutable sa_14 = &SockaddrCANJ1939 { ifindex: (pp_14.ifindex as integer) }
                    let mutable name_1 = (((&sa_14.name) as unsafe::Pointer) as (&[byte; 8]))
                    for i_2 in 0..<8 {
                        name_1[i_2] = pp_14.addr[i_2]
                    }
                    let mutable pgn = (((&sa_14.pgn) as unsafe::Pointer) as (&[byte; 4]))
                    for i_3 in 0..<4 {
                        pgn[i_3] = pp_14.addr[i_3 + 8]
                    }
                    let mutable addr = (((&sa_14.addr) as unsafe::Pointer) as (&[byte; 1]))
                    addr[0] = pp_14.addr[12]
                    return (sa_14, nil)
                }
                _ => {
                    let mutable sa_15 = &SockaddrCAN { ifindex: (pp_14.ifindex as integer) }
                    let mutable rx = (((&sa_15.rx_id) as unsafe::Pointer) as (&[byte; 4]))
                    for i_4 in 0..<4 {
                        rx[i_4] = pp_14.addr[i_4]
                    }
                    let mutable tx = (((&sa_15.tx_id) as unsafe::Pointer) as (&[byte; 4]))
                    for i_5 in 0..<4 {
                        tx[i_5] = pp_14.addr[i_5 + 4]
                    }
                    return (sa_15, nil)
                }
            }
        }
        AF_NFC => {
            let (proto_4, err_4) = socket_protocol(fd)
            if err_4 != nil {
                return (nil, err_4)
            }
            when proto_4 is {
                NFC_SOCKPROTO_RAW => {
                    let mutable pp_15 = ((rsa as unsafe::Pointer) as (&RawSockaddrNFC))
                    let mutable sa_16 = &SockaddrNFC { device_idx: pp_15.dev_idx, target_idx: pp_15.target_idx, nfc_protocol: pp_15.nfc_protocol }
                    return (sa_16, nil)
                }
                NFC_SOCKPROTO_LLCP => {
                    let mutable pp_16 = ((rsa as unsafe::Pointer) as (&RawSockaddrNFCLLCP))
                    if (pp_16.service_name_len as uint64) > (pp_16.service_name.length() as uint64) {
                        return (nil, EINVAL)
                    }
                    let mutable sa_17 = &SockaddrNFCLLCP { device_idx: pp_16.dev_idx, target_idx: pp_16.target_idx, nfc_protocol: pp_16.nfc_protocol, destination_sap: pp_16.dsap, source_sap: pp_16.ssap, service_name: (pp_16.service_name[..<pp_16.service_name_len] as string) }
                    return (sa_17, nil)
                }
                _ => {
                    return (nil, EINVAL)
                }
            }
        }
    }
    return (nil, EAFNOSUPPORT)
}

export function accept(fd: integer) -> (integer, Sockaddr, Error) {
    let mutable nfd: integer = 0
    _ = nfd
    let mutable sa: Sockaddr = nil
    _ = sa
    let mutable err: Error = nil
    _ = err
    let rsa: RawSockaddrAny = RawSockaddrAny {}
    let len_1: Socklen = SIZEOF_SOCKADDR_ANY
    (nfd, err) = accept4_2(fd, &rsa, &len_1, 0)
    if err != nil {
        return (nfd, sa, err)
    }
    (sa, err) = any_to_sockaddr(fd, &rsa)
    if err != nil {
        close(nfd)
        nfd = 0
    }
    return (nfd, sa, err)
}

export function accept4(fd: integer, flags: integer) -> (integer, Sockaddr, Error) {
    let mutable nfd: integer = 0
    _ = nfd
    let mutable sa: Sockaddr = nil
    _ = sa
    let mutable err: Error = nil
    _ = err
    let rsa: RawSockaddrAny = RawSockaddrAny {}
    let len_1: Socklen = SIZEOF_SOCKADDR_ANY
    (nfd, err) = accept4_2(fd, &rsa, &len_1, flags)
    if err != nil {
        return (nfd, sa, err)
    }
    if len_1 > SIZEOF_SOCKADDR_ANY {
        panic("RawSockaddrAny too small")
    }
    (sa, err) = any_to_sockaddr(fd, &rsa)
    if err != nil {
        close(nfd)
        nfd = 0
    }
    return (nfd, sa, err)
}

export function getsockname(fd: integer) -> (Sockaddr, Error) {
    let mutable err: Error = nil
    _ = err
    let rsa: RawSockaddrAny = RawSockaddrAny {}
    let len_1: Socklen = SIZEOF_SOCKADDR_ANY
    {
        err = getsockname_1(fd, &rsa, &len_1)
        if err != nil {
            return (nil, err)
        }
    }
    return any_to_sockaddr(fd, &rsa)
}

export function getsockopt_ip_mreqn(fd: integer, level: integer, opt: integer) -> (&IPMreqn, Error) {
    let value: IPMreqn = IPMreqn {}
    let vallen = (SIZEOF_IP_MREQN as Socklen)
    let err = getsockopt(fd, level, opt, ((&value) as unsafe::Pointer), &vallen)
    return (&value, err)
}

export function getsockopt_ucred(fd: integer, level: integer, opt: integer) -> (&Ucred, Error) {
    let value: Ucred = Ucred {}
    let vallen = (SIZEOF_UCRED as Socklen)
    let err = getsockopt(fd, level, opt, ((&value) as unsafe::Pointer), &vallen)
    return (&value, err)
}

export function getsockopt_tcp_info(fd: integer, level: integer, opt: integer) -> (&TCPInfo, Error) {
    let value: TCPInfo = TCPInfo {}
    let vallen = (SIZEOF_TCP_INFO as Socklen)
    let err = getsockopt(fd, level, opt, ((&value) as unsafe::Pointer), &vallen)
    return (&value, err)
}

// GetsockoptTCPCCVegasInfo returns algorithm specific congestion control information for a socket using the "vegas"
// algorithm.
//
// The socket's congestion control algorighm can be retrieved via [GetsockoptString] with the [TCP_CONGESTION] option:
//
//	algo, err := unix.GetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION)
export function getsockopt_tcpcc_vegas_info(fd: integer, level: integer, opt: integer) -> (&TCPVegasInfo, Error) {
    let value: [uint32; SIZEOF_TCPCC_INFO / 4] = ([uint32; SIZEOF_TCPCC_INFO / 4])::zero()
    let vallen = (SIZEOF_TCPCC_INFO as Socklen)
    let err = getsockopt(fd, level, opt, ((&value[0]) as unsafe::Pointer), &vallen)
    let out = (((&value[0]) as unsafe::Pointer) as (&TCPVegasInfo))
    return (out, err)
}

// GetsockoptTCPCCDCTCPInfo returns algorithm specific congestion control information for a socket using the "dctp"
// algorithm.
//
// The socket's congestion control algorighm can be retrieved via [GetsockoptString] with the [TCP_CONGESTION] option:
//
//	algo, err := unix.GetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION)
export function getsockopt_tcpccdctcp_info(fd: integer, level: integer, opt: integer) -> (&TCPDCTCPInfo, Error) {
    let value: [uint32; SIZEOF_TCPCC_INFO / 4] = ([uint32; SIZEOF_TCPCC_INFO / 4])::zero()
    let vallen = (SIZEOF_TCPCC_INFO as Socklen)
    let err = getsockopt(fd, level, opt, ((&value[0]) as unsafe::Pointer), &vallen)
    let out = (((&value[0]) as unsafe::Pointer) as (&TCPDCTCPInfo))
    return (out, err)
}

// GetsockoptTCPCCBBRInfo returns algorithm specific congestion control information for a socket using the "bbr"
// algorithm.
//
// The socket's congestion control algorighm can be retrieved via [GetsockoptString] with the [TCP_CONGESTION] option:
//
//	algo, err := unix.GetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION)
export function getsockopt_tcpccbbr_info(fd: integer, level: integer, opt: integer) -> (&TCPBBRInfo, Error) {
    let value: [uint32; SIZEOF_TCPCC_INFO / 4] = ([uint32; SIZEOF_TCPCC_INFO / 4])::zero()
    let vallen = (SIZEOF_TCPCC_INFO as Socklen)
    let err = getsockopt(fd, level, opt, ((&value[0]) as unsafe::Pointer), &vallen)
    let out = (((&value[0]) as unsafe::Pointer) as (&TCPBBRInfo))
    return (out, err)
}

// GetsockoptString returns the string value of the socket option opt for the
// socket associated with fd at the given socket level.
export function getsockopt_string(fd: integer, level: integer, opt: integer) -> (string, Error) {
    let mutable buf = ([byte])::with_length(256)
    let vallen = (buf.length() as Socklen)
    let mutable err = getsockopt(fd, level, opt, ((&buf[0]) as unsafe::Pointer), &vallen)
    if err != nil {
        if err == ERANGE {
            buf = ([byte])::with_length(vallen)
            err = getsockopt(fd, level, opt, ((&buf[0]) as unsafe::Pointer), &vallen)
        }
        if err != nil {
            return ("", err)
        }
    }
    return (byte_slice_to_string(buf[..<vallen]), nil)
}

export function getsockopt_tpacket_stats(fd: integer, level: integer, opt: integer) -> (&TpacketStats, Error) {
    let value: TpacketStats = TpacketStats {}
    let vallen = (SIZEOF_TPACKET_STATS as Socklen)
    let err = getsockopt(fd, level, opt, ((&value) as unsafe::Pointer), &vallen)
    return (&value, err)
}

export function getsockopt_tpacket_stats_v3(fd: integer, level: integer, opt: integer) -> (&TpacketStatsV3, Error) {
    let value: TpacketStatsV3 = TpacketStatsV3 {}
    let vallen = (SIZEOF_TPACKET_STATS_V3 as Socklen)
    let err = getsockopt(fd, level, opt, ((&value) as unsafe::Pointer), &vallen)
    return (&value, err)
}

export function setsockopt_ip_mreqn(fd: integer, level: integer, opt: integer, mreq: &IPMreqn) -> Error {
    return setsockopt(fd, level, opt, (mreq as unsafe::Pointer), unsafe::sizeof(*mreq))
}

export function setsockopt_packet_mreq(fd: integer, level: integer, opt: integer, mreq: &PacketMreq) -> Error {
    return setsockopt(fd, level, opt, (mreq as unsafe::Pointer), unsafe::sizeof(*mreq))
}

// SetsockoptSockFprog attaches a classic BPF or an extended BPF program to a
// socket to filter incoming packets.  See 'man 7 socket' for usage information.
export function setsockopt_sock_fprog(fd: integer, level: integer, opt: integer, fprog: &SockFprog) -> Error {
    return setsockopt(fd, level, opt, (fprog as unsafe::Pointer), unsafe::sizeof(*fprog))
}

export function setsockopt_can_raw_filter(fd: integer, level: integer, opt: integer, filter: [CanFilter]) -> Error {
    let mutable p: unsafe::Pointer = nil
    if filter.length() > 0 {
        p = ((&filter[0]) as unsafe::Pointer)
    }
    return setsockopt(fd, level, opt, p, ((filter.length() * SIZEOF_CAN_FILTER) as uintptr))
}

export function setsockopt_tpacket_req(fd: integer, level: integer, opt: integer, tp: &TpacketReq) -> Error {
    return setsockopt(fd, level, opt, (tp as unsafe::Pointer), unsafe::sizeof(*tp))
}

export function setsockopt_tpacket_req3(fd: integer, level: integer, opt: integer, tp: &TpacketReq3) -> Error {
    return setsockopt(fd, level, opt, (tp as unsafe::Pointer), unsafe::sizeof(*tp))
}

export function setsockopt_tcp_repair_opt(fd: integer, level: integer, opt: integer, o: [TCPRepairOpt]) -> Error {
    if o.length() == 0 {
        return EINVAL
    }
    return setsockopt(fd, level, opt, ((&o[0]) as unsafe::Pointer), ((SIZEOF_TCP_REPAIR_OPT * o.length()) as uintptr))
}

export function setsockopt_tcpmd5_sig(fd: integer, level: integer, opt: integer, s: &TCPMD5Sig) -> Error {
    return setsockopt(fd, level, opt, (s as unsafe::Pointer), unsafe::sizeof(*s))
}

// KeyctlString calls keyctl commands which return a string.
// These commands are KEYCTL_DESCRIBE and KEYCTL_GET_SECURITY.
export function keyctl_string(cmd: integer, id: integer) -> (string, Error) {
    let mutable buffer: [byte] = nil
    loop {
        let (length, err) = keyctl_buffer(cmd, id, buffer, 0)
        if err != nil {
            return ("", err)
        }
        if length <= buffer.length() {
            return ((buffer[..<length - 1] as string), nil)
        }
        buffer = ([byte])::with_length(length)
    }
}

// KeyctlGetKeyringID implements the KEYCTL_GET_KEYRING_ID command.
// See the full documentation at:
// http://man7.org/linux/man-pages/man3/keyctl_get_keyring_ID.3.html
export function keyctl_get_keyring_id(id: integer, create: boolean) -> (integer, Error) {
    let mutable create_int = 0
    if create {
        create_int = 1
    }
    return keyctl_int(KEYCTL_GET_KEYRING_ID, id, create_int, 0, 0)
}

// KeyctlSetperm implements the KEYCTL_SETPERM command. The perm value is the
// key handle permission mask as described in the "keyctl setperm" section of
// http://man7.org/linux/man-pages/man1/keyctl.1.html.
// See the full documentation at:
// http://man7.org/linux/man-pages/man3/keyctl_setperm.3.html
export function keyctl_setperm(id: integer, perm: uint32) -> Error {
    let (_, err) = keyctl_int(KEYCTL_SETPERM, id, (perm as integer), 0, 0)
    return err
}

// KeyctlJoinSessionKeyring implements the KEYCTL_JOIN_SESSION_KEYRING command.
// See the full documentation at:
// http://man7.org/linux/man-pages/man3/keyctl_join_session_keyring.3.html
export function keyctl_join_session_keyring(name: string) -> (integer, Error) {
    return keyctl_join(KEYCTL_JOIN_SESSION_KEYRING, name)
}

// KeyctlSearch implements the KEYCTL_SEARCH command.
// See the full documentation at:
// http://man7.org/linux/man-pages/man3/keyctl_search.3.html
export function keyctl_search(ringid: integer, key_type: string, description: string, dest_ringid: integer) -> (integer, Error) {
    return keyctl_search_1(KEYCTL_SEARCH, ringid, key_type, description, dest_ringid)
}

// KeyctlInstantiateIOV implements the KEYCTL_INSTANTIATE_IOV command. This
// command is similar to KEYCTL_INSTANTIATE, except that the payload is a slice
// of Iovec (each of which represents a buffer) instead of a single buffer.
// See the full documentation at:
// http://man7.org/linux/man-pages/man3/keyctl_instantiate_iov.3.html
export function keyctl_instantiate_iov(id: integer, payload: [Iovec], ringid: integer) -> Error {
    return keyctl_iov(KEYCTL_INSTANTIATE_IOV, id, payload, ringid)
}

// KeyctlDHCompute implements the KEYCTL_DH_COMPUTE command. This command
// computes a Diffie-Hellman shared secret based on the provide params. The
// secret is written to the provided buffer and the returned size is the number
// of bytes written (returning an error if there is insufficient space in the
// buffer). If a nil buffer is passed in, this function returns the minimum
// buffer length needed to store the appropriate data. Note that this differs
// from KEYCTL_READ's behavior which always returns the requested payload size.
// See the full documentation at:
// http://man7.org/linux/man-pages/man3/keyctl_dh_compute.3.html
export function keyctl_dh_compute(params: &KeyctlDHParams, buffer: [byte]) -> (integer, Error) {
    return keyctl_dh(KEYCTL_DH_COMPUTE, params, buffer)
}

// KeyctlRestrictKeyring implements the KEYCTL_RESTRICT_KEYRING command. This
// command limits the set of keys that can be linked to the keyring, regardless
// of keyring permissions. The command requires the "setattr" permission.
//
// When called with an empty keyType the command locks the keyring, preventing
// any further keys from being linked to the keyring.
//
// The "asymmetric" keyType defines restrictions requiring key payloads to be
// DER encoded X.509 certificates signed by keys in another keyring. Restrictions
// for "asymmetric" include "builtin_trusted", "builtin_and_secondary_trusted",
// "key_or_keyring:<key>", and "key_or_keyring:<key>:chain".
//
// As of Linux 4.12, only the "asymmetric" keyType defines type-specific
// restrictions.
//
// See the full documentation at:
// http://man7.org/linux/man-pages/man3/keyctl_restrict_keyring.3.html
// http://man7.org/linux/man-pages/man2/keyctl.2.html
export function keyctl_restrict_keyring(ringid: integer, key_type: string, restriction: string) -> Error {
    if key_type == "" {
        return keyctl_restrict_keyring_1(KEYCTL_RESTRICT_KEYRING, ringid)
    }
    return keyctl_restrict_keyring_by_type(KEYCTL_RESTRICT_KEYRING, ringid, key_type, restriction)
}

function recvmsg_raw(fd: integer, mutable iov: [Iovec], oob: [byte], flags: integer, rsa: &RawSockaddrAny) -> (integer, integer, integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable oobn: integer = 0
    _ = oobn
    let mutable recvflags: integer = 0
    _ = recvflags
    let mutable err: Error = nil
    _ = err
    let mutable msg: Msghdr = Msghdr {}
    msg.name = ((rsa as unsafe::Pointer) as (&byte))
    msg.namelen = (SIZEOF_SOCKADDR_ANY as uint32)
    let dummy: byte = 0
    if oob.length() > 0 {
        if empty_iovecs(iov) {
            let mutable sock_type: integer = 0
            (sock_type, err) = getsockopt_int(fd, SOL_SOCKET, SO_TYPE)
            if err != nil {
                return (n, oobn, recvflags, err)
            }
            if sock_type != SOCK_DGRAM {
                let mutable iova: [Iovec; 1] = ([Iovec; 1])::zero()
                iova[0].base = &dummy
                iova[0].set_len(1)
                iov = iova[..]
            }
        }
        msg.control = &oob[0]
        msg.set_controllen(oob.length())
    }
    if iov.length() > 0 {
        msg.iov = &iov[0]
        msg.set_iovlen(iov.length())
    }
    {
        (n, err) = recvmsg_1(fd, &msg, flags)
        if err != nil {
            return (n, oobn, recvflags, err)
        }
    }
    oobn = (msg.controllen as integer)
    recvflags = (msg.flags as integer)
    return (n, oobn, recvflags, err)
}

function sendmsg_n_1(fd: integer, mutable iov: [Iovec], oob: [byte], ptr: unsafe::Pointer, salen: Socklen, flags: integer) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    let mutable msg: Msghdr = Msghdr {}
    msg.name = (ptr as (&byte))
    msg.namelen = (salen as uint32)
    let dummy: byte = 0
    let mutable empty: boolean = false
    if oob.length() > 0 {
        empty = empty_iovecs(iov)
        if empty {
            let mutable sock_type: integer = 0
            (sock_type, err) = getsockopt_int(fd, SOL_SOCKET, SO_TYPE)
            if err != nil {
                return (0, err)
            }
            if sock_type != SOCK_DGRAM {
                let mutable iova: [Iovec; 1] = ([Iovec; 1])::zero()
                iova[0].base = &dummy
                iova[0].set_len(1)
                iov = iova[..]
            }
        }
        msg.control = &oob[0]
        msg.set_controllen(oob.length())
    }
    if iov.length() > 0 {
        msg.iov = &iov[0]
        msg.set_iovlen(iov.length())
    }
    {
        (n, err) = sendmsg_1(fd, &msg, flags)
        if err != nil {
            return (0, err)
        }
    }
    if (oob.length() > 0) and empty {
        n = 0
    }
    return (n, nil)
}

// BindToDevice binds the socket associated with fd to device.
export function bind_to_device(fd: integer, device: string) -> Error {
    return setsockopt_string(fd, SOL_SOCKET, SO_BINDTODEVICE, device)
}

function ptrace_peek(req: integer, pid: integer, addr: uintptr, mutable out: [byte]) -> (integer, Error) {
    let mutable err: Error = nil
    _ = err
    let buf: [byte; SIZEOF_PTR] = ([byte; SIZEOF_PTR])::zero()
    let mutable n = 0
    if (addr % SIZEOF_PTR) != 0 {
        err = ptrace_ptr(req, pid, addr - (addr % SIZEOF_PTR), ((&buf[0]) as unsafe::Pointer))
        if err != nil {
            return (0, err)
        }
        n += out.copy_from(buf[addr % SIZEOF_PTR..])
        out = out[n..]
    }
    while out.length() > 0 {
        err = ptrace_ptr(req, pid, addr + (n as uintptr), ((&buf[0]) as unsafe::Pointer))
        if err != nil {
            return (n, err)
        }
        let copied = out.copy_from(buf[0..])
        n += copied
        out = out[copied..]
    }
    return (n, nil)
}

export function ptrace_peek_text(pid: integer, addr: uintptr, out: [byte]) -> (integer, Error) {
    return ptrace_peek(PTRACE_PEEKTEXT, pid, addr, out)
}

export function ptrace_peek_data(pid: integer, addr: uintptr, out: [byte]) -> (integer, Error) {
    return ptrace_peek(PTRACE_PEEKDATA, pid, addr, out)
}

export function ptrace_peek_user(pid: integer, addr: uintptr, out: [byte]) -> (integer, Error) {
    return ptrace_peek(PTRACE_PEEKUSR, pid, addr, out)
}

function ptrace_poke(poke_req: integer, peek_req: integer, pid: integer, addr: uintptr, mutable data: [byte]) -> (integer, Error) {
    let mutable err: Error = nil
    _ = err
    let mutable n = 0
    if (addr % SIZEOF_PTR) != 0 {
        let buf: [byte; SIZEOF_PTR] = ([byte; SIZEOF_PTR])::zero()
        err = ptrace_ptr(peek_req, pid, addr - (addr % SIZEOF_PTR), ((&buf[0]) as unsafe::Pointer))
        if err != nil {
            return (0, err)
        }
        n += buf[addr % SIZEOF_PTR..].copy_from(data)
        let word = *((((&buf[0]) as unsafe::Pointer) as (&uintptr)))
        err = ptrace(poke_req, pid, addr - (addr % SIZEOF_PTR), word)
        if err != nil {
            return (0, err)
        }
        data = data[n..]
    }
    while data.length() > SIZEOF_PTR {
        let word_1 = *((((&data[0]) as unsafe::Pointer) as (&uintptr)))
        err = ptrace(poke_req, pid, addr + (n as uintptr), word_1)
        if err != nil {
            return (n, err)
        }
        n += SIZEOF_PTR
        data = data[SIZEOF_PTR..]
    }
    if data.length() > 0 {
        let buf_1: [byte; SIZEOF_PTR] = ([byte; SIZEOF_PTR])::zero()
        err = ptrace_ptr(peek_req, pid, addr + (n as uintptr), ((&buf_1[0]) as unsafe::Pointer))
        if err != nil {
            return (n, err)
        }
        buf_1[0..].copy_from(data)
        let word_2 = *((((&buf_1[0]) as unsafe::Pointer) as (&uintptr)))
        err = ptrace(poke_req, pid, addr + (n as uintptr), word_2)
        if err != nil {
            return (n, err)
        }
        n += data.length()
    }
    return (n, nil)
}

export function ptrace_poke_text(pid: integer, addr: uintptr, data: [byte]) -> (integer, Error) {
    return ptrace_poke(PTRACE_POKETEXT, PTRACE_PEEKTEXT, pid, addr, data)
}

export function ptrace_poke_data(pid: integer, addr: uintptr, data: [byte]) -> (integer, Error) {
    return ptrace_poke(PTRACE_POKEDATA, PTRACE_PEEKDATA, pid, addr, data)
}

export function ptrace_poke_user(pid: integer, addr: uintptr, data: [byte]) -> (integer, Error) {
    return ptrace_poke(PTRACE_POKEUSR, PTRACE_PEEKUSR, pid, addr, data)
}

// elfNT_PRSTATUS is a copy of the debug/elf.NT_PRSTATUS constant so
// x/sys/unix doesn't need to depend on debug/elf and thus
// compress/zlib, debug/dwarf, and other packages.
const ELF_NT_PRSTATUS = 1

export function ptrace_get_regs(pid: integer, regsout: &PtraceRegs) -> Error {
    let mutable iov: Iovec = Iovec {}
    iov.base = ((regsout as unsafe::Pointer) as (&byte))
    iov.set_len((unsafe::sizeof(*regsout) as integer))
    return ptrace_ptr(PTRACE_GETREGSET, pid, (ELF_NT_PRSTATUS as uintptr), ((&iov) as unsafe::Pointer))
}

export function ptrace_set_regs(pid: integer, regs: &PtraceRegs) -> Error {
    let mutable iov: Iovec = Iovec {}
    iov.base = ((regs as unsafe::Pointer) as (&byte))
    iov.set_len((unsafe::sizeof(*regs) as integer))
    return ptrace_ptr(PTRACE_SETREGSET, pid, (ELF_NT_PRSTATUS as uintptr), ((&iov) as unsafe::Pointer))
}

export function ptrace_set_options(pid: integer, options: integer) -> Error {
    return ptrace(PTRACE_SETOPTIONS, pid, 0, (options as uintptr))
}

export function ptrace_get_event_msg(pid: integer) -> (uint, Error) {
    let mutable msg: uint = 0
    _ = msg
    let mutable err: Error = nil
    _ = err
    let data: C_long = 0
    err = ptrace_ptr(PTRACE_GETEVENTMSG, pid, 0, ((&data) as unsafe::Pointer))
    msg = (data as uint)
    return (msg, err)
}

export function ptrace_cont(pid: integer, signal: integer) -> Error {
    return ptrace(PTRACE_CONT, pid, 0, (signal as uintptr))
}

export function ptrace_syscall(pid: integer, signal: integer) -> Error {
    return ptrace(PTRACE_SYSCALL, pid, 0, (signal as uintptr))
}

export function ptrace_single_step(pid: integer) -> Error {
    return ptrace(PTRACE_SINGLESTEP, pid, 0, 0)
}

export function ptrace_interrupt(pid: integer) -> Error {
    return ptrace(PTRACE_INTERRUPT, pid, 0, 0)
}

export function ptrace_attach(pid: integer) -> Error {
    return ptrace(PTRACE_ATTACH, pid, 0, 0)
}

export function ptrace_seize(pid: integer) -> Error {
    return ptrace(PTRACE_SEIZE, pid, 0, 0)
}

export function ptrace_detach(pid: integer) -> Error {
    return ptrace(PTRACE_DETACH, pid, 0, 0)
}

export function reboot(cmd: integer) -> Error {
    return reboot_1(LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2, cmd, "")
}

function dirent_ino(buf: [byte]) -> (uint64, boolean) {
    return read_int(buf, unsafe::offsetof(Dirent {}.ino), unsafe::sizeof(Dirent {}.ino))
}

function dirent_reclen(buf: [byte]) -> (uint64, boolean) {
    return read_int(buf, unsafe::offsetof(Dirent {}.reclen), unsafe::sizeof(Dirent {}.reclen))
}

function dirent_namlen(buf: [byte]) -> (uint64, boolean) {
    let (reclen, ok) = dirent_reclen(buf)
    if not ok {
        return (0, false)
    }
    return (reclen - (unsafe::offsetof(Dirent {}.name) as uint64), true)
}

export function mount_2(source: string, target: string, fstype: string, flags: uintptr, data: string) -> Error {
    let mutable err: Error = nil
    _ = err
    if data == "" {
        return mount_1(source, target, fstype, flags, nil)
    }
    let (datap, _tmp) = byte_ptr_from_string(data)
    err = _tmp
    if err != nil {
        return err
    }
    return mount_1(source, target, fstype, flags, datap)
}

// MountSetattr is a wrapper for mount_setattr(2).
// https://man7.org/linux/man-pages/man2/mount_setattr.2.html
//
// Requires kernel >= 5.12.
export function mount_setattr(dirfd_1: integer, pathname: string, flags: uint, attr: &MountAttr) -> Error {
    return mount_setattr_1(dirfd_1, pathname, flags, attr, unsafe::sizeof(*attr))
}

export function sendfile(outfd: integer, infd: integer, offset: &int64, count: integer) -> (integer, Error) {
    if RACEENABLED {
        race_release_merge(((&io_sync) as unsafe::Pointer))
    }
    return sendfile_1(outfd, infd, offset, count)
}

export function dup2(oldfd: integer, newfd: integer) -> Error {
    return dup3_1(oldfd, newfd, 0)
}

function fsconfig_common(fd: integer, cmd: uint, key: string, value: &byte, aux: integer) -> Error {
    let mutable err: Error = nil
    _ = err
    let mutable keyp: &byte = nil
    {
        (keyp, err) = byte_ptr_from_string(key)
        if err != nil {
            return err
        }
    }
    return fsconfig(fd, cmd, keyp, value, aux)
}

// FsconfigSetFlag is equivalent to fsconfig(2) called
// with cmd == FSCONFIG_SET_FLAG.
//
// fd is the filesystem context to act upon.
// key the parameter key to set.
export function fsconfig_set_flag(fd: integer, key: string) -> Error {
    return fsconfig_common(fd, FSCONFIG_SET_FLAG, key, nil, 0)
}

// FsconfigSetString is equivalent to fsconfig(2) called
// with cmd == FSCONFIG_SET_STRING.
//
// fd is the filesystem context to act upon.
// key the parameter key to set.
// value is the parameter value to set.
export function fsconfig_set_string(fd: integer, key: string, value: string) -> Error {
    let mutable err: Error = nil
    _ = err
    let mutable valuep: &byte = nil
    {
        (valuep, err) = byte_ptr_from_string(value)
        if err != nil {
            return err
        }
    }
    return fsconfig_common(fd, FSCONFIG_SET_STRING, key, valuep, 0)
}

// FsconfigSetBinary is equivalent to fsconfig(2) called
// with cmd == FSCONFIG_SET_BINARY.
//
// fd is the filesystem context to act upon.
// key the parameter key to set.
// value is the parameter value to set.
export function fsconfig_set_binary(fd: integer, key: string, value: [byte]) -> Error {
    if value.length() == 0 {
        return EINVAL
    }
    return fsconfig_common(fd, FSCONFIG_SET_BINARY, key, &value[0], value.length())
}

// FsconfigSetPath is equivalent to fsconfig(2) called
// with cmd == FSCONFIG_SET_PATH.
//
// fd is the filesystem context to act upon.
// key the parameter key to set.
// path is a non-empty path for specified key.
// atfd is a file descriptor at which to start lookup from or AT_FDCWD.
export function fsconfig_set_path(fd: integer, key: string, path: string, atfd: integer) -> Error {
    let mutable err: Error = nil
    _ = err
    let mutable valuep: &byte = nil
    {
        (valuep, err) = byte_ptr_from_string(path)
        if err != nil {
            return err
        }
    }
    return fsconfig_common(fd, FSCONFIG_SET_PATH, key, valuep, atfd)
}

// FsconfigSetPathEmpty is equivalent to fsconfig(2) called
// with cmd == FSCONFIG_SET_PATH_EMPTY. The same as
// FconfigSetPath but with AT_PATH_EMPTY implied.
export function fsconfig_set_path_empty(fd: integer, key: string, path: string, atfd: integer) -> Error {
    let mutable err: Error = nil
    _ = err
    let mutable valuep: &byte = nil
    {
        (valuep, err) = byte_ptr_from_string(path)
        if err != nil {
            return err
        }
    }
    return fsconfig_common(fd, FSCONFIG_SET_PATH_EMPTY, key, valuep, atfd)
}

// FsconfigSetFd is equivalent to fsconfig(2) called
// with cmd == FSCONFIG_SET_FD.
//
// fd is the filesystem context to act upon.
// key the parameter key to set.
// value is a file descriptor to be assigned to specified key.
export function fsconfig_set_fd(fd: integer, key: string, value: integer) -> Error {
    return fsconfig_common(fd, FSCONFIG_SET_FD, key, nil, value)
}

// FsconfigCreate is equivalent to fsconfig(2) called
// with cmd == FSCONFIG_CMD_CREATE.
//
// fd is the filesystem context to act upon.
export function fsconfig_create(fd: integer) -> Error {
    return fsconfig(fd, FSCONFIG_CMD_CREATE, nil, nil, 0)
}

// FsconfigReconfigure is equivalent to fsconfig(2) called
// with cmd == FSCONFIG_CMD_RECONFIGURE.
//
// fd is the filesystem context to act upon.
export function fsconfig_reconfigure(fd: integer) -> Error {
    return fsconfig(fd, FSCONFIG_CMD_RECONFIGURE, nil, nil, 0)
}

// Getdents reads directory entries from fd into buf.
export function getdents(fd: integer, buf: [byte]) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    if buf.length() > 0 {
        {
            let off = ((-(((&buf[0]) as unsafe::Pointer) as uintptr) & 7) as integer)
            if (off > 0) and (off < buf.length()) {
                (n, err) = getdents_1(fd, buf[off..])
                if n > 0 {
                    buf.copy_from(buf[off..<off + n])
                }
                return (n, err)
            }
        }
    }
    return getdents_1(fd, buf)
}

export function getpgrp() -> integer {
    let mutable pid: integer = 0
    _ = pid
    (pid, _) = getpgid(0)
    return pid
}

export function getrandom_1(buf: [byte], flags: integer) -> (integer, Error) {
    let (vdso_ret, supported) = vgetrandom(buf, (flags as uint32))
    if supported {
        if vdso_ret < 0 {
            return (0, errno_err(((-vdso_ret) as syscall_pkg::Errno)))
        }
        return (vdso_ret, nil)
    }
    let mutable p: &byte = nil
    if buf.length() > 0 {
        p = &buf[0]
    }
    let (r, _, e) = syscall(SYS_GETRANDOM, ((p as unsafe::Pointer) as uintptr), (buf.length() as uintptr), (flags as uintptr))
    if e != 0 {
        return (0, errno_err(e))
    }
    return ((r as integer), nil)
}

//x:linkname syscall_prlimit syscall.prlimit
extern function syscall_prlimit(pid: integer, resource: integer, newlimit: &syscall_pkg::Rlimit, old: &syscall_pkg::Rlimit) -> Error

export function prlimit_1(pid: integer, resource: integer, newlimit: &Rlimit, old: &Rlimit) -> Error {
    return syscall_prlimit(pid, resource, (newlimit as (&syscall_pkg::Rlimit)), (old as (&syscall_pkg::Rlimit)))
}

// PrctlRetInt performs a prctl operation specified by option and further
// optional arguments arg2 through arg5 depending on option. It returns a
// non-negative integer that is returned by the prctl syscall.
export function prctl_ret_int(option: integer, arg2: uintptr, arg3: uintptr, arg4: uintptr, arg5: uintptr) -> (integer, Error) {
    let (ret, _, err) = syscall6(SYS_PRCTL, (option as uintptr), (arg2 as uintptr), (arg3 as uintptr), (arg4 as uintptr), (arg5 as uintptr), 0)
    if err != 0 {
        return (0, err)
    }
    return ((ret as integer), nil)
}

export function setuid(uid: integer) -> Error {
    return syscall_pkg::setuid(uid)
}

export function setgid(gid: integer) -> Error {
    return syscall_pkg::setgid(gid)
}

export function setreuid(ruid: integer, euid: integer) -> Error {
    return syscall_pkg::setreuid(ruid, euid)
}

export function setregid(rgid: integer, egid: integer) -> Error {
    return syscall_pkg::setregid(rgid, egid)
}

export function setresuid(ruid: integer, euid: integer, suid: integer) -> Error {
    return syscall_pkg::setresuid(ruid, euid, suid)
}

export function setresgid(rgid: integer, egid: integer, sgid: integer) -> Error {
    return syscall_pkg::setresgid(rgid, egid, sgid)
}

// SetfsgidRetGid sets fsgid for current thread and returns previous fsgid set.
// setfsgid(2) will return a non-nil error only if its caller lacks CAP_SETUID capability.
// If the call fails due to other reasons, current fsgid will be returned.
export function setfsgid_ret_gid(gid: integer) -> (integer, Error) {
    return setfsgid_1(gid)
}

// SetfsuidRetUid sets fsuid for current thread and returns previous fsuid set.
// setfsgid(2) will return a non-nil error only if its caller lacks CAP_SETUID capability
// If the call fails due to other reasons, current fsuid will be returned.
export function setfsuid_ret_uid(uid: integer) -> (integer, Error) {
    return setfsuid_1(uid)
}

export function setfsgid(gid: integer) -> Error {
    let (_, err) = setfsgid_1(gid)
    return err
}

export function setfsuid(uid: integer) -> Error {
    let (_, err) = setfsuid_1(uid)
    return err
}

export function signalfd(fd: integer, sigmask: &Sigset_t, flags: integer) -> (integer, Error) {
    return signalfd_1(fd, sigmask, C_NSIG / 8, flags)
}

// offs2lohi splits offs into its low and high order bits.
function offs2lohi(offs: int64) -> (uintptr, uintptr) {
    const LONG_BITS = SIZEOF_LONG * 8
    return ((offs as uintptr), (((offs as uint64) >> (LONG_BITS - 1) >> 1) as uintptr))
}

function preadv_1(fd: integer, iovecs: [Iovec], offset: int64) -> (integer, Error) {
    let (lo, hi) = offs2lohi(offset)
    return preadv_syscall(fd, iovecs, lo, hi)
}

export function preadv2(fd: integer, iovs: [[byte]], offset: int64, flags: integer) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    let mutable iovecs = ([Iovec])::with_capacity(MIN_IOVEC)
    iovecs = append_bytes(iovecs, iovs)
    let (lo, hi) = offs2lohi(offset)
    (n, err) = preadv2_syscall(fd, iovecs, lo, hi, flags)
    readv_race_detect(iovecs, n, err)
    return (n, err)
}

function pwritev_1(fd: integer, iovecs: [Iovec], offset: int64) -> (integer, Error) {
    let (lo, hi) = offs2lohi(offset)
    return pwritev_syscall(fd, iovecs, lo, hi)
}

export function pwritev2(fd: integer, iovs: [[byte]], offset: int64, flags: integer) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    let mutable iovecs = ([Iovec])::with_capacity(MIN_IOVEC)
    iovecs = append_bytes(iovecs, iovs)
    if RACEENABLED {
        race_release_merge(((&io_sync) as unsafe::Pointer))
    }
    let (lo, hi) = offs2lohi(offset)
    (n, err) = pwritev2_syscall(fd, iovecs, lo, hi, flags)
    writev_race_detect(iovecs, n)
    return (n, err)
}

const MREMAP_FIXED_1 = MREMAP_FIXED
const MREMAP_DONTUNMAP_1 = MREMAP_DONTUNMAP
const MREMAP_MAYMOVE_1 = MREMAP_MAYMOVE

// Vmsplice splices user pages from a slice of Iovecs into a pipe specified by fd,
// using the specified flags.
export function vmsplice(fd: integer, iovs: [Iovec], flags: integer) -> (integer, Error) {
    let mutable p: unsafe::Pointer = nil
    if iovs.length() > 0 {
        p = ((&iovs[0]) as unsafe::Pointer)
    }
    let (n, _, errno) = syscall6(SYS_VMSPLICE, (fd as uintptr), (p as uintptr), (iovs.length() as uintptr), (flags as uintptr), 0, 0)
    if errno != 0 {
        return (0, (errno as syscall_pkg::Errno))
    }
    return ((n as integer), nil)
}

function is_group_member(gid: integer) -> boolean {
    let (groups, err) = getgroups()
    if err != nil {
        return false
    }
    return slices::contains(groups, gid)
}

function is_cap_dac_override_set() -> boolean {
    let hdr = CapUserHeader { version: LINUX_CAPABILITY_VERSION3 }
    let data = ([CapUserData; 2])::zero()
    let err = capget(&hdr, &data[0])
    return (err == nil) and ((data[0].effective & (1 << CAP_DAC_OVERRIDE)) != 0)
}

export function faccessat_2(dirfd_1: integer, path: string, mutable mode: uint32, flags: integer) -> Error {
    if flags == 0 {
        return faccessat_1(dirfd_1, path, mode)
    }
    if runtime::GOOS != "android" {
        {
            let err_1 = faccessat2(dirfd_1, path, mode, flags)
            if (err_1 != ENOSYS) and (err_1 != EPERM) {
                return err_1
            }
        }
    }
    if (flags & ~(AT_SYMLINK_NOFOLLOW | AT_EACCESS)) != 0 {
        return EINVAL
    }
    let st: Stat_t = Stat_t {}
    {
        let err_2 = fstatat(dirfd_1, path, &st, flags & AT_SYMLINK_NOFOLLOW)
        if err_2 != nil {
            return err_2
        }
    }
    mode &= 7
    if mode == 0 {
        return nil
    }
    let mutable uid: integer = 0
    if (flags & AT_EACCESS) != 0 {
        uid = geteuid()
        if (uid != 0) and is_cap_dac_override_set() {
            uid = 0
        }
    } else {
        uid = getuid()
    }
    if uid == 0 {
        if (mode & 1) == 0 {
            return nil
        }
        if (st.mode & 0111) != 0 {
            return nil
        }
        return EACCES
    }
    let mutable fmode: uint32 = 0
    if (uid as uint32) == st.uid {
        fmode = (st.mode >> 6) & 7
    } else {
        let mutable gid: integer = 0
        if (flags & AT_EACCESS) != 0 {
            gid = getegid()
        } else {
            gid = getgid()
        }
        if ((gid as uint32) == st.gid) or is_group_member((st.gid as integer)) {
            fmode = (st.mode >> 3) & 7
        } else {
            fmode = st.mode & 7
        }
    }
    if (fmode & mode) == mode {
        return nil
    }
    return EACCES
}

// fileHandle is the argument to nameToHandleAt and openByHandleAt. We
// originally tried to generate it via unix/linux/types.go with "type
// fileHandle C.struct_file_handle" but that generated empty structs
// for mips64 and mips64le. Instead, hard code it for now (it's the
// same everywhere else) until the mips64 generator issue is fixed.
struct FileHandle_1 {
    export bytes: uint32 `json:"Bytes" xml:"Bytes,xdefault"`,
    export type: int32 `json:"Type" xml:"Type,xdefault"`,
}

// FileHandle represents the C struct file_handle used by
// name_to_handle_at (see NameToHandleAt) and open_by_handle_at (see
// OpenByHandleAt).
export struct FileHandle {
    private &FileHandle_1,
}

// NewFileHandle constructs a FileHandle.
export function new_file_handle(handle_type: int32, handle: [byte]) -> FileHandle {
    const HDR_SIZE = unsafe::sizeof(FileHandle_1 {})
    let buf = ([byte])::with_length(HDR_SIZE + (handle.length() as uintptr))
    buf[HDR_SIZE..].copy_from(handle)
    let mutable fh = (((&buf[0]) as unsafe::Pointer) as (&FileHandle_1))
    fh.type = handle_type
    fh.bytes = (handle.length() as uint32)
    return FileHandle { FileHandle_1: fh }
}

export function (fh: &FileHandle).size() -> integer {
    return (fh.FileHandle_1.bytes as integer)
}

export function (fh: &FileHandle).type() -> int32 {
    return fh.FileHandle_1.type
}

export function (fh: &FileHandle).bytes() -> [byte] {
    let n = fh.size()
    if n == 0 {
        return nil
    }
    return unsafe::slice((unsafe::add(((&fh.FileHandle_1.type) as unsafe::Pointer), 4) as (&byte)), n)
}

// NameToHandleAt wraps the name_to_handle_at system call; it obtains
// a handle for a path name.
export function name_to_handle_at(dirfd_1: integer, path: string, flags: integer) -> (FileHandle, integer, Error) {
    let mutable err: Error = nil
    _ = err
    let mid: C_int = 0
    let mutable size = ((32 + unsafe::sizeof(FileHandle_1 {})) as uint32)
    let mutable did_resize = false
    loop {
        let buf = ([byte])::with_length(size)
        let mutable fh = (((&buf[0]) as unsafe::Pointer) as (&FileHandle_1))
        fh.bytes = size - (unsafe::sizeof(FileHandle_1 {}) as uint32)
        err = name_to_handle_at_1(dirfd_1, path, fh, &mid, flags)
        if err == EOVERFLOW {
            if did_resize {
                return (FileHandle {}, 0, err)
            }
            did_resize = true
            size = fh.bytes + (unsafe::sizeof(FileHandle_1 {}) as uint32)
            continue
        }
        if err != nil {
            return (FileHandle {}, 0, err)
        }
        return (FileHandle { FileHandle_1: fh }, (mid as integer), nil)
    }
}

// OpenByHandleAt wraps the open_by_handle_at system call; it opens a
// file via a handle as previously returned by NameToHandleAt.
export function open_by_handle_at(mount_fd: integer, handle: FileHandle, flags: integer) -> (integer, Error) {
    return open_by_handle_at_1(mount_fd, handle.FileHandle_1, flags)
}

// Klogset wraps the sys_syslog system call; it sets console_loglevel to
// the value specified by arg and passes a dummy pointer to bufp.
export function klogset(typ: integer, arg: integer) -> Error {
    let p: unsafe::Pointer = nil
    let (_, _, errno) = syscall(SYS_SYSLOG, (typ as uintptr), (p as uintptr), (arg as uintptr))
    if errno != 0 {
        return errno_err(errno)
    }
    return nil
}

// RemoteIovec is Iovec with the pointer replaced with an integer.
// It is used for ProcessVMReadv and ProcessVMWritev, where the pointer
// refers to a location in a different process' address space, which
// would confuse the Go garbage collector.
export struct RemoteIovec {
    export base: uintptr `json:"Base" xml:"Base,xdefault"`,
    export len: integer `json:"Len" xml:"Len,xdefault"`,
}

// MakeItimerval creates an Itimerval from interval and value durations.
export function make_itimerval(interval: time_pkg::Duration, value: time_pkg::Duration) -> Itimerval {
    return Itimerval { interval: nsec_to_timeval(interval.nanoseconds()), value: nsec_to_timeval(value.nanoseconds()) }
}

// A value which may be passed to the which parameter for Getitimer and
// Setitimer.
export type ItimerWhich = integer

// Possible which values for Getitimer and Setitimer.
export const ITIMER_REAL_1: ItimerWhich = ITIMER_REAL
export const ITIMER_VIRTUAL_1: ItimerWhich = ITIMER_VIRTUAL
export const ITIMER_PROF_1: ItimerWhich = ITIMER_PROF

// Getitimer wraps getitimer(2) to return the current value of the timer
// specified by which.
export function getitimer(which: ItimerWhich) -> (Itimerval, Error) {
    let it: Itimerval = Itimerval {}
    {
        let err = getitimer_1((which as integer), &it)
        if err != nil {
            return (Itimerval {}, err)
        }
    }
    return (it, nil)
}

// Setitimer wraps setitimer(2) to arm or disarm the timer specified by which.
// It returns the previous value of the timer.
//
// If the Itimerval argument is the zero value, the timer will be disarmed.
export function setitimer(which: ItimerWhich, it: Itimerval) -> (Itimerval, Error) {
    let prev: Itimerval = Itimerval {}
    {
        let err = setitimer_1((which as integer), &it, &prev)
        if err != nil {
            return (Itimerval {}, err)
        }
    }
    return (prev, nil)
}

export function pthread_sigmask(how: integer, set: &Sigset_t, oldset: &Sigset_t) -> Error {
    if oldset != nil {
        *oldset = Sigset_t {}
    }
    return rt_sigprocmask(how, set, oldset, C_NSIG / 8)
}

export function getresuid() -> (integer, integer, integer) {
    let r: C_int = 0
    let e: C_int = 0
    let s: C_int = 0
    getresuid_1(&r, &e, &s)
    return ((r as integer), (e as integer), (s as integer))
}

export function getresgid() -> (integer, integer, integer) {
    let r: C_int = 0
    let e: C_int = 0
    let s: C_int = 0
    getresgid_1(&r, &e, &s)
    return ((r as integer), (e as integer), (s as integer))
}

// Pselect is a wrapper around the Linux pselect6 system call.
// This version does not modify the timeout argument.
export function pselect(nfd: integer, r: &FdSet, w: &FdSet, e: &FdSet, timeout: &Timespec, sigmask: &Sigset_t) -> (integer, Error) {
    let mutable mutable_timeout: &Timespec = nil
    if timeout != nil {
        mutable_timeout = &Timespec {}
        *mutable_timeout = *timeout
    }
    let mutable kernel_mask: &Sigset_argpack = nil
    if sigmask != nil {
        let word_bits = 32 << (~(0 as uintptr) >> 63)
        let sigset_words = (((C_NSIG - 1) + word_bits) - 1) / (word_bits)
        let sigset_bytes = ((sigset_words * (word_bits / 8)) as uintptr)
        kernel_mask = &Sigset_argpack { ss: sigmask, ss_len: sigset_bytes }
    }
    return pselect6(nfd, r, w, e, mutable_timeout, kernel_mask)
}

// SchedSetAttr is a wrapper for sched_setattr(2) syscall.
// https://man7.org/linux/man-pages/man2/sched_setattr.2.html
export function sched_set_attr(pid: integer, mutable attr: &SchedAttr, flags: uint) -> Error {
    if attr == nil {
        return EINVAL
    }
    attr.size = SIZEOF_SCHED_ATTR
    return sched_setattr(pid, attr, flags)
}

// SchedGetAttr is a wrapper for sched_getattr(2) syscall.
// https://man7.org/linux/man-pages/man2/sched_getattr.2.html
export function sched_get_attr(pid: integer, flags: uint) -> (&SchedAttr, Error) {
    let attr = &SchedAttr {}
    {
        let err = sched_getattr(pid, attr, SIZEOF_SCHED_ATTR, flags)
        if err != nil {
            return (nil, err)
        }
    }
    return (attr, nil)
}

export function set_mem_policy(mode: integer, mask: &CPUSet) -> Error {
    return set_mem_policy_1(mode, (mask as unsafe::Pointer), CPU_SETSIZE + 1)
}

export function set_mem_policy_dynamic(mode: integer, mask: CPUSetDynamic) -> Error {
    return set_mem_policy_1(mode, mask.pointer(), ((mask.length() as uintptr) * NCPUBITS) + 1)
}
