// Copyright 2020 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build zos && s390x

// Hand edited based on ztypes_linux_s390x.go
// TODO: auto-generate.

module unix

export const SIZEOF_PTR = 0x8
export const SIZEOF_SHORT = 0x2
export const SIZEOF_INT = 0x4
export const SIZEOF_LONG = 0x8
export const SIZEOF_LONG_LONG = 0x8
export const PATH_MAX = 0x1000

export const SIZEOF_SOCKADDR_ANY = 128
export const SIZEOF_CMSGHDR = 12
export const SIZEOF_IP_MREQ = 8
export const SIZEOF_I_PV6_MREQ = 20
export const SIZEOF_ICM_PV6_FILTER = 32
export const SIZEOF_I_PV6_MTU_INFO = 32
export const SIZEOF_INET4_PKTINFO = 8
export const SIZEOF_INET6_PKTINFO = 20
export const SIZEOF_LINGER = 8
export const SIZEOF_SOCKADDR_INET4 = 16
export const SIZEOF_SOCKADDR_INET6 = 28
export const SIZEOF_TCP_INFO = 0x68
export const SIZEOF_UCRED = 12

type C_short = int16
type C_int = int32
type C_long = int64
type C_long_long = int64

export struct Timespec {
    export sec: int64 `json:"Sec" xml:"Sec,xdefault"`,
    export nsec: int64 `json:"Nsec" xml:"Nsec,xdefault"`,
}

export struct Timeval {
    export sec: int64 `json:"Sec" xml:"Sec,xdefault"`,
    export usec: int64 `json:"Usec" xml:"Usec,xdefault"`,
}

struct Timeval_zos {
    export sec: int64 `json:"Sec" xml:"Sec,xdefault"`,
    _: [byte; 4],
    export usec: int32 `json:"Usec" xml:"Usec,xdefault"`,
}

export struct Tms {
    export utime: uint32 `json:"Utime" xml:"Utime,xdefault"`,
    export stime: uint32 `json:"Stime" xml:"Stime,xdefault"`,
    export cutime: uint32 `json:"Cutime" xml:"Cutime,xdefault"`,
    export cstime: uint32 `json:"Cstime" xml:"Cstime,xdefault"`,
}

export type Time_t = int64

export struct Utimbuf {
    export actime: int64 `json:"Actime" xml:"Actime,xdefault"`,
    export modtime: int64 `json:"Modtime" xml:"Modtime,xdefault"`,
}

export struct Utsname {
    export sysname: [byte; 16] `json:"Sysname" xml:"Sysname,xdefault"`,
    export nodename: [byte; 32] `json:"Nodename" xml:"Nodename,xdefault"`,
    export release: [byte; 8] `json:"Release" xml:"Release,xdefault"`,
    export version: [byte; 8] `json:"Version" xml:"Version,xdefault"`,
    export machine: [byte; 16] `json:"Machine" xml:"Machine,xdefault"`,
}

export struct Ucred {
    export pid: int32 `json:"Pid" xml:"Pid,xdefault"`,
    export uid: uint32 `json:"Uid" xml:"Uid,xdefault"`,
    export gid: uint32 `json:"Gid" xml:"Gid,xdefault"`,
}

export struct RawSockaddrInet4 {
    export len: uint8 `json:"Len" xml:"Len,xdefault"`,
    export family: uint8 `json:"Family" xml:"Family,xdefault"`,
    export port: uint16 `json:"Port" xml:"Port,xdefault"`,
    export addr: [byte; 4] `json:"Addr" xml:"Addr,xdefault"`,
    export zero: [uint8; 8] `json:"Zero" xml:"Zero,xdefault"`,
}

export struct RawSockaddrInet6 {
    export len: uint8 `json:"Len" xml:"Len,xdefault"`,
    export family: uint8 `json:"Family" xml:"Family,xdefault"`,
    export port: uint16 `json:"Port" xml:"Port,xdefault"`,
    export flowinfo: uint32 `json:"Flowinfo" xml:"Flowinfo,xdefault"`,
    export addr: [byte; 16] `json:"Addr" xml:"Addr,xdefault"`,
    export scope_id: uint32 `json:"Scope_id" xml:"Scope_id,xdefault"`,
}

export struct RawSockaddrUnix {
    export len: uint8 `json:"Len" xml:"Len,xdefault"`,
    export family: uint8 `json:"Family" xml:"Family,xdefault"`,
    export path: [int8; 108] `json:"Path" xml:"Path,xdefault"`,
}

export struct RawSockaddr {
    export len: uint8 `json:"Len" xml:"Len,xdefault"`,
    export family: uint8 `json:"Family" xml:"Family,xdefault"`,
    export data: [uint8; 14] `json:"Data" xml:"Data,xdefault"`,
}

export struct RawSockaddrAny {
    export addr: RawSockaddr `json:"Addr" xml:"Addr,xdefault"`,
    _: [uint8; 112],
}

type Socklen = uint32

export struct Linger {
    export onoff: int32 `json:"Onoff" xml:"Onoff,xdefault"`,
    export linger: int32 `json:"Linger" xml:"Linger,xdefault"`,
}

export struct Iovec {
    export base: &byte `json:"Base" xml:"Base,xdefault"`,
    export len: uint64 `json:"Len" xml:"Len,xdefault"`,
}

export struct IPMreq {
    export multiaddr: [byte; 4] `json:"Multiaddr" xml:"Multiaddr,xdefault"`,
    export interface: [byte; 4] `json:"Interface" xml:"Interface,xdefault"`,
}

export struct IPv6Mreq {
    export multiaddr: [byte; 16] `json:"Multiaddr" xml:"Multiaddr,xdefault"`,
    export interface: uint32 `json:"Interface" xml:"Interface,xdefault"`,
}

export struct Msghdr {
    export name: &byte `json:"Name" xml:"Name,xdefault"`,
    export iov: &Iovec `json:"Iov" xml:"Iov,xdefault"`,
    export control: &byte `json:"Control" xml:"Control,xdefault"`,
    export flags: int32 `json:"Flags" xml:"Flags,xdefault"`,
    export namelen: int32 `json:"Namelen" xml:"Namelen,xdefault"`,
    export iovlen: int32 `json:"Iovlen" xml:"Iovlen,xdefault"`,
    export controllen: int32 `json:"Controllen" xml:"Controllen,xdefault"`,
}

export struct Cmsghdr {
    export len: int32 `json:"Len" xml:"Len,xdefault"`,
    export level: int32 `json:"Level" xml:"Level,xdefault"`,
    export type: int32 `json:"Type" xml:"Type,xdefault"`,
}

export struct Inet4Pktinfo {
    export addr: [byte; 4] `json:"Addr" xml:"Addr,xdefault"`,
    export ifindex: uint32 `json:"Ifindex" xml:"Ifindex,xdefault"`,
}

export struct Inet6Pktinfo {
    export addr: [byte; 16] `json:"Addr" xml:"Addr,xdefault"`,
    export ifindex: uint32 `json:"Ifindex" xml:"Ifindex,xdefault"`,
}

export struct IPv6MTUInfo {
    export addr: RawSockaddrInet6 `json:"Addr" xml:"Addr,xdefault"`,
    export mtu: uint32 `json:"Mtu" xml:"Mtu,xdefault"`,
}

export struct ICMPv6Filter {
    export data: [uint32; 8] `json:"Data" xml:"Data,xdefault"`,
}

export struct TCPInfo {
    export state: uint8 `json:"State" xml:"State,xdefault"`,
    export ca_state: uint8 `json:"Ca_state" xml:"Ca_state,xdefault"`,
    export retransmits: uint8 `json:"Retransmits" xml:"Retransmits,xdefault"`,
    export probes: uint8 `json:"Probes" xml:"Probes,xdefault"`,
    export backoff: uint8 `json:"Backoff" xml:"Backoff,xdefault"`,
    export options: uint8 `json:"Options" xml:"Options,xdefault"`,
    export rto: uint32 `json:"Rto" xml:"Rto,xdefault"`,
    export ato: uint32 `json:"Ato" xml:"Ato,xdefault"`,
    export snd_mss: uint32 `json:"Snd_mss" xml:"Snd_mss,xdefault"`,
    export rcv_mss: uint32 `json:"Rcv_mss" xml:"Rcv_mss,xdefault"`,
    export unacked: uint32 `json:"Unacked" xml:"Unacked,xdefault"`,
    export sacked: uint32 `json:"Sacked" xml:"Sacked,xdefault"`,
    export lost: uint32 `json:"Lost" xml:"Lost,xdefault"`,
    export retrans: uint32 `json:"Retrans" xml:"Retrans,xdefault"`,
    export fackets: uint32 `json:"Fackets" xml:"Fackets,xdefault"`,
    export last_data_sent: uint32 `json:"Last_data_sent" xml:"Last_data_sent,xdefault"`,
    export last_ack_sent: uint32 `json:"Last_ack_sent" xml:"Last_ack_sent,xdefault"`,
    export last_data_recv: uint32 `json:"Last_data_recv" xml:"Last_data_recv,xdefault"`,
    export last_ack_recv: uint32 `json:"Last_ack_recv" xml:"Last_ack_recv,xdefault"`,
    export pmtu: uint32 `json:"Pmtu" xml:"Pmtu,xdefault"`,
    export rcv_ssthresh: uint32 `json:"Rcv_ssthresh" xml:"Rcv_ssthresh,xdefault"`,
    export rtt: uint32 `json:"Rtt" xml:"Rtt,xdefault"`,
    export rttvar: uint32 `json:"Rttvar" xml:"Rttvar,xdefault"`,
    export snd_ssthresh: uint32 `json:"Snd_ssthresh" xml:"Snd_ssthresh,xdefault"`,
    export snd_cwnd: uint32 `json:"Snd_cwnd" xml:"Snd_cwnd,xdefault"`,
    export advmss: uint32 `json:"Advmss" xml:"Advmss,xdefault"`,
    export reordering: uint32 `json:"Reordering" xml:"Reordering,xdefault"`,
    export rcv_rtt: uint32 `json:"Rcv_rtt" xml:"Rcv_rtt,xdefault"`,
    export rcv_space: uint32 `json:"Rcv_space" xml:"Rcv_space,xdefault"`,
    export total_retrans: uint32 `json:"Total_retrans" xml:"Total_retrans,xdefault"`,
}

export struct PtraceRegs {
    export psw: PtracePsw `json:"Psw" xml:"Psw,xdefault"`,
    export gprs: [uint64; 16] `json:"Gprs" xml:"Gprs,xdefault"`,
    export acrs: [uint32; 16] `json:"Acrs" xml:"Acrs,xdefault"`,
    export orig_gpr2: uint64 `json:"Orig_gpr2" xml:"Orig_gpr2,xdefault"`,
    export fp_regs: PtraceFpregs `json:"Fp_regs" xml:"Fp_regs,xdefault"`,
    export per_info: PtracePer `json:"Per_info" xml:"Per_info,xdefault"`,
    export ieee_instruction_pointer: uint64 `json:"Ieee_instruction_pointer" xml:"Ieee_instruction_pointer,xdefault"`,
}

export struct PtracePsw {
    export mask: uint64 `json:"Mask" xml:"Mask,xdefault"`,
    export addr: uint64 `json:"Addr" xml:"Addr,xdefault"`,
}

export struct PtraceFpregs {
    export fpc: uint32 `json:"Fpc" xml:"Fpc,xdefault"`,
    export fprs: [float; 16] `json:"Fprs" xml:"Fprs,xdefault"`,
}

export struct PtracePer {
    export control_regs: [uint64; 3] `json:"Control_regs" xml:"Control_regs,xdefault"`,
    _: [byte; 8],
    export starting_addr: uint64 `json:"Starting_addr" xml:"Starting_addr,xdefault"`,
    export ending_addr: uint64 `json:"Ending_addr" xml:"Ending_addr,xdefault"`,
    export perc_atmid: uint16 `json:"Perc_atmid" xml:"Perc_atmid,xdefault"`,
    export address: uint64 `json:"Address" xml:"Address,xdefault"`,
    export access_id: uint8 `json:"Access_id" xml:"Access_id,xdefault"`,
    __1: [byte; 7],
}

// PT_BLOCKREQ structures for block ptrace requests
// Layout matches BPXYPTRC HLASM macro (PtBR_GPR + PtBR_GPR_EXT):
//
//	Offset 0-1:    Writebitflags (PtBR_GPR_CntlGPR, 2 bytes)
//	Offset 2-3:    Wpsw (PtBR_GPR_CntlMisc, 2 bytes with WPSW bit flag)
//	Offset 4-15:   Reserved (12 bytes)
//	Offset 16-79:  Gpr (64 bytes, 16 GPRs)
//	Offset 80-143: Ctl (64 bytes, 16 CRs)
//	Offset 144-151: Psw old format (8 bytes, PtBR_GPR_PSW)
//	Offset 152-167: Pswg extended (16 bytes, PtBR_GPR_PSWG for 64-bit)
//	Total: 168 bytes (base 152 + extended 16)
export struct PtraceBlkGpr {
    export writebitflags: uint16 `json:"Writebitflags" xml:"Writebitflags,xdefault"`,
    export wpsw: uint16 `json:"Wpsw" xml:"Wpsw,xdefault"`,
    _: [byte; 12],
    export gpr: [uint32; 16] `json:"Gpr" xml:"Gpr,xdefault"`,
    export ctl: [uint32; 16] `json:"Ctl" xml:"Ctl,xdefault"`,
    export psw: [byte; 8] `json:"Psw" xml:"Psw,xdefault"`,
    export pswg: [byte; 16] `json:"Pswg" xml:"Pswg,xdefault"`,
}

export struct PtraceBlkReqReq {
    export reqtype: int32 `json:"Reqtype" xml:"Reqtype,xdefault"`,
    export reqstat: int32 `json:"Reqstat" xml:"Reqstat,xdefault"`,
    export reqdata: uint32 `json:"Reqdata" xml:"Reqdata,xdefault"`,
    _: [byte; 4],
}

export struct PtraceBlkReq {
    export numreq: int32 `json:"Numreq" xml:"Numreq,xdefault"`,
    _: [byte; 12],
}

// PT_READ_U structures for reading user area (control info)
export struct PtraceBlkUarOcw {
    export ofs: uint32 `json:"Ofs" xml:"Ofs,xdefault"`,
    export ctl: uint32 `json:"Ctl" xml:"Ctl,xdefault"`,
}

export struct PtraceBlkUar {
    export num: uint32 `json:"Num" xml:"Num,xdefault"`,
    _: [byte; 4],
}

type Gid_t = uint32

struct Rusage_zos {
    export utime: Timeval_zos `json:"Utime" xml:"Utime,xdefault"`,
    export stime: Timeval_zos `json:"Stime" xml:"Stime,xdefault"`,
}

export struct Rusage {
    export utime: Timeval `json:"Utime" xml:"Utime,xdefault"`,
    export stime: Timeval `json:"Stime" xml:"Stime,xdefault"`,
    export maxrss: int64 `json:"Maxrss" xml:"Maxrss,xdefault"`,
    export ixrss: int64 `json:"Ixrss" xml:"Ixrss,xdefault"`,
    export idrss: int64 `json:"Idrss" xml:"Idrss,xdefault"`,
    export isrss: int64 `json:"Isrss" xml:"Isrss,xdefault"`,
    export minflt: int64 `json:"Minflt" xml:"Minflt,xdefault"`,
    export majflt: int64 `json:"Majflt" xml:"Majflt,xdefault"`,
    export nswap: int64 `json:"Nswap" xml:"Nswap,xdefault"`,
    export inblock: int64 `json:"Inblock" xml:"Inblock,xdefault"`,
    export oublock: int64 `json:"Oublock" xml:"Oublock,xdefault"`,
    export msgsnd: int64 `json:"Msgsnd" xml:"Msgsnd,xdefault"`,
    export msgrcv: int64 `json:"Msgrcv" xml:"Msgrcv,xdefault"`,
    export nsignals: int64 `json:"Nsignals" xml:"Nsignals,xdefault"`,
    export nvcsw: int64 `json:"Nvcsw" xml:"Nvcsw,xdefault"`,
    export nivcsw: int64 `json:"Nivcsw" xml:"Nivcsw,xdefault"`,
}

export struct Rlimit {
    export cur: uint64 `json:"Cur" xml:"Cur,xdefault"`,
    export max: uint64 `json:"Max" xml:"Max,xdefault"`,
}

// { int, short, short } in poll.h
export struct PollFd {
    export fd: int32 `json:"Fd" xml:"Fd,xdefault"`,
    export events: int16 `json:"Events" xml:"Events,xdefault"`,
    export revents: int16 `json:"Revents" xml:"Revents,xdefault"`,
}

export struct Stat_t {
    export dev: uint64 `json:"Dev" xml:"Dev,xdefault"`,
    export ino: uint64 `json:"Ino" xml:"Ino,xdefault"`,
    export nlink: uint64 `json:"Nlink" xml:"Nlink,xdefault"`,
    export mode: uint32 `json:"Mode" xml:"Mode,xdefault"`,
    export uid: uint32 `json:"Uid" xml:"Uid,xdefault"`,
    export gid: uint32 `json:"Gid" xml:"Gid,xdefault"`,
    _: int32,
    export rdev: uint64 `json:"Rdev" xml:"Rdev,xdefault"`,
    export size: int64 `json:"Size" xml:"Size,xdefault"`,
    export atim: Timespec `json:"Atim" xml:"Atim,xdefault"`,
    export mtim: Timespec `json:"Mtim" xml:"Mtim,xdefault"`,
    export ctim: Timespec `json:"Ctim" xml:"Ctim,xdefault"`,
    export blksize: int64 `json:"Blksize" xml:"Blksize,xdefault"`,
    export blocks: int64 `json:"Blocks" xml:"Blocks,xdefault"`,
    __1: [int64; 3],
}

export struct Stat_LE_t {
    _: [byte; 4],
    export length: uint16 `json:"Length" xml:"Length,xdefault"`,
    export version: uint16 `json:"Version" xml:"Version,xdefault"`,
    export mode: int32 `json:"Mode" xml:"Mode,xdefault"`,
    export ino: uint32 `json:"Ino" xml:"Ino,xdefault"`,
    export dev: uint32 `json:"Dev" xml:"Dev,xdefault"`,
    export nlink: int32 `json:"Nlink" xml:"Nlink,xdefault"`,
    export uid: int32 `json:"Uid" xml:"Uid,xdefault"`,
    export gid: int32 `json:"Gid" xml:"Gid,xdefault"`,
    export size: int64 `json:"Size" xml:"Size,xdefault"`,
    export atim31: [byte; 4] `json:"Atim31" xml:"Atim31,xdefault"`,
    export mtim31: [byte; 4] `json:"Mtim31" xml:"Mtim31,xdefault"`,
    export ctim31: [byte; 4] `json:"Ctim31" xml:"Ctim31,xdefault"`,
    export rdev: uint32 `json:"Rdev" xml:"Rdev,xdefault"`,
    export auditoraudit: uint32 `json:"Auditoraudit" xml:"Auditoraudit,xdefault"`,
    export useraudit: uint32 `json:"Useraudit" xml:"Useraudit,xdefault"`,
    export blksize: int32 `json:"Blksize" xml:"Blksize,xdefault"`,
    export creatim31: [byte; 4] `json:"Creatim31" xml:"Creatim31,xdefault"`,
    export audit_id: [byte; 16] `json:"AuditID" xml:"AuditID,xdefault"`,
    __1: [byte; 4],
    export file_tag: struct { export ccsid: uint16 `json:"Ccsid" xml:"Ccsid,xdefault"`, export txtflag: uint16 `json:"Txtflag" xml:"Txtflag,xdefault"` } `json:"File_tag" xml:"File_tag,xdefault"`,
    export charset_id: [byte; 8] `json:"CharsetID" xml:"CharsetID,xdefault"`,
    export blocks: int64 `json:"Blocks" xml:"Blocks,xdefault"`,
    export genvalue: uint32 `json:"Genvalue" xml:"Genvalue,xdefault"`,
    export reftim31: [byte; 4] `json:"Reftim31" xml:"Reftim31,xdefault"`,
    export fid: [byte; 8] `json:"Fid" xml:"Fid,xdefault"`,
    export filefmt: byte `json:"Filefmt" xml:"Filefmt,xdefault"`,
    export fspflag2: byte `json:"Fspflag2" xml:"Fspflag2,xdefault"`,
    __2: [byte; 2],
    export ctimemsec: int32 `json:"Ctimemsec" xml:"Ctimemsec,xdefault"`,
    export seclabel: [byte; 8] `json:"Seclabel" xml:"Seclabel,xdefault"`,
    __3: [byte; 4],
    __4: [byte; 4],
    export atim: Time_t `json:"Atim" xml:"Atim,xdefault"`,
    export mtim: Time_t `json:"Mtim" xml:"Mtim,xdefault"`,
    export ctim: Time_t `json:"Ctim" xml:"Ctim,xdefault"`,
    export creatim: Time_t `json:"Creatim" xml:"Creatim,xdefault"`,
    export reftim: Time_t `json:"Reftim" xml:"Reftim,xdefault"`,
    __5: [byte; 24],
}

export struct Statvfs_t {
    export id: [byte; 4] `json:"ID" xml:"ID,xdefault"`,
    export len: int32 `json:"Len" xml:"Len,xdefault"`,
    export bsize: uint64 `json:"Bsize" xml:"Bsize,xdefault"`,
    export blocks: uint64 `json:"Blocks" xml:"Blocks,xdefault"`,
    export usedspace: uint64 `json:"Usedspace" xml:"Usedspace,xdefault"`,
    export bavail: uint64 `json:"Bavail" xml:"Bavail,xdefault"`,
    export flag: uint64 `json:"Flag" xml:"Flag,xdefault"`,
    export maxfilesize: int64 `json:"Maxfilesize" xml:"Maxfilesize,xdefault"`,
    _: [byte; 16],
    export frsize: uint64 `json:"Frsize" xml:"Frsize,xdefault"`,
    export bfree: uint64 `json:"Bfree" xml:"Bfree,xdefault"`,
    export files: uint32 `json:"Files" xml:"Files,xdefault"`,
    export ffree: uint32 `json:"Ffree" xml:"Ffree,xdefault"`,
    export favail: uint32 `json:"Favail" xml:"Favail,xdefault"`,
    export namemax31: uint32 `json:"Namemax31" xml:"Namemax31,xdefault"`,
    export invarsec: uint32 `json:"Invarsec" xml:"Invarsec,xdefault"`,
    __1: [byte; 4],
    export fsid: uint64 `json:"Fsid" xml:"Fsid,xdefault"`,
    export namemax: uint64 `json:"Namemax" xml:"Namemax,xdefault"`,
}

export struct Statfs_t {
    export type: uint64 `json:"Type" xml:"Type,xdefault"`,
    export bsize: uint64 `json:"Bsize" xml:"Bsize,xdefault"`,
    export blocks: uint64 `json:"Blocks" xml:"Blocks,xdefault"`,
    export bfree: uint64 `json:"Bfree" xml:"Bfree,xdefault"`,
    export bavail: uint64 `json:"Bavail" xml:"Bavail,xdefault"`,
    export files: uint32 `json:"Files" xml:"Files,xdefault"`,
    export ffree: uint32 `json:"Ffree" xml:"Ffree,xdefault"`,
    export fsid: uint64 `json:"Fsid" xml:"Fsid,xdefault"`,
    export namelen: uint64 `json:"Namelen" xml:"Namelen,xdefault"`,
    export frsize: uint64 `json:"Frsize" xml:"Frsize,xdefault"`,
    export flags: uint64 `json:"Flags" xml:"Flags,xdefault"`,
    _: [uint64; 4],
}

struct DirentLE {
    export reclen: uint16 `json:"Reclen" xml:"Reclen,xdefault"`,
    export namlen: uint16 `json:"Namlen" xml:"Namlen,xdefault"`,
    export ino: uint32 `json:"Ino" xml:"Ino,xdefault"`,
    export extra: uintptr `json:"Extra" xml:"Extra,xdefault"`,
    export name: [byte; 256] `json:"Name" xml:"Name,xdefault"`,
}

export struct Dirent {
    export ino: uint64 `json:"Ino" xml:"Ino,xdefault"`,
    export off: int64 `json:"Off" xml:"Off,xdefault"`,
    export reclen: uint16 `json:"Reclen" xml:"Reclen,xdefault"`,
    export type: uint8 `json:"Type" xml:"Type,xdefault"`,
    export name: [uint8; 256] `json:"Name" xml:"Name,xdefault"`,
    _: [byte; 5],
}

export struct FdSet {
    export bits: [int32; 64] `json:"Bits" xml:"Bits,xdefault"`,
}

// This struct is packed on z/OS so it can't be used directly.
export struct Flock_t {
    export type: int16 `json:"Type" xml:"Type,xdefault"`,
    export whence: int16 `json:"Whence" xml:"Whence,xdefault"`,
    export start: int64 `json:"Start" xml:"Start,xdefault"`,
    export len: int64 `json:"Len" xml:"Len,xdefault"`,
    export pid: int32 `json:"Pid" xml:"Pid,xdefault"`,
}

export struct F_cnvrt {
    export cvtcmd: int32 `json:"Cvtcmd" xml:"Cvtcmd,xdefault"`,
    export pccsid: int16 `json:"Pccsid" xml:"Pccsid,xdefault"`,
    export fccsid: int16 `json:"Fccsid" xml:"Fccsid,xdefault"`,
}

export struct Termios {
    export cflag: uint32 `json:"Cflag" xml:"Cflag,xdefault"`,
    export iflag: uint32 `json:"Iflag" xml:"Iflag,xdefault"`,
    export lflag: uint32 `json:"Lflag" xml:"Lflag,xdefault"`,
    export oflag: uint32 `json:"Oflag" xml:"Oflag,xdefault"`,
    export cc: [uint8; 11] `json:"Cc" xml:"Cc,xdefault"`,
}

export struct Winsize {
    export row: uint16 `json:"Row" xml:"Row,xdefault"`,
    export col: uint16 `json:"Col" xml:"Col,xdefault"`,
    export xpixel: uint16 `json:"Xpixel" xml:"Xpixel,xdefault"`,
    export ypixel: uint16 `json:"Ypixel" xml:"Ypixel,xdefault"`,
}

export struct W_Mnth {
    export hid: [byte; 4] `json:"Hid" xml:"Hid,xdefault"`,
    export size: int32 `json:"Size" xml:"Size,xdefault"`,
    export cur1: int32 `json:"Cur1" xml:"Cur1,xdefault"`,
    export cur2: int32 `json:"Cur2" xml:"Cur2,xdefault"`,
    export devno: uint32 `json:"Devno" xml:"Devno,xdefault"`,
    _: [byte; 4],
}

export struct W_Mntent {
    export fstype: uint32 `json:"Fstype" xml:"Fstype,xdefault"`,
    export mode: uint32 `json:"Mode" xml:"Mode,xdefault"`,
    export dev: uint32 `json:"Dev" xml:"Dev,xdefault"`,
    export parentdev: uint32 `json:"Parentdev" xml:"Parentdev,xdefault"`,
    export rootino: uint32 `json:"Rootino" xml:"Rootino,xdefault"`,
    export status: byte `json:"Status" xml:"Status,xdefault"`,
    export ddname: [byte; 9] `json:"Ddname" xml:"Ddname,xdefault"`,
    export fstname: [byte; 9] `json:"Fstname" xml:"Fstname,xdefault"`,
    export fsname: [byte; 45] `json:"Fsname" xml:"Fsname,xdefault"`,
    export pathlen: uint32 `json:"Pathlen" xml:"Pathlen,xdefault"`,
    export mountpoint: [byte; 1024] `json:"Mountpoint" xml:"Mountpoint,xdefault"`,
    export jobname: [byte; 8] `json:"Jobname" xml:"Jobname,xdefault"`,
    export pid: int32 `json:"PID" xml:"PID,xdefault"`,
    export parmoffset: int32 `json:"Parmoffset" xml:"Parmoffset,xdefault"`,
    export parmlen: int16 `json:"Parmlen" xml:"Parmlen,xdefault"`,
    export owner: [byte; 8] `json:"Owner" xml:"Owner,xdefault"`,
    export quiesceowner: [byte; 8] `json:"Quiesceowner" xml:"Quiesceowner,xdefault"`,
    _: [byte; 38],
}

export struct EpollEvent {
    export events: uint32 `json:"Events" xml:"Events,xdefault"`,
    _: int32,
    export fd: int32 `json:"Fd" xml:"Fd,xdefault"`,
    export pad: int32 `json:"Pad" xml:"Pad,xdefault"`,
}

export struct InotifyEvent {
    export wd: int32 `json:"Wd" xml:"Wd,xdefault"`,
    export mask: uint32 `json:"Mask" xml:"Mask,xdefault"`,
    export cookie: uint32 `json:"Cookie" xml:"Cookie,xdefault"`,
    export len: uint32 `json:"Len" xml:"Len,xdefault"`,
    export name: string `json:"Name" xml:"Name,xdefault"`,
}

export const SIZEOF_INOTIFY_EVENT = 0x10

export struct ConsMsg2 {
    export cm2_format: uint16 `json:"Cm2Format" xml:"Cm2Format,xdefault"`,
    export cm2_r1: uint16 `json:"Cm2R1" xml:"Cm2R1,xdefault"`,
    export cm2_msglength: uint32 `json:"Cm2Msglength" xml:"Cm2Msglength,xdefault"`,
    export cm2_msg: &byte `json:"Cm2Msg" xml:"Cm2Msg,xdefault"`,
    export cm2_r2: [byte; 4] `json:"Cm2R2" xml:"Cm2R2,xdefault"`,
    export cm2_r3: [byte; 4] `json:"Cm2R3" xml:"Cm2R3,xdefault"`,
    export cm2_routcde: &uint32 `json:"Cm2Routcde" xml:"Cm2Routcde,xdefault"`,
    export cm2_descr: &uint32 `json:"Cm2Descr" xml:"Cm2Descr,xdefault"`,
    export cm2_msgflag: uint32 `json:"Cm2Msgflag" xml:"Cm2Msgflag,xdefault"`,
    export cm2_token: uint32 `json:"Cm2Token" xml:"Cm2Token,xdefault"`,
    export cm2_msgid: &uint32 `json:"Cm2Msgid" xml:"Cm2Msgid,xdefault"`,
    export cm2_r4: [byte; 4] `json:"Cm2R4" xml:"Cm2R4,xdefault"`,
    export cm2_dom_token: uint32 `json:"Cm2DomToken" xml:"Cm2DomToken,xdefault"`,
    export cm2_dom_msgid: &uint32 `json:"Cm2DomMsgid" xml:"Cm2DomMsgid,xdefault"`,
    export cm2_mod_cartptr: &byte `json:"Cm2ModCartptr" xml:"Cm2ModCartptr,xdefault"`,
    export cm2_mod_considptr: &byte `json:"Cm2ModConsidptr" xml:"Cm2ModConsidptr,xdefault"`,
    export cm2_msg_cart: [byte; 8] `json:"Cm2MsgCart" xml:"Cm2MsgCart,xdefault"`,
    export cm2_msg_consid: [byte; 4] `json:"Cm2MsgConsid" xml:"Cm2MsgConsid,xdefault"`,
    export cm2_r5: [byte; 12] `json:"Cm2R5" xml:"Cm2R5,xdefault"`,
}

export const CC_MODIFY = 1
export const CC_STOP = 2
export const CONSOLE_FORMAT2 = 2
export const CONSOLE_FORMAT3 = 3
export const CONSOLE_HRDCPY = 0x80000000

export struct OpenHow {
    export flags: uint64 `json:"Flags" xml:"Flags,xdefault"`,
    export mode: uint64 `json:"Mode" xml:"Mode,xdefault"`,
    export resolve: uint64 `json:"Resolve" xml:"Resolve,xdefault"`,
}

export const SIZEOF_OPEN_HOW = 0x18

export const RESOLVE_CACHED = 0x20
export const RESOLVE_BENEATH = 0x8
export const RESOLVE_IN_ROOT = 0x10
export const RESOLVE_NO_MAGICLINKS = 0x2
export const RESOLVE_NO_SYMLINKS = 0x4
export const RESOLVE_NO_XDEV = 0x1

export struct Siginfo {
    export signo: int32 `json:"Signo" xml:"Signo,xdefault"`,
    export errno: int32 `json:"Errno" xml:"Errno,xdefault"`,
    export code: int32 `json:"Code" xml:"Code,xdefault"`,
    export pid: int32 `json:"Pid" xml:"Pid,xdefault"`,
    export uid: uint32 `json:"Uid" xml:"Uid,xdefault"`,
    _: [byte; 44],
}

export struct SysvIpcPerm {
    export uid: uint32 `json:"Uid" xml:"Uid,xdefault"`,
    export gid: uint32 `json:"Gid" xml:"Gid,xdefault"`,
    export cuid: uint32 `json:"Cuid" xml:"Cuid,xdefault"`,
    export cgid: uint32 `json:"Cgid" xml:"Cgid,xdefault"`,
    export mode: int32 `json:"Mode" xml:"Mode,xdefault"`,
}

export struct SysvShmDesc {
    export perm: SysvIpcPerm `json:"Perm" xml:"Perm,xdefault"`,
    _: [byte; 4],
    export lpid: int32 `json:"Lpid" xml:"Lpid,xdefault"`,
    export cpid: int32 `json:"Cpid" xml:"Cpid,xdefault"`,
    export nattch: uint32 `json:"Nattch" xml:"Nattch,xdefault"`,
    __1: [byte; 4],
    __2: [byte; 4],
    __3: [byte; 4],
    __4: int32,
    __5: uint8,
    __6: uint8,
    __7: uint16,
    __8: &byte,
    export segsz: uint64 `json:"Segsz" xml:"Segsz,xdefault"`,
    export atime: Time_t `json:"Atime" xml:"Atime,xdefault"`,
    export dtime: Time_t `json:"Dtime" xml:"Dtime,xdefault"`,
    export ctime: Time_t `json:"Ctime" xml:"Ctime,xdefault"`,
}

export struct SysvShmDesc64 {
    export perm: SysvIpcPerm `json:"Perm" xml:"Perm,xdefault"`,
    _: [byte; 4],
    export lpid: int32 `json:"Lpid" xml:"Lpid,xdefault"`,
    export cpid: int32 `json:"Cpid" xml:"Cpid,xdefault"`,
    export nattch: uint32 `json:"Nattch" xml:"Nattch,xdefault"`,
    __1: [byte; 4],
    __2: [byte; 4],
    __3: [byte; 4],
    __4: int32,
    __5: byte,
    __6: uint8,
    __7: uint16,
    __8: &byte,
    export segsz: uint64 `json:"Segsz" xml:"Segsz,xdefault"`,
    export atime: int64 `json:"Atime" xml:"Atime,xdefault"`,
    export dtime: int64 `json:"Dtime" xml:"Dtime,xdefault"`,
    export ctime: int64 `json:"Ctime" xml:"Ctime,xdefault"`,
}
