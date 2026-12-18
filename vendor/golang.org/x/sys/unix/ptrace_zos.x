// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build zos

module unix

import unsafe

// ptrace is the basic wrapper for BPX4PTR on z/OS.
// Note: z/OS ptrace (BPX4PTR) takes 5 parameters vs 4 on Linux/Darwin.
// The 5th parameter (buffer) is used for operations like PT_READ_BLOCK/PT_WRITE_BLOCK.
//
// data is an integer-valued argument (signal number, register index, byte count,
// or a target-process address). It is not a Go-managed pointer. We must not pass
// it to Bpx4ptr as unsafe.Pointer(data) because the garbage collector would treat
// that integer as a pointer and may crash trying to follow it.
//
// Instead we inline the parms array that Bpx4ptr would construct, placing &data
// at parms[3]. BPX4PTR dereferences parms[3] to obtain the data value, so it
// receives data unchanged while the GC only ever sees a valid stack pointer.
function ptrace(request: integer, pid: integer, addr: uintptr, data: uintptr) -> Error {
    let mutable err: Error = nil
    _ = err
    let req32 = (request as int32)
    let pid32 = (pid as int32)
    let rv: int32 = 0
    let rc: int32 = 0
    let rn: int32 = 0
    let buffer: unsafe::Pointer = nil
    let parms = ([unsafe::Pointer; 8]) { ((&req32) as unsafe::Pointer), ((&pid32) as unsafe::Pointer), ((&addr) as unsafe::Pointer), ((&data) as unsafe::Pointer), ((&buffer) as unsafe::Pointer), ((&rv) as unsafe::Pointer), ((&rc) as unsafe::Pointer), ((&rn) as unsafe::Pointer) }
    bpxcall(parms[..], BPX4_PTR)
    if rv != 0 {
        err = errno_err2((rc as Errno), (rn as uintptr))
    }
    return err
}

// ptracePtr is a variant that accepts unsafe.Pointer for the data parameter.
// addr is a target-process address (a raw integer), not a Go-managed pointer.
// We must not pass it to Bpx4ptr as unsafe.Pointer(addr); instead we inline the
// parms array and place &addr at parms[2], exactly as ptrace() does for data.
function ptrace_ptr(request: integer, pid: integer, addr: uintptr, data: unsafe::Pointer) -> Error {
    let mutable err: Error = nil
    _ = err
    let req32 = (request as int32)
    let pid32 = (pid as int32)
    let rv: int32 = 0
    let rc: int32 = 0
    let rn: int32 = 0
    let buffer: unsafe::Pointer = nil
    let parms = ([unsafe::Pointer; 8]) { ((&req32) as unsafe::Pointer), ((&pid32) as unsafe::Pointer), ((&addr) as unsafe::Pointer), ((&data) as unsafe::Pointer), ((&buffer) as unsafe::Pointer), ((&rv) as unsafe::Pointer), ((&rc) as unsafe::Pointer), ((&rn) as unsafe::Pointer) }
    bpxcall(parms[..], BPX4_PTR)
    if rv != 0 {
        err = errno_err2((rc as Errno), (rn as uintptr))
    }
    return err
}

// ptracePtrWithBuffer is used for operations that require the buffer parameter.
// addr is a target-process address; same &addr treatment as ptracePtr.
function ptrace_ptr_with_buffer(request: integer, pid: integer, addr: uintptr, data: unsafe::Pointer, buffer: unsafe::Pointer) -> Error {
    let mutable err: Error = nil
    _ = err
    let req32 = (request as int32)
    let pid32 = (pid as int32)
    let rv: int32 = 0
    let rc: int32 = 0
    let rn: int32 = 0
    let parms = ([unsafe::Pointer; 8]) { ((&req32) as unsafe::Pointer), ((&pid32) as unsafe::Pointer), ((&addr) as unsafe::Pointer), ((&data) as unsafe::Pointer), ((&buffer) as unsafe::Pointer), ((&rv) as unsafe::Pointer), ((&rc) as unsafe::Pointer), ((&rn) as unsafe::Pointer) }
    bpxcall(parms[..], BPX4_PTR)
    if rv != 0 {
        err = errno_err2((rc as Errno), (rn as uintptr))
    }
    return err
}

export function ptrace_attach(pid: integer) -> Error {
    return ptrace(PT_ATTACH, pid, 0, 0)
}

export function ptrace_detach(pid: integer) -> Error {
    return ptrace(PT_DETACH, pid, 0, 0)
}

export function ptrace_cont(pid: integer, signal: integer) -> Error {
    let mutable err: Error = nil
    _ = err
    loop {
        err = ptrace(PT_CONTINUE, pid, 0, (signal as uintptr))
        if err != EINTR {
            break
        }
    }
    return err
}

export function ptrace_kill(pid: integer) -> Error {
    return ptrace(PT_KILL, pid, 0, 0)
}

// ptracePeek implements the peek operations using PT_READ_BLOCK.
// On z/OS, PT_READ_BLOCK can read arbitrary-length data efficiently.
// Unlike Linux which reads word-by-word, z/OS can read blocks directly.
function ptrace_peek(req: integer, pid: integer, addr: uintptr, out: [byte]) -> (integer, Error) {
    let mutable err: Error = nil
    _ = err
    if out.length() == 0 {
        return (0, nil)
    }
    let buffer = ((&out[0]) as unsafe::Pointer)
    err = ptrace_ptr_with_buffer(req, pid, addr, ((out.length() as uintptr) as unsafe::Pointer), buffer)
    if err != nil {
        return (0, err)
    }
    return (out.length(), nil)
}

// PtracePeekText reads from the traced process's text segment.
export function ptrace_peek_text(pid: integer, addr: uintptr, out: [byte]) -> (integer, Error) {
    return ptrace_peek(PT_READ_BLOCK, pid, addr, out)
}

// PtracePeekData reads from the traced process's data segment.
export function ptrace_peek_data(pid: integer, addr: uintptr, out: [byte]) -> (integer, Error) {
    return ptrace_peek(PT_READ_BLOCK, pid, addr, out)
}

// PtracePeekUser reads from the traced process's user area.
// On z/OS, PT_READ_U reads a 32-bit word from the user area at the specified offset.
// To match Linux behavior, we implement word-by-word reading for arbitrary lengths.
export function ptrace_peek_user(pid: integer, addr: uintptr, mutable out: [byte]) -> (integer, Error) {
    let mutable err: Error = nil
    _ = err
    if out.length() == 0 {
        return (0, nil)
    }
    let mutable n = 0
    while n < out.length() {
        let data: uint32 = 0
        err = ptrace_ptr(PT_READ_U, pid, addr + (n as uintptr), ((&data) as unsafe::Pointer))
        if err != nil {
            return (n, err)
        }
        let remaining = out.length() - n
        if remaining >= 4 {
            out[n] = ((data >> 24) as byte)
            out[n + 1] = ((data >> 16) as byte)
            out[n + 2] = ((data >> 8) as byte)
            out[n + 3] = (data as byte)
            n += 4
        } else {
            {
                let mutable i = 0
                while i < remaining {
                    out[n + i] = ((data >> (24 - (i * 8))) as byte)
                    i += 1
                }
            }
            n += remaining
        }
    }
    return (n, nil)
}

// ptracePoke implements the poke operations using PT_WRITE_BLOCK.
function ptrace_poke(poke_req: integer, peek_req: integer, pid: integer, addr: uintptr, data: [byte]) -> (integer, Error) {
    let mutable err: Error = nil
    _ = err
    if data.length() == 0 {
        return (0, nil)
    }
    let buffer = ((&data[0]) as unsafe::Pointer)
    err = ptrace_ptr_with_buffer(poke_req, pid, addr, ((data.length() as uintptr) as unsafe::Pointer), buffer)
    if err != nil {
        return (0, err)
    }
    return (data.length(), nil)
}

// PtracePokeText writes to the traced process's text segment.
export function ptrace_poke_text(pid: integer, addr: uintptr, data: [byte]) -> (integer, Error) {
    return ptrace_poke(PT_WRITE_BLOCK, PT_READ_BLOCK, pid, addr, data)
}

// PtracePokeData writes to the traced process's data segment.
export function ptrace_poke_data(pid: integer, addr: uintptr, data: [byte]) -> (integer, Error) {
    return ptrace_poke(PT_WRITE_BLOCK, PT_READ_BLOCK, pid, addr, data)
}

// PtracePokeUser writes to the traced process's user area.
// Note: z/OS does not have a direct PT_WRITE_U equivalent.
// This function returns ENOSYS to indicate it's not supported.
// DIFFERENCE FROM LINUX: Linux supports PTRACE_POKEUSR, z/OS does not.
export function ptrace_poke_user(pid: integer, addr: uintptr, data: [byte]) -> (integer, Error) {
    return (0, ENOSYS)
}

// PtraceGetRegs retrieves the general purpose registers from the traced process.
// On z/OS, PT_READ_GPR can read individual registers as 64-bit values when called
// with a register number, or read all registers when called with a buffer.
// This function reads each register individually to ensure full 64-bit values.
// DIFFERENCE FROM LINUX: Linux uses PTRACE_GETREGSET with iovec, z/OS uses PT_READ_GPR.
export function ptrace_get_regs(pid: integer, mutable regsout: &PtraceRegs) -> Error {
    let (rv, rc, rn) = bpx4ptr((PT_REGHSET as int32), (pid as int32), nil, nil, nil)
    _ = rv
    _ = rc
    _ = rn
    const NUM_REQUESTS = 3
    const REQ_SIZE = (unsafe::sizeof(PtraceBlkReqReq {}) as integer)
    const GPR_SIZE = (unsafe::sizeof(PtraceBlkGpr {}) as integer)
    const UAREA_SIZE = (unsafe::sizeof(PtraceBlkUar {}) as integer) + (6 * (unsafe::sizeof(PtraceBlkUarOcw {}) as integer))
    const TOTAL_SIZE = (unsafe::sizeof(PtraceBlkReq {}) as integer) + (NUM_REQUESTS * REQ_SIZE) + (GPR_SIZE * 2) + UAREA_SIZE
    let buf = ([byte])::with_length(TOTAL_SIZE)
    let mutable blk_req = (((&buf[0]) as unsafe::Pointer) as (&PtraceBlkReq))
    blk_req.numreq = NUM_REQUESTS
    let req_offset = (unsafe::sizeof(PtraceBlkReq {}) as integer)
    let mutable reqs = (((&buf[req_offset]) as unsafe::Pointer) as (&[PtraceBlkReqReq; 3]))
    let gpr_offset = req_offset + (NUM_REQUESTS * REQ_SIZE)
    let gpr_block = (((&buf[gpr_offset]) as unsafe::Pointer) as (&PtraceBlkGpr))
    let uarea_offset = gpr_offset + GPR_SIZE
    let mutable uarea_block = (((&buf[uarea_offset]) as unsafe::Pointer) as (&PtraceBlkUar))
    uarea_block.num = 6
    let mutable uarea_ocw = (((&buf[uarea_offset + (unsafe::sizeof(PtraceBlkUar {}) as integer)]) as unsafe::Pointer) as (&[PtraceBlkUarOcw; 6]))
    uarea_ocw[0].ofs = 1025
    uarea_ocw[1].ofs = 1026
    uarea_ocw[2].ofs = 1027
    uarea_ocw[3].ofs = 1028
    uarea_ocw[4].ofs = 1029
    uarea_ocw[5].ofs = 1030
    let gpr_high_offset = uarea_offset + UAREA_SIZE
    let gpr_high_block = (((&buf[gpr_high_offset]) as unsafe::Pointer) as (&PtraceBlkGpr))
    reqs[0].reqtype = PT_READ_GPR
    reqs[0].reqdata = (gpr_offset as uint32)
    reqs[1].reqtype = PT_READ_U
    reqs[1].reqdata = (uarea_offset as uint32)
    reqs[2].reqtype = PT_READ_GPRH
    reqs[2].reqdata = (gpr_high_offset as uint32)
    let (rv_blk, rc_blk, rn_blk) = bpx4ptr((PT_BLOCKREQ as int32), (pid as int32), ((&buf[0]) as unsafe::Pointer), ((TOTAL_SIZE as uintptr) as unsafe::Pointer), nil)
    if rv_blk == -1 {
        return errno_err2((rc_blk as Errno), (rn_blk as uintptr))
    }
    {
        let mutable i = 0
        while i < 16 {
            let low = (gpr_block.gpr[i] as uint64)
            let high = (gpr_high_block.gpr[i] as uint64) << 32
            regsout.gprs[i] = high | low
            i += 1
        }
    }
    let psw_word1 = ((gpr_block.psw[0] as uint32) << 24) | ((gpr_block.psw[1] as uint32) << 16) | ((gpr_block.psw[2] as uint32) << 8) | (gpr_block.psw[3] as uint32)
    let psw_word2 = ((gpr_block.psw[4] as uint32) << 24) | ((gpr_block.psw[5] as uint32) << 16) | ((gpr_block.psw[6] as uint32) << 8) | (gpr_block.psw[7] as uint32)
    const ECMODE31_BIT = (0x0000000000080000 as uint64)
    const AMODE31_BIT = (0x0000000080000000 as uint64)
    const ADDR_MASK31 = (0x000000007FFFFFFF as uint64)
    let amode31 = (psw_word2 as uint64) & AMODE31_BIT
    let addr = (psw_word2 as uint64) & ADDR_MASK31
    let mutable mask = (psw_word1 as uint64) & ~ECMODE31_BIT
    mask = (mask << 32) | amode31
    regsout.psw.mask = mask
    regsout.psw.addr = addr
    return nil
}

// ptraceWritePSW writes only the PSW address register.
// This is a lower-level function used internally for single-stepping.
// Based on ztrace's write_psw function.
function ptrace_write_psw(pid: integer, psw_addr: uint32) -> Error {
    const PTRACE_REG_PSWA = 41
    let (rv, rc, rn) = bpx4ptr((PT_WRITE_GPR as int32), (pid as int32), ((PTRACE_REG_PSWA as uintptr) as unsafe::Pointer), ((psw_addr as uintptr) as unsafe::Pointer), nil)
    if rv == -1 {
        return errno_err2((rc as Errno), (rn as uintptr))
    }
    return nil
}

// PtraceSetRegs sets the general purpose registers in the traced process.
// Uses PT_BLOCKREQ to write GPRs and PSW in a single call, matching dbx implementation.
// DIFFERENCE FROM LINUX: Linux uses PTRACE_SETREGSET with iovec, z/OS uses PT_BLOCKREQ.
// NOTE: The process must be in a stopped state for register writes to succeed.
export function ptrace_set_regs(pid: integer, regs: &PtraceRegs) -> Error {
    let (rv, rc, rn) = bpx4ptr((PT_REGHSET as int32), (pid as int32), nil, nil, nil)
    _ = rv
    _ = rc
    _ = rn
    const NUM_REQUESTS = 2
    const REQ_SIZE = (unsafe::sizeof(PtraceBlkReqReq {}) as integer)
    const GPR_SIZE = (unsafe::sizeof(PtraceBlkGpr {}) as integer)
    const TOTAL_SIZE = (unsafe::sizeof(PtraceBlkReq {}) as integer) + (NUM_REQUESTS * REQ_SIZE) + (GPR_SIZE * 2)
    let buf = ([byte])::with_length(TOTAL_SIZE)
    let mutable blk_req = (((&buf[0]) as unsafe::Pointer) as (&PtraceBlkReq))
    blk_req.numreq = NUM_REQUESTS
    let req_offset = (unsafe::sizeof(PtraceBlkReq {}) as integer)
    let mutable reqs = (((&buf[req_offset]) as unsafe::Pointer) as (&[PtraceBlkReqReq; 2]))
    let gpr_offset = req_offset + (NUM_REQUESTS * REQ_SIZE)
    let mutable gpr_block = (((&buf[gpr_offset]) as unsafe::Pointer) as (&PtraceBlkGpr))
    let gpr_high_offset = gpr_offset + GPR_SIZE
    let mutable gpr_high_block = (((&buf[gpr_high_offset]) as unsafe::Pointer) as (&PtraceBlkGpr))
    gpr_block.writebitflags = 0xFFFF
    gpr_high_block.writebitflags = 0xFFFF
    {
        let mutable i = 0
        while i < 16 {
            gpr_block.gpr[i] = ((regs.gprs[i] & 0xFFFFFFFF) as uint32)
            gpr_high_block.gpr[i] = ((regs.gprs[i] >> 32) as uint32)
            i += 1
        }
    }
    gpr_block.wpsw = 1
    let psw_mask = (regs.psw.mask as uint32)
    let psw_addr = (regs.psw.addr as uint32)
    gpr_block.psw[0] = ((psw_mask >> 24) as byte)
    gpr_block.psw[1] = ((psw_mask >> 16) as byte)
    gpr_block.psw[2] = ((psw_mask >> 8) as byte)
    gpr_block.psw[3] = (psw_mask as byte)
    gpr_block.psw[4] = ((psw_addr >> 24) as byte)
    gpr_block.psw[5] = ((psw_addr >> 16) as byte)
    gpr_block.psw[6] = ((psw_addr >> 8) as byte)
    gpr_block.psw[7] = (psw_addr as byte)
    {
        let mutable i_1 = 0
        while i_1 < 16 {
            gpr_block.pswg[i_1] = 0
            i_1 += 1
        }
    }
    reqs[0].reqtype = PT_WRITE_GPR
    reqs[0].reqdata = (gpr_offset as uint32)
    reqs[1].reqtype = PT_WRITE_GPRH
    reqs[1].reqdata = (gpr_high_offset as uint32)
    let (rv_blk, rc_blk, rn_blk) = bpx4ptr((PT_BLOCKREQ as int32), (pid as int32), ((&buf[0]) as unsafe::Pointer), ((TOTAL_SIZE as uintptr) as unsafe::Pointer), nil)
    if rv_blk == -1 {
        return errno_err2((rc_blk as Errno), (rn_blk as uintptr))
    }
    return nil
}

// PtraceSetOptions sets ptrace options.
// DIFFERENCE FROM LINUX: z/OS doesn't have PTRACE_SETOPTIONS equivalent.
// Returns ENOSYS to indicate this is not supported on z/OS.
export function ptrace_set_options(pid: integer, options: integer) -> Error {
    return ENOSYS
}

// PtraceGetEventMsg retrieves a message about the ptrace event.
// DIFFERENCE FROM LINUX: z/OS doesn't have PTRACE_GETEVENTMSG equivalent.
// Returns ENOSYS to indicate this is not supported on z/OS.
export function ptrace_get_event_msg(pid: integer) -> (uint, Error) {
    return (0, ENOSYS)
}

// PtraceSyscall continues execution and stops at the next syscall entry/exit.
// DIFFERENCE FROM LINUX: z/OS doesn't have PTRACE_SYSCALL equivalent.
// This function falls back to PT_CONTINUE and will NOT stop at syscalls.
//
// To trace syscalls on z/OS, applications must:
// 1. Set breakpoints at BPX syscall entry points (requires knowledge of syscall vector)
// 2. Detect BASR instructions that call into the BPX syscall vector
// 3. Use PT_LDINFO to identify loaded modules and their entry points
export function ptrace_syscall(pid: integer, signal: integer) -> Error {
    return ptrace(PT_CONTINUE, pid, 0, (signal as uintptr))
}

// PtraceInterrupt interrupts the traced process.
// DIFFERENCE FROM LINUX: z/OS doesn't have PTRACE_INTERRUPT equivalent.
// Returns ENOSYS to indicate this is not supported on z/OS.
export function ptrace_interrupt(pid: integer) -> Error {
    return ENOSYS
}

// PtraceSeize attaches to a process without stopping it.
// DIFFERENCE FROM LINUX: z/OS doesn't have PTRACE_SEIZE equivalent.
// Uses PT_ATTACH as a fallback, which will stop the process.
export function ptrace_seize(pid: integer) -> Error {
    return ptrace(PT_ATTACH, pid, 0, 0)
}
