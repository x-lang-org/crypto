// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build zos

module unix

import sync as sync_pkg

// NO_BRANCH_DEST indicates the instruction is not a branch or cannot branch
export const NO_BRANCH_DEST = 0xFFFFFFFF
// SVC_144 is the breakpoint instruction (SVC 144 = 0x0A90)
export const SVC144 = 0x0A90
// Maximum number of temporary breakpoints (one for next PC, one for branch dest)
export const MAX_TEMP_BREAKPOINTS = 2
// S/390 branch instruction opcodes
// RR format (Register-Register)
const OP_BCR = 0x07
const OP_BALR = 0x05
const OP_BASR = 0x0D
const OP_BASSM = 0x0C
const OP_BSM = 0x0B
const OP_BCTR = 0x06
// RX format (Register-Index-Storage)
const OP_BC = 0x47
const OP_BAL = 0x45
const OP_BCT = 0x46
const OP_BAS = 0x4D
// RS format (Register-Storage)
const OP_BXH = 0x86
const OP_BXLE = 0x87
// Extended branch opcodes
const OP_BA7 = 0xA7
const OP_BC0 = 0xC0
const OP_BEC = 0xEC

// tempBreakpoint represents a temporary breakpoint for single-stepping
struct TempBreakpoint {
    address: uint64,
    original_insn: [byte; 8],
    active: boolean,
}

// singleStepState manages temporary breakpoints for a process
struct SingleStepState {
    mu: sync_pkg::Mutex,
    breakpoints: [TempBreakpoint; MAX_TEMP_BREAKPOINTS],
}

// Global map of process states (pid -> state)
let mutable process_states = ({integer: &SingleStepState})::new()
let mutable process_states_mu: sync_pkg::Mutex

// getProcessState returns or creates the single-step state for a process
function get_process_state(pid: integer) -> &SingleStepState {
    process_states_mu.lock()
    defer process_states_mu.unlock()
    let (mutable state, exists) = process_states[pid]
    if not exists {
        state = &SingleStepState {}
        process_states[pid] = state
    }
    return state
}

// cleanupProcessState removes the state for a process (call on detach)
function cleanup_process_state(pid: integer) {
    process_states_mu.lock()
    defer process_states_mu.unlock()
    process_states.remove(pid)
}

// GetInstructionLength returns the length of an S/390 instruction in bytes.
export function get_instruction_length(first_byte: byte) -> integer {
    when (first_byte >> 6) & 0x03 is {
        0x00 => {
            return 2
        }
        0x01 | 0x02 => {
            return 4
        }
        0x03 => {
            return 6
        }
        _ => {
            return 2
        }
    }
}

// GetNextInstructionAddr returns the address of the next sequential instruction.
export function get_next_instruction_addr(pc: uint64, instruction: [byte]) -> uint64 {
    if instruction.length() < 1 {
        return pc + 2
    }
    let insn_len = get_instruction_length(instruction[0])
    return pc + (insn_len as uint64)
}

// CalculateBranchDest calculates the destination address for branch instructions.
export function calculate_branch_dest(pid: integer, pc: uint64, instruction: [byte]) -> uint64 {
    if instruction.length() < 6 {
        return NO_BRANCH_DEST
    }
    let inst0_15 = ((instruction[0] as uint16) << 8) | (instruction[1] as uint16)
    let inst16_31 = ((instruction[2] as uint16) << 8) | (instruction[3] as uint16)
    let inst32_47 = ((instruction[4] as uint16) << 8) | (instruction[5] as uint16)
    let opcode = instruction[0]
    let mutable dest: uint64 = NO_BRANCH_DEST
    if (opcode == OP_BCR) or (opcode == OP_BALR) or (opcode == OP_BASR) or (opcode == OP_BASSM) or (opcode == OP_BSM) or (opcode == OP_BCTR) {
        let r2 = ((inst0_15 & 0x0F) as integer)
        if opcode == OP_BCR {
            let mask = (((inst0_15 >> 4) & 0x0F) as integer)
            if (mask == 0) or (r2 == 0) {
                return NO_BRANCH_DEST
            }
        } else {
            if r2 == 0 {
                return NO_BRANCH_DEST
            }
        }
        let regs: PtraceRegs = PtraceRegs {}
        {
            let err = ptrace_get_regs(pid, &regs)
            if err == nil {
                if (r2 >= 0) and (r2 < 16) {
                    let reg_val = regs.gprs[r2]
                    dest = reg_val
                }
            }
        }
    } else if (opcode == OP_BC) or (opcode == OP_BAL) or (opcode == OP_BCT) or (opcode == OP_BAS) {
        if opcode == OP_BC {
            let mask_1 = (((inst0_15 >> 4) & 0x0F) as integer)
            if mask_1 == 0 {
                return NO_BRANCH_DEST
            }
        }
        let index = ((inst0_15 & 0x0F) as integer)
        let base = (((inst16_31 >> 12) & 0x0F) as integer)
        let displacement = ((inst16_31 & 0x0FFF) as uint32)
        let mutable base_val: uint64 = 0
        let mutable index_val: uint64 = 0
        let regs_1: PtraceRegs = PtraceRegs {}
        {
            let err_1 = ptrace_get_regs(pid, &regs_1)
            if err_1 == nil {
                if (base != 0) and (base < 16) {
                    base_val = regs_1.gprs[base]
                }
                if (index != 0) and (index < 16) {
                    index_val = regs_1.gprs[index]
                }
            }
        }
        if (base == 0) and (index == 0) {
            dest = pc + (displacement as uint64)
        } else {
            dest = base_val + index_val + (displacement as uint64)
        }
    } else if (opcode == OP_BXH) or (opcode == OP_BXLE) {
        let base_1 = (((inst16_31 >> 12) & 0x0F) as integer)
        let displacement_1 = ((inst16_31 & 0x0FFF) as uint32)
        let mutable base_val_1: uint64 = 0
        let regs_2: PtraceRegs = PtraceRegs {}
        {
            let err_2 = ptrace_get_regs(pid, &regs_2)
            if err_2 == nil {
                if (base_1 != 0) and (base_1 < 16) {
                    base_val_1 = regs_2.gprs[base_1]
                }
            }
        }
        dest = base_val_1 + (displacement_1 as uint64)
    } else if opcode == OP_BA7 {
        let sub_op = ((inst0_15 & 0x0F) as integer)
        if (sub_op < 4) or (sub_op > 7) {
            return NO_BRANCH_DEST
        }
        if sub_op == 0x04 {
            let mask_2 = (((inst0_15 >> 4) & 0x0F) as integer)
            if mask_2 == 0 {
                return NO_BRANCH_DEST
            }
        }
        let rel_displ = (inst16_31 as int16)
        dest = (((pc as int64) + ((rel_displ as int64) * 2)) as uint64)
    } else if opcode == OP_BC0 {
        let sub_op_1 = ((inst0_15 & 0x0F) as integer)
        if (sub_op_1 == 0x04) or (sub_op_1 == 0x05) {
            if sub_op_1 == 0x04 {
                let mask_3 = (((inst0_15 >> 4) & 0x0F) as integer)
                if mask_3 == 0 {
                    return NO_BRANCH_DEST
                }
            }
            let inst16_47 = ((inst16_31 as uint32) << 16) | (inst32_47 as uint32)
            let rel_displ4 = (inst16_47 as int32)
            dest = (((pc as int64) + ((rel_displ4 as int64) * 2)) as uint64)
        }
    } else if opcode == OP_BEC {
        let sub_op_2 = instruction[4]
        let is_compare_branch = ((sub_op_2 >= 0x64) and (sub_op_2 <= 0x67)) or ((sub_op_2 >= 0x76) and (sub_op_2 <= 0x77)) or ((sub_op_2 >= 0x7C) and (sub_op_2 <= 0x7F))
        if is_compare_branch {
            let ri4 = (inst16_31 as int16)
            dest = (((pc as int64) + ((ri4 as int64) * 2)) as uint64)
        }
    }
    if dest < 0x2000 {
        return NO_BRANCH_DEST
    }
    return dest
}

// setTempBreakpoint sets a temporary breakpoint at the specified address
function (mutable s: &SingleStepState).set_temp_breakpoint(pid: integer, addr: uint64) -> Error {
    s.mu.lock()
    defer s.mu.unlock()
    let mutable slot = -1
    {
        let mutable i = 0
        while i < MAX_TEMP_BREAKPOINTS {
            if not s.breakpoints[i].active {
                slot = i
                break
            }
            i += 1
        }
    }
    if slot == -1 {
        return ENOMEM
    }
    let (_, mutable err) = ptrace_peek_text(pid, (addr as uintptr), s.breakpoints[slot].original_insn[..])
    if err != nil {
        return err
    }
    let svc144 = ([byte]) { 0x0A, 0x90 }
    (_, err) = ptrace_poke_text(pid, (addr as uintptr), svc144)
    if err != nil {
        return err
    }
    s.breakpoints[slot].address = addr
    s.breakpoints[slot].active = true
    return nil
}

// removeTempBreakpoints removes all active temporary breakpoints
function (mutable s: &SingleStepState).remove_temp_breakpoints(pid: integer) -> Error {
    s.mu.lock()
    defer s.mu.unlock()
    let mutable last_err: Error = nil
    {
        let mutable i = 0
        while i < MAX_TEMP_BREAKPOINTS {
            if not s.breakpoints[i].active {
                i += 1
                continue
            }
            let (_, err) = ptrace_poke_text(pid, (s.breakpoints[i].address as uintptr), s.breakpoints[i].original_insn[..<2])
            if err != nil {
                last_err = err
            }
            s.breakpoints[i].active = false
            i += 1
        }
    }
    return last_err
}

// isTempBreakpoint checks if an address is a temporary breakpoint
function (s: &SingleStepState).is_temp_breakpoint(addr: uint64) -> boolean {
    s.mu.lock()
    defer s.mu.unlock()
    {
        let mutable i = 0
        while i < MAX_TEMP_BREAKPOINTS {
            if s.breakpoints[i].active and (s.breakpoints[i].address == addr) {
                return true
            }
            i += 1
        }
    }
    return false
}

// PtraceSingleStep executes a single instruction using temporary breakpoints.
//
// This function:
// 1. Reads the current instruction at PSW
// 2. Calculates the next instruction address (sequential)
// 3. If branch instruction, calculates branch destination
// 4. Sets temporary breakpoints at both addresses
// 5. Continues execution until breakpoint hit
// 6. Restores original instructions and adjusts PSW
//
// Returns nil on success, error on failure.
export function ptrace_single_step(pid: integer) -> Error {
    let state = get_process_state(pid)
    let regs: PtraceRegs = PtraceRegs {}
    {
        let err = ptrace_get_regs(pid, &regs)
        if err != nil {
            return err
        }
    }
    let pc = regs.psw.addr
    let insn = ([byte])::with_length(8)
    {
        let (_, err_1) = ptrace_peek_text(pid, (pc as uintptr), insn)
        if err_1 != nil {
            return err_1
        }
    }
    let next_pc = get_next_instruction_addr(pc, insn)
    let branch_dest = calculate_branch_dest(pid, pc, insn)
    {
        let err_2 = state.set_temp_breakpoint(pid, next_pc)
        if err_2 != nil {
            return err_2
        }
    }
    if (branch_dest != NO_BRANCH_DEST) and (branch_dest != next_pc) {
        {
            let err_3 = state.set_temp_breakpoint(pid, branch_dest)
            if err_3 != nil {
                state.remove_temp_breakpoints(pid)
                return err_3
            }
        }
    }
    {
        let err_4 = ptrace_cont(pid, 0)
        if err_4 != nil {
            state.remove_temp_breakpoints(pid)
            return err_4
        }
    }
    let status: WaitStatus = 0
    loop {
        let (_, err_5) = wait4_2(pid, &status, 0, nil)
        if err_5 == EINTR {
            continue
        }
        if err_5 != nil {
            state.remove_temp_breakpoints(pid)
            return err_5
        }
        break
    }
    if not status.stopped() {
        state.remove_temp_breakpoints(pid)
        return ECHILD
    }
    {
        let err_6 = ptrace_get_regs(pid, &regs)
        if err_6 != nil {
            state.remove_temp_breakpoints(pid)
            return err_6
        }
    }
    {
        let err_7 = state.remove_temp_breakpoints(pid)
        if err_7 != nil {
            return err_7
        }
    }
    let hit_addr = regs.psw.addr
    if state.is_temp_breakpoint(hit_addr - 2) {
        {
            let err_8 = ptrace_write_psw(pid, ((hit_addr - 2) as uint32))
            if err_8 != nil {
                return err_8
            }
        }
    }
    return nil
}

// PtraceDetachWithCleanup detaches from a process and cleans up single-step state.
// Use this instead of PtraceDetach when using PtraceSingleStep.
export function ptrace_detach_with_cleanup(pid: integer) -> Error {
    let state = get_process_state(pid)
    state.remove_temp_breakpoints(pid)
    cleanup_process_state(pid)
    return ptrace_detach(pid)
}
