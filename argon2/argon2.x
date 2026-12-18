// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package argon2 implements the key derivation function Argon2.
// Argon2 was selected as the winner of the Password Hashing Competition and can
// be used to derive cryptographic keys from passwords.
//
// For a detailed specification of Argon2 see [argon2-specs.pdf].
//
// If you aren't sure which function you need, use Argon2id (IDKey) and
// the parameter recommendations for your scenario.
//
// # Argon2i
//
// Argon2i (implemented by Key) is the side-channel resistant version of Argon2.
// It uses data-independent memory access, which is preferred for password
// hashing and password-based key derivation. Argon2i requires more passes over
// memory than Argon2id to protect from trade-off attacks. The recommended
// parameters (taken from [RFC 9106 Section 7.3]) for non-interactive
// operations are time=3 and to use the maximum available memory.
//
// # Argon2id
//
// Argon2id (implemented by IDKey) is a hybrid version of Argon2 combining
// Argon2i and Argon2d. It uses data-independent memory access for the first
// half of the first iteration over the memory and data-dependent memory access
// for the rest. Argon2id is side-channel resistant and provides better brute-
// force cost savings due to time-memory tradeoffs than Argon2i. [RFC 9106
// Section 4] recommends time=1, memory=2*1024*1024 KiB (2 GiB), and threads=4
// as the first recommended option. If much less memory is available, it
// recommends time=3, memory=64*1024 KiB (64 MiB), and threads=4 as the second
// recommended option.
//
// [argon2-specs.pdf]: https://github.com/P-H-C/phc-winner-argon2/blob/master/argon2-specs.pdf
// [RFC 9106 Section 4]: https://www.rfc-editor.org/rfc/rfc9106.html#section-4
// [RFC 9106 Section 7.3]: https://www.rfc-editor.org/rfc/rfc9106.html#section-7.3

module argon2

import encoding.binary
import sync
import "golang.org/x/crypto/blake2b"

// The Argon2 version implemented by this package.
export const VERSION = 0x13

const ARGON2D = 0
const ARGON2I = 1
const ARGON2ID = 2

// Key derives a key from the password, salt, and cost parameters using Argon2i
// returning a byte slice of length keyLen that can be used as cryptographic
// key. The CPU cost and parallelism degree must be greater than zero.
//
// For example, you can get a derived key for e.g. AES-256 (which needs a
// 32-byte key) by doing:
//
//	key := argon2.Key([]byte("some password"), salt, 3, 32*1024, 4, 32)
//
// The example above uses time=3 and memory=32*1024. Argon2i generally
// requires more passes over memory than Argon2id. If in doubt, prefer IDKey
// and its Argon2id parameter recommendations.
//
// The time parameter specifies the number of passes over the memory and the
// memory parameter specifies the size of the memory in KiB. For example
// memory=32*1024 sets the memory cost to ~32 MB. The number of threads can be
// adjusted to the number of available CPUs. The cost parameters should be
// increased as memory latency and CPU parallelism increases. Remember to get a
// good random salt.
export function key(password: [byte], salt: [byte], time: uint32, memory: uint32, threads: uint8, key_len: uint32) -> [byte] {
    return derive_key(ARGON2I, password, salt, nil, nil, time, memory, threads, key_len)
}

// IDKey derives a key from the password, salt, and cost parameters using
// Argon2id returning a byte slice of length keyLen that can be used as
// cryptographic key. The CPU cost and parallelism degree must be greater than
// zero.
//
// For example, you can get a derived key for e.g. AES-256 (which needs a
// 32-byte key) by doing:
//
//	key := argon2.IDKey([]byte("some password"), salt, 1, 2*1024*1024, 4, 32)
//
// The example above uses the first [RFC 9106 Section 4] recommended option.
// If much less memory is available, the second recommended option is time=3,
// memory=64*1024 KiB (64 MiB), and threads=4.
//
// The time parameter specifies the number of passes over the memory and the
// memory parameter specifies the size of the memory in KiB. For example
// memory=2*1024*1024 sets the memory cost to ~2 GiB. The number of threads can
// be adjusted to the numbers of available CPUs. The cost parameters should be
// increased as memory latency and CPU parallelism increases. Remember to get a
// good random salt.
//
// [RFC 9106 Section 4]: https://www.rfc-editor.org/rfc/rfc9106.html#section-4
export function id_key(password: [byte], salt: [byte], time: uint32, memory: uint32, threads: uint8, key_len: uint32) -> [byte] {
    return derive_key(ARGON2ID, password, salt, nil, nil, time, memory, threads, key_len)
}

function derive_key(mode: integer, password: [byte], salt: [byte], secret: [byte], data: [byte], time: uint32, mutable memory: uint32, threads: uint8, key_len: uint32) -> [byte] {
    if time < 1 {
        panic("argon2: number of rounds too small")
    }
    if threads < 1 {
        panic("argon2: parallelism degree too low")
    }
    let h0 = init_hash(password, salt, secret, data, time, memory, (threads as uint32), key_len, mode)
    memory = (memory / (SYNC_POINTS * (threads as uint32))) * (SYNC_POINTS * (threads as uint32))
    if memory < (2 * SYNC_POINTS * (threads as uint32)) {
        memory = 2 * SYNC_POINTS * (threads as uint32)
    }
    let b = init_blocks(&h0, memory, (threads as uint32))
    process_blocks(b, time, memory, (threads as uint32), mode)
    return extract_key(b, memory, (threads as uint32), key_len)
}

const BLOCK_LENGTH = 128
const SYNC_POINTS = 4

type Block = [uint64; BLOCK_LENGTH]

function init_hash(password: [byte], salt: [byte], key_1: [byte], data: [byte], time: uint32, memory: uint32, threads: uint32, key_len: uint32, mode: integer) -> [byte; blake2b::SIZE + 8] {
    let h0: [byte; blake2b::SIZE + 8] = ([byte; blake2b::SIZE + 8])::zero()
    let params: [byte; 24] = ([byte; 24])::zero()
    let tmp: [byte; 4] = ([byte; 4])::zero()
    let (b2, _) = blake2b::new512(nil)
    binary::little_endian.put_uint32(params[0..<4], threads)
    binary::little_endian.put_uint32(params[4..<8], key_len)
    binary::little_endian.put_uint32(params[8..<12], memory)
    binary::little_endian.put_uint32(params[12..<16], time)
    binary::little_endian.put_uint32(params[16..<20], (VERSION as uint32))
    binary::little_endian.put_uint32(params[20..<24], (mode as uint32))
    b2.write(params[..])
    binary::little_endian.put_uint32(tmp[..], (password.length() as uint32))
    b2.write(tmp[..])
    b2.write(password)
    binary::little_endian.put_uint32(tmp[..], (salt.length() as uint32))
    b2.write(tmp[..])
    b2.write(salt)
    binary::little_endian.put_uint32(tmp[..], (key_1.length() as uint32))
    b2.write(tmp[..])
    b2.write(key_1)
    binary::little_endian.put_uint32(tmp[..], (data.length() as uint32))
    b2.write(tmp[..])
    b2.write(data)
    b2.sum(h0[..<0])
    return h0
}

function init_blocks(h0: &[byte; blake2b::SIZE + 8], memory: uint32, threads: uint32) -> [Block] {
    let block0: [byte; 1024] = ([byte; 1024])::zero()
    let mutable b = ([Block])::with_length(memory)
    {
        let mutable lane = (0 as uint32)
        while lane < threads {
            let j = lane * (memory / threads)
            binary::little_endian.put_uint32(h0[blake2b::SIZE + 4..], lane)
            binary::little_endian.put_uint32(h0[blake2b::SIZE..], 0)
            blake2b_hash(block0[..], h0[..])
            for i in 0..<b[j + 0].length() {
                b[j + 0][i] = binary::little_endian.uint64(block0[i * 8..])
            }
            binary::little_endian.put_uint32(h0[blake2b::SIZE..], 1)
            blake2b_hash(block0[..], h0[..])
            for i_1 in 0..<b[j + 1].length() {
                b[j + 1][i_1] = binary::little_endian.uint64(block0[i_1 * 8..])
            }
            lane += 1
        }
    }
    return b
}

function process_blocks(b: [Block], time: uint32, memory: uint32, threads: uint32, mode: integer) {
    let lanes = memory / threads
    let segments = lanes / SYNC_POINTS
    let process_segment = function(n: uint32, slice: uint32, lane: uint32, wg: &sync::WaitGroup) {
        let addresses: Block = ([uint64; BLOCK_LENGTH])::zero()
        let mutable in: Block = ([uint64; BLOCK_LENGTH])::zero()
        let zero: Block = ([uint64; BLOCK_LENGTH])::zero()
        if (mode == ARGON2I) or ((mode == ARGON2ID) and (n == 0) and (slice < (SYNC_POINTS / 2))) {
            in[0] = (n as uint64)
            in[1] = (lane as uint64)
            in[2] = (slice as uint64)
            in[3] = (memory as uint64)
            in[4] = (time as uint64)
            in[5] = (mode as uint64)
        }
        let mutable index = (0 as uint32)
        if (n == 0) and (slice == 0) {
            index = 2
            if (mode == ARGON2I) or (mode == ARGON2ID) {
                in[6] += 1
                process_block(&addresses, &in, &zero)
                process_block(&addresses, &addresses, &zero)
            }
        }
        let mutable offset = (lane * lanes) + (slice * segments) + index
        let mutable random: uint64 = 0
        while index < segments {
            let mutable prev = offset - 1
            if (index == 0) and (slice == 0) {
                prev += lanes
            }
            if (mode == ARGON2I) or ((mode == ARGON2ID) and (n == 0) and (slice < (SYNC_POINTS / 2))) {
                if (index % BLOCK_LENGTH) == 0 {
                    in[6] += 1
                    process_block(&addresses, &in, &zero)
                    process_block(&addresses, &addresses, &zero)
                }
                random = addresses[index % BLOCK_LENGTH]
            } else {
                random = b[prev][0]
            }
            let new_offset = index_alpha(random, lanes, segments, threads, n, slice, lane, index)
            process_block_xor(&b[offset], &b[prev], &b[new_offset])
            (index, offset) = (index + 1, offset + 1)
        }
        wg.done()
    }
    {
        let mutable n_1 = (0 as uint32)
        while n_1 < time {
            {
                let mutable slice_1 = (0 as uint32)
                while slice_1 < SYNC_POINTS {
                    let wg_1: sync::WaitGroup = sync::WaitGroup {}
                    {
                        let mutable lane_1 = (0 as uint32)
                        while lane_1 < threads {
                            wg_1.add(1)
                            concurrently { process_segment(n_1, slice_1, lane_1, &wg_1) }
                            lane_1 += 1
                        }
                    }
                    wg_1.wait()
                    slice_1 += 1
                }
            }
            n_1 += 1
        }
    }
}

function extract_key(mutable b: [Block], memory: uint32, threads: uint32, key_len: uint32) -> [byte] {
    let lanes = memory / threads
    {
        let mutable lane = (0 as uint32)
        while lane < (threads - 1) {
            for (i, v) in b[((lane * lanes) + lanes) - 1] {
                b[memory - 1][i] ^= v
            }
            lane += 1
        }
    }
    let block: [byte; 1024] = ([byte; 1024])::zero()
    for (i_1, v_1) in b[memory - 1] {
        binary::little_endian.put_uint64(block[i_1 * 8..], v_1)
    }
    let key_1 = ([byte])::with_length(key_len)
    blake2b_hash(key_1, block[..])
    return key_1
}

function index_alpha(rand: uint64, lanes: uint32, segments: uint32, threads: uint32, n: uint32, slice: uint32, lane: uint32, index: uint32) -> uint32 {
    let mutable ref_lane = ((rand >> 32) as uint32) % threads
    if (n == 0) and (slice == 0) {
        ref_lane = lane
    }
    let (mutable m, mutable s) = (3 * segments, ((slice + 1) % SYNC_POINTS) * segments)
    if lane == ref_lane {
        m += index
    }
    if n == 0 {
        (m, s) = (slice * segments, 0)
        if (slice == 0) or (lane == ref_lane) {
            m += index
        }
    }
    if (index == 0) or (lane == ref_lane) {
        m -= 1
    }
    return phi(rand, (m as uint64), (s as uint64), ref_lane, lanes)
}

function phi(rand: uint64, m: uint64, s: uint64, lane: uint32, lanes: uint32) -> uint32 {
    let mutable p = rand & 0xFFFFFFFF
    p = (p * p) >> 32
    p = (p * m) >> 32
    return (lane * lanes) + ((((s + m) - (p + 1)) % (lanes as uint64)) as uint32)
}
