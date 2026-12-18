// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import encoding.binary
import io
import math.bits
import testing
import time
import unsafe

export function test_min_payload_size(t: &testing::T) {
    let big_payload: int64 = 1 << 32
    let tests = ([struct { name: string, max_payload: uint32, data_len: integer, want: uint32, is64_bit: boolean }]) { struct { name: string, max_payload: uint32, data_len: integer, want: uint32, is64_bit: boolean } { name: "Normal Case - Data fits in payload", max_payload: 32768, data_len: 1000, want: 1000 }, struct { name: string, max_payload: uint32, data_len: integer, want: uint32, is64_bit: boolean } { name: "Normal Case - Data larger than payload", max_payload: 32768, data_len: 50000, want: 32768 }, struct { name: string, max_payload: uint32, data_len: integer, want: uint32, is64_bit: boolean } { name: "Boundary Case - Data zero", max_payload: 32768, data_len: 0, want: 0 }, struct { name: string, max_payload: uint32, data_len: integer, want: uint32, is64_bit: boolean } { name: "Overflow Case - Data is exactly 4GB (1<<32)", max_payload: 32768, data_len: (big_payload as integer), want: 32768, is64_bit: true }, struct { name: string, max_payload: uint32, data_len: integer, want: uint32, is64_bit: boolean } { name: "Overflow Case - Data is 4GB + small amount", max_payload: 32768, data_len: ((big_payload + 100) as integer), want: 32768, is64_bit: true } }
    let is64_bit = bits::UINT_SIZE == 64
    for tt in tests {
        t.run(tt.name, function(t_1: &testing::T) {
            if tt.is64_bit and not is64_bit {
                t_1.skip("Skipping test requiring 64-bit int")
            }
            let got = min_payload_size(tt.max_payload, tt.data_len)
            if got != tt.want {
                t_1.errorf("minPayloadSize(%d, %d) = %d; want %d", tt.max_payload, tt.data_len, got, tt.want)
            }
        })
    }
}

// TestWriteExtendedNoInfiniteLoopOnLargeWrite is an end-to-end regression
// test for the integer-overflow bug in WriteExtended. Before the fix, a
// write whose len(data) was a multiple of 2^32 caused minPayloadSize to
// return 0; WriteExtended then spun forever, reserving 0 bytes per
// iteration and never advancing the data slice.
//
// We exercise the real WriteExtended path with a slice whose declared
// length is exactly 2^32. Allocating 4 GiB is unnecessary: each iteration
// only reads up to maxRemotePayload bytes from the head of the slice, and
// the loop blocks in remoteWin.reserve() once the channel window is
// exhausted — before the slice base advances past the underlying buffer.
//
// With the fix, the loop blocks in reserve(); we detect that via
// waitWriterBlocked(), then close the window to let WriteExtended return.
// With the bug, the loop never blocks and the test times out.
//
//x:nocheckptr
export function test_write_extended_no_infinite_loop_on_large_write(t: &testing::T) {
    if bits::UINT_SIZE < 64 {
        t.skip("test requires 64-bit int to construct a slice with len >= 2^32")
    }
    let (reader, writer, mux) = channel_pair(t)
    defer reader.close()
    defer writer.close()
    defer mux.close()
    let backing = ([byte])::with_length(CHANNEL_WINDOW_SIZE)
    let big_len: int64 = 1 << 32
    let big_slice = unsafe::slice(&backing[0], (big_len as integer))
    let mutable done = Channel<integer>::new(1)
    concurrently { function() {
        let (n, _) = writer.write(big_slice)
        done.send(n)
    }() }
    let blocked = Channel<struct {}>::new()
    concurrently { function() {
        writer.remote_win.wait_writer_blocked()
        close(blocked)
    }() }
    wait race {
        blocked.receive() => {
            writer.remote_win.close_1()
        }
        time::after(2 * time::SECOND).receive() => {
            t.fatal("WriteExtended did not block in reserve within 2s — minPayloadSize likely returned 0 (integer overflow regression)")
        }
    }
    wait race {
        let n_1 = done.receive() => {
            if n_1 == 0 {
                t.fatalf("WriteExtended returned n=0; expected progress")
            }
        }
        time::after(2 * time::SECOND).receive() => {
            t.fatal("WriteExtended did not return after closing the window")
        }
    }
}

export function test_discarded_extended_data_returns_window_credit(t: &testing::T) {
    let (client, _, server_chans) = forwarding_pair(t)
    let (client_ch, reqs, err) = client.open_channel("test", nil)
    if err != nil {
        t.fatalf("OpenChannel: %v", err)
    }
    concurrently { discard_requests(reqs) }
    defer client_ch.close()
    let server_ch = assert_as<&Channel_1>((server_chans.receive()))
    defer server_ch.close()
    const PAYLOAD = 4 * 1024 * 1024
    let mutable done = Channel<Error>::new(1)
    concurrently { function() {
        let buf = ([byte])::with_length(32 * 1024)
        let mutable remaining = PAYLOAD
        while remaining > 0 {
            let n = min(buf.length(), remaining)
            let (nw, err_1) = server_ch.write_extended(buf[..<n], 2)
            if err_1 != nil {
                done.send(err_1)
                return
            }
            remaining -= nw
        }
        done.send(nil)
    }() }
    wait race {
        let err_2 = done.receive() => {
            if err_2 != nil {
                t.fatalf("write of discarded extended data: %v", err_2)
            }
        }
        time::after(10 * time::SECOND).receive() => {
            t.fatal("write of discarded extended data blocked: window credit is not returned")
        }
    }
    let want = ("main stream after extended data" as [byte])
    {
        let (_, err_3) = server_ch.write(want)
        if err_3 != nil {
            t.fatalf("write to main stream: %v", err_3)
        }
    }
    let got = ([byte])::with_length(want.length())
    {
        let (_, err_4) = io::read_full(client_ch, got)
        if err_4 != nil {
            t.fatalf("read from main stream: %v", err_4)
        }
    }
    if (got as string) != (want as string) {
        t.fatalf("read %q from main stream, want %q", got, want)
    }
    let cc = assert_as<&Channel_1>(client_ch)
    cc.window_mu.lock()
    let window = cc.my_window + cc.my_consumed
    cc.window_mu.unlock()
    if window != CHANNEL_WINDOW_SIZE {
        t.errorf("myWindow+myConsumed = %d, want %d", window, CHANNEL_WINDOW_SIZE)
    }
}

export function test_discarded_extended_data_after_close(t: &testing::T) {
    let (client, _, server_chans) = forwarding_pair(t)
    let (client_ch, reqs, err) = client.open_channel("test", nil)
    if err != nil {
        t.fatalf("OpenChannel: %v", err)
    }
    concurrently { discard_requests(reqs) }
    let server_ch = server_chans.receive()
    defer server_ch.close()
    let ch = assert_as<&Channel_1>(client_ch)
    {
        let err_1 = ch.close()
        if err_1 != nil {
            t.fatalf("Close: %v", err_1)
        }
    }
    const PACKET_LEN = 32 * 1024
    let mutable packet = ([byte])::with_length(13 + PACKET_LEN)
    packet[0] = MSG_CHANNEL_EXTENDED_DATA
    binary::big_endian.put_uint32(packet[1..], ch.local_id)
    binary::big_endian.put_uint32(packet[5..], 2)
    binary::big_endian.put_uint32(packet[9..], PACKET_LEN)
    for _ in 0..<5 {
        {
            let err_2 = ch.handle_data(packet)
            if err_2 != nil {
                t.fatalf("handleData after local close: %v", err_2)
            }
        }
    }
}
