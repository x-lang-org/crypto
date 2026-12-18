// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import encoding.binary
import errors
import fmt
import io
import log
import sync
import sync.atomic

const MIN_PACKET_LENGTH = 9
// channelMaxPacket contains the maximum number of bytes that will be
// sent in a single packet. As per RFC 4253, section 6.1, 32k is also
// the minimum.
const CHANNEL_MAX_PACKET = 1 << 15
// We follow OpenSSH here.
const CHANNEL_WINDOW_SIZE = 64 * CHANNEL_MAX_PACKET

// NewChannel represents an incoming request to a channel. It must either be
// accepted for use by calling Accept, or rejected by calling Reject.
export interface NewChannel {
    function accept() -> (Channel, Channel<&Request>, Error)
    function reject(reason: RejectionReason, message: string) -> Error
    function channel_type() -> string
    function extra_data() -> [byte]
}

// A Channel is an ordered, reliable, flow-controlled, duplex stream
// that is multiplexed over an SSH connection.
export interface Channel {
    function read(data: [byte]) -> (integer, Error)
    function write(data: [byte]) -> (integer, Error)
    function close() -> Error
    function close_write() -> Error
    function send_request(name: string, want_reply: boolean, payload: [byte]) -> (boolean, Error)
    function stderr() -> io::ReadWriter
}

// Request is a request sent outside of the normal stream of
// data. Requests can either be specific to an SSH channel, or they
// can be global.
export struct Request {
    export type: string `json:"Type" xml:"Type,xdefault"`,
    export want_reply: boolean `json:"WantReply" xml:"WantReply,xdefault"`,
    export payload: [byte] `json:"Payload" xml:"Payload,xdefault"`,
    ch: &Channel_1,
    mux: &Mux,
}

// Reply sends a response to a request. It must be called for all requests
// where WantReply is true and is a no-op otherwise. The payload argument is
// ignored for replies to channel-specific requests.
export function (r: &Request).reply(ok: boolean, payload: [byte]) -> Error {
    if not r.want_reply {
        return nil
    }
    if r.ch == nil {
        return r.mux.ack_request(ok, payload)
    }
    return r.ch.ack_request(ok)
}

// RejectionReason is an enumeration used when rejecting channel creation
// requests. See RFC 4254, section 5.1.
export type RejectionReason = uint32

export const PROHIBITED: RejectionReason = 0 + 1
export const CONNECTION_FAILED: RejectionReason = 1 + 1
export const UNKNOWN_CHANNEL_TYPE: RejectionReason = 2 + 1
export const RESOURCE_SHORTAGE: RejectionReason = 3 + 1

// String converts the rejection reason to human readable form.
export function (r: RejectionReason).string() -> string {
    when r is {
        PROHIBITED => {
            return "administratively prohibited"
        }
        CONNECTION_FAILED => {
            return "connect failed"
        }
        UNKNOWN_CHANNEL_TYPE => {
            return "unknown channel type"
        }
        RESOURCE_SHORTAGE => {
            return "resource shortage"
        }
    }
    return fmt::sprintf("unknown reason %d", (r as integer))
}

// minPayloadSize returns min(limit, length) clamped to a uint32. It is used
// to compute the size of the next channel data packet from the remaining
// payload. The comparison is done in int64 because length is an int — on
// 64-bit systems len(data) can exceed 2^32, and a direct uint32(length)
// cast would silently truncate to 0 at every multiple of 2^32, causing
// WriteExtended's loop to spin without making progress.
function min_payload_size(limit: uint32, length: integer) -> uint32 {
    if (length as int64) > (limit as int64) {
        return limit
    }
    return (length as uint32)
}

type ChannelDirection = uint8

const CHANNEL_INBOUND: ChannelDirection = 0
const CHANNEL_OUTBOUND: ChannelDirection = 1

// channel is an implementation of the Channel interface that works
// with the mux class.
struct Channel_1 {
    chan_type: string,
    extra_data_field: [byte],
    local_id: uint32,
    remote_id: uint32,
    max_remote_payload: uint32,
    mux: &Mux,
    decided: boolean,
    established: atomic::Bool,
    direction: ChannelDirection,
    msg: Channel<any>,
    sent_request_mu: sync::Mutex,
    sent_request_pending: atomic::Bool,
    incoming_requests: Channel<&Request>,
    sent_eof: boolean,
    remote_win: Window,
    pending: &Buffer,
    ext_pending: &Buffer,
    window_mu: sync::Mutex,
    my_window: uint32,
    my_consumed: uint32,
    write_mu: sync::Mutex,
    sent_close: boolean,
    packet_pool: {uint32: [byte]},
    close_once: sync::Once,
}

// writePacket sends a packet. If the packet is a channel close, it updates
// sentClose. This method takes the lock c.writeMu.
function (mutable ch: &Channel_1).write_packet(packet: [byte]) -> Error {
    ch.write_mu.lock()
    if ch.sent_close {
        ch.write_mu.unlock()
        return io::eof
    }
    ch.sent_close = (packet[0] == MSG_CHANNEL_CLOSE)
    let err = ch.mux.conn.write_packet(packet)
    ch.write_mu.unlock()
    return err
}

function (ch: &Channel_1).send_message(msg: any) -> Error {
    if DEBUG_MUX {
        log::printf("send(%d): %#v", ch.mux.chan_list.offset, msg)
    }
    let p = marshal(msg)
    binary::big_endian.put_uint32(p[1..], ch.remote_id)
    return ch.write_packet(p)
}

// WriteExtended writes data to a specific extended stream. These streams are
// used, for example, for stderr.
export function (mutable ch: &Channel_1).write_extended(mutable data: [byte], extended_code: uint32) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    if ch.sent_eof {
        return (0, io::eof)
    }
    let mutable op_code = (MSG_CHANNEL_DATA as byte)
    let mutable header_length = (9 as uint32)
    if extended_code > 0 {
        header_length += 4
        op_code = MSG_CHANNEL_EXTENDED_DATA
    }
    ch.write_mu.lock()
    let mutable packet = ch.packet_pool[extended_code]
    ch.write_mu.unlock()
    while data.length() > 0 {
        let mutable space = min_payload_size(ch.max_remote_payload, data.length())
        {
            (space, err) = ch.remote_win.reserve(space)
            if err != nil {
                return (n, err)
            }
        }
        {
            let want = header_length + space
            if (packet.capacity() as uint32) < want {
                packet = ([byte])::with_length(want)
            } else {
                packet = packet[..<want]
            }
        }
        let todo = data[..<space]
        packet[0] = op_code
        binary::big_endian.put_uint32(packet[1..], ch.remote_id)
        if extended_code > 0 {
            binary::big_endian.put_uint32(packet[5..], (extended_code as uint32))
        }
        binary::big_endian.put_uint32(packet[header_length - 4..], (todo.length() as uint32))
        packet[header_length..].copy_from(todo)
        {
            err = ch.write_packet(packet)
            if err != nil {
                return (n, err)
            }
        }
        n += todo.length()
        data = data[todo.length()..]
    }
    ch.write_mu.lock()
    ch.packet_pool[extended_code] = packet
    ch.write_mu.unlock()
    return (n, err)
}

function (mutable ch: &Channel_1).handle_data(packet: [byte]) -> Error {
    let mutable header_len = 9
    let is_extended_data = packet[0] == MSG_CHANNEL_EXTENDED_DATA
    if is_extended_data {
        header_len = 13
    }
    if packet.length() < header_len {
        return parse_error(packet[0])
    }
    let mutable extended: uint32 = 0
    if is_extended_data {
        extended = binary::big_endian.uint32(packet[5..])
    }
    let length = binary::big_endian.uint32(packet[header_len - 4..<header_len])
    if length == 0 {
        return nil
    }
    if length > CHANNEL_MAX_PACKET {
        return errors::new("ssh: incoming packet exceeds maximum payload size")
    }
    let data = packet[header_len..]
    if length != (data.length() as uint32) {
        return errors::new("ssh: wrong packet length")
    }
    ch.window_mu.lock()
    if ch.my_window < length {
        ch.window_mu.unlock()
        return errors::new("ssh: remote side wrote too much")
    }
    ch.my_window -= length
    ch.window_mu.unlock()
    if extended == 1 {
        ch.ext_pending.write_1(data)
    } else if extended > 0 {
        {
            let err = ch.adjust_window(length)
            if (err != nil) and (err != io::eof) {
                return err
            }
        }
    } else {
        ch.pending.write_1(data)
    }
    return nil
}

function (mutable c: &Channel_1).adjust_window(adj: uint32) -> Error {
    c.window_mu.lock()
    c.my_consumed += adj
    let mutable send_adj: uint32 = 0
    if ((CHANNEL_WINDOW_SIZE - c.my_window) > (3 * CHANNEL_MAX_PACKET)) or (c.my_window < (CHANNEL_WINDOW_SIZE / 2)) {
        send_adj = c.my_consumed
        c.my_consumed = 0
        c.my_window += send_adj
    }
    c.window_mu.unlock()
    if send_adj == 0 {
        return nil
    }
    return c.send_message(WindowAdjustMsg { additional_bytes: send_adj })
}

export function (c: &Channel_1).read_extended(data: [byte], extended: uint32) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    when extended is {
        1 => {
            (n, err) = c.ext_pending.read(data)
        }
        0 => {
            (n, err) = c.pending.read(data)
        }
        _ => {
            return (0, fmt::errorf("ssh: extended code %d unimplemented", extended))
        }
    }
    if n > 0 {
        err = c.adjust_window((n as uint32))
        if (n > 0) and (err == io::eof) {
            err = nil
        }
    }
    return (n, err)
}

function (mutable c: &Channel_1).close_1() {
    c.close_once.do(function() {
        c.pending.eof()
        c.ext_pending.eof()
        close(c.msg)
        close(c.incoming_requests)
        c.write_mu.lock()
        c.sent_close = true
        c.write_mu.unlock()
        c.remote_win.close_1()
    })
}

// responseMessageReceived is called when a success or failure message is
// received on a channel to check that such a message is reasonable for the
// given channel.
function (mutable ch: &Channel_1).response_message_received() -> Error {
    if ch.direction == CHANNEL_INBOUND {
        return errors::new("ssh: channel response message received on inbound channel")
    }
    if ch.decided {
        return errors::new("ssh: duplicate response received for channel")
    }
    ch.decided = true
    ch.established.store(true)
    return nil
}

function (mutable ch: &Channel_1).handle_packet(packet: [byte]) -> Error {
    if not ch.established.load() {
        when packet[0] is {
            MSG_CHANNEL_OPEN_CONFIRM | MSG_CHANNEL_OPEN_FAILURE => {
            }
            _ => {
                return nil
            }
        }
    }
    when packet[0] is {
        MSG_CHANNEL_DATA | MSG_CHANNEL_EXTENDED_DATA => {
            return ch.handle_data(packet)
        }
        MSG_CHANNEL_CLOSE => {
            ch.send_message(ChannelCloseMsg { peers_id: ch.remote_id })
            ch.mux.chan_list.remove(ch.local_id)
            ch.close_1()
            return nil
        }
        MSG_CHANNEL_EOF => {
            ch.ext_pending.eof()
            ch.pending.eof()
            return nil
        }
    }
    let (decoded, err) = decode(packet)
    if err != nil {
        return err
    }
    when decoded is {
        &ChannelOpenFailureMsg as msg => {
            {
                let err_1 = ch.response_message_received()
                if err_1 != nil {
                    return err_1
                }
            }
            ch.mux.chan_list.remove(msg.peers_id)
            ch.msg.send(msg)
        }
        &ChannelOpenConfirmMsg as msg => {
            {
                let err_2 = ch.response_message_received()
                if err_2 != nil {
                    return err_2
                }
            }
            if (msg.max_packet_size < MIN_PACKET_LENGTH) or (msg.max_packet_size > (1 << 31)) {
                return fmt::errorf("ssh: invalid MaxPacketSize %d from peer", msg.max_packet_size)
            }
            ch.remote_id = msg.my_id
            ch.max_remote_payload = msg.max_packet_size
            ch.remote_win.add(msg.my_window)
            ch.msg.send(msg)
        }
        &WindowAdjustMsg as msg => {
            if not ch.remote_win.add(msg.additional_bytes) {
                return fmt::errorf("ssh: invalid window update for %d bytes", msg.additional_bytes)
            }
        }
        &ChannelRequestMsg as msg => {
            let req = Request { type: msg.request, want_reply: msg.want_reply, payload: msg.request_specific_data, ch: ch }
            ch.incoming_requests.send(&req)
        }
        &ChannelRequestSuccessMsg | &ChannelRequestFailureMsg as msg => {
            if not ch.sent_request_pending.load() {
                return nil
            }
            wait race {
                ch.msg.send(msg) => {
                }
                _ => {
                }
            }
        }
        _ => {
            return fmt::errorf("ssh: unexpected message type %d on channel %d", packet[0], ch.local_id)
        }
    }
    return nil
}

function (m: &Mux).new_channel(chan_type: string, direction: ChannelDirection, extra_data: [byte]) -> &Channel_1 {
    let ch = &Channel_1 { remote_win: Window { Cond: new_cond() }, my_window: CHANNEL_WINDOW_SIZE, pending: new_buffer(), ext_pending: new_buffer(), direction: direction, incoming_requests: Channel<&Request>::new(CHAN_SIZE), msg: Channel<any>::new(CHAN_SIZE), chan_type: chan_type, extra_data_field: extra_data, mux: m, packet_pool: ({uint32: [byte]})::new() }
    if not m.chan_list.add(ch) {
        ch.close_1()
    }
    return ch
}

let err_undecided = errors::new("ssh: must Accept or Reject channel")

let err_decided_already = errors::new("ssh: can call Accept or Reject only once")

struct ExtChannel {
    code: uint32,
    ch: &Channel_1,
}

export function (e: &ExtChannel).write(data: [byte]) -> (integer, Error) {
    return e.ch.write_extended(data, e.code)
}

export function (e: &ExtChannel).read(data: [byte]) -> (integer, Error) {
    return e.ch.read_extended(data, e.code)
}

export function (mutable ch: &Channel_1).accept() -> (Channel, Channel<&Request>, Error) {
    if ch.decided {
        return (nil, nil, err_decided_already)
    }
    let confirm = ChannelOpenConfirmMsg { peers_id: ch.remote_id, my_id: ch.local_id, my_window: ch.my_window, max_packet_size: CHANNEL_MAX_PACKET }
    ch.decided = true
    ch.established.store(true)
    {
        let err = ch.send_message(confirm)
        if err != nil {
            return (nil, nil, err)
        }
    }
    return (ch, ch.incoming_requests, nil)
}

export function (mutable ch: &Channel_1).reject(reason: RejectionReason, message: string) -> Error {
    if ch.decided {
        return err_decided_already
    }
    let reject = ChannelOpenFailureMsg { peers_id: ch.remote_id, reason: reason, message: message, language: "en" }
    ch.decided = true
    let err = ch.send_message(reject)
    ch.mux.chan_list.remove(ch.local_id)
    return err
}

export function (ch: &Channel_1).read(data: [byte]) -> (integer, Error) {
    if not ch.decided {
        return (0, err_undecided)
    }
    return ch.read_extended(data, 0)
}

export function (ch: &Channel_1).write(data: [byte]) -> (integer, Error) {
    if not ch.decided {
        return (0, err_undecided)
    }
    return ch.write_extended(data, 0)
}

export function (mutable ch: &Channel_1).close_write() -> Error {
    if not ch.decided {
        return err_undecided
    }
    ch.sent_eof = true
    return ch.send_message(ChannelEOFMsg { peers_id: ch.remote_id })
}

export function (ch: &Channel_1).close() -> Error {
    if not ch.decided {
        return err_undecided
    }
    return ch.send_message(ChannelCloseMsg { peers_id: ch.remote_id })
}

// Extended returns an io.ReadWriter that sends and receives data on the given,
// SSH extended stream. Such streams are used, for example, for stderr.
export function (ch: &Channel_1).extended(code: uint32) -> io::ReadWriter {
    if not ch.decided {
        return nil
    }
    return &ExtChannel { code: code, ch: ch }
}

export function (ch: &Channel_1).stderr() -> io::ReadWriter {
    return ch.extended(1)
}

export function (ch: &Channel_1).send_request(name: string, want_reply: boolean, payload: [byte]) -> (boolean, Error) {
    if not ch.decided {
        return (false, err_undecided)
    }
    if want_reply {
        ch.sent_request_mu.lock()
        defer ch.sent_request_mu.unlock()
        ch.sent_request_pending.store(true)
        defer ch.sent_request_pending.store(false)
        label 'drain:
        loop {
            wait race {
                let (_, ok) = ch.msg.receive() => {
                    if not ok {
                        break 'drain
                    }
                }
                _ => {
                    break 'drain
                }
            }
        }
    }
    let msg = ChannelRequestMsg { peers_id: ch.remote_id, request: name, want_reply: want_reply, request_specific_data: payload }
    {
        let err = ch.send_message(msg)
        if err != nil {
            return (false, err)
        }
    }
    if want_reply {
        let (m, ok_1) = (ch.msg.receive())
        if not ok_1 {
            return (false, io::eof)
        }
        when m is {
            &ChannelRequestFailureMsg => {
                return (false, nil)
            }
            &ChannelRequestSuccessMsg => {
                return (true, nil)
            }
            _ => {
                return (false, fmt::errorf("ssh: unexpected response to channel request: %#v", m))
            }
        }
    }
    return (false, nil)
}

// ackRequest either sends an ack or nack to the channel request.
function (ch: &Channel_1).ack_request(ok: boolean) -> Error {
    if not ch.decided {
        return err_undecided
    }
    let mutable msg: any = nil
    if not ok {
        msg = ChannelRequestFailureMsg { peers_id: ch.remote_id }
    } else {
        msg = ChannelRequestSuccessMsg { peers_id: ch.remote_id }
    }
    return ch.send_message(msg)
}

export function (ch: &Channel_1).channel_type() -> string {
    return ch.chan_type
}

export function (ch: &Channel_1).extra_data() -> [byte] {
    return ch.extra_data_field
}
