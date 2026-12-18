// Copyright 2013 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import encoding.binary
import fmt
import io
import log
import sync
import sync.atomic

// debugMux, if set, causes messages in the connection protocol to be
// logged.
const DEBUG_MUX = false

// chanList is a thread safe channel list.
struct ChanList {
    export sync::Mutex,
    chans: [&Channel_1],
    offset: uint32,
    closed: boolean,
}

// add stores the given channel and assigns its localId while holding the
// lock, so that getChan can never return a channel whose localId is not yet
// initialized. Once dropAll has been called, add leaves the channel
// unregistered and returns false.
function (mutable c: &ChanList).add(mutable ch: &Channel_1) -> boolean {
    c.lock()
    defer c.unlock()
    if c.closed {
        return false
    }
    for i in 0..<c.chans.length() {
        if c.chans[i] == nil {
            c.chans[i] = ch
            ch.local_id = (i as uint32) + c.offset
            return true
        }
    }
    c.chans = c.chans.appending(ch)
    ch.local_id = ((c.chans.length() - 1) as uint32) + c.offset
    return true
}

// getChan returns the channel for the given ID.
function (c: &ChanList).get_chan(mutable id: uint32) -> &Channel_1 {
    id -= c.offset
    c.lock()
    defer c.unlock()
    if id < (c.chans.length() as uint32) {
        return c.chans[id]
    }
    return nil
}

function (mutable c: &ChanList).remove(mutable id: uint32) {
    id -= c.offset
    c.lock()
    if id < (c.chans.length() as uint32) {
        c.chans[id] = nil
    }
    c.unlock()
}

// dropAll forgets all channels it knows, returning them in a slice. No
// channel can be added afterwards.
function (mutable c: &ChanList).drop_all() -> [&Channel_1] {
    c.lock()
    defer c.unlock()
    let mutable r: [&Channel_1] = nil
    for ch in c.chans {
        if ch == nil {
            continue
        }
        r = r.appending(ch)
    }
    c.chans = nil
    c.closed = true
    return r
}

// isClosed reports whether dropAll has been called.
function (c: &ChanList).is_closed() -> boolean {
    c.lock()
    defer c.unlock()
    return c.closed
}

// mux represents the state for the SSH connection protocol, which
// multiplexes many channels onto a single packet transport.
struct Mux {
    conn: PacketConn,
    chan_list: ChanList,
    incoming_channels: Channel<NewChannel>,
    global_sent_mu: sync::Mutex,
    global_sent_pending: atomic::Bool,
    global_responses: Channel<any>,
    incoming_requests: Channel<&Request>,
    err_cond: &sync::Cond,
    err: Error,
}

// When debugging, each new chanList instantiation has a different
// offset.
let mutable global_off: uint32

export function (m: &Mux).wait() -> Error {
    m.err_cond.l.lock()
    defer m.err_cond.l.unlock()
    while m.err == nil {
        m.err_cond.wait()
    }
    return m.err
}

// newMux returns a mux that runs over the given connection.
function new_mux(p: PacketConn) -> &Mux {
    let mutable m = &Mux { conn: p, incoming_channels: Channel<NewChannel>::new(CHAN_SIZE), global_responses: Channel<any>::new(1), incoming_requests: Channel<&Request>::new(CHAN_SIZE), err_cond: new_cond() }
    if DEBUG_MUX {
        m.chan_list.offset = atomic::add_uint32(&global_off, 1)
    }
    concurrently { m.loop() }
    return m
}

function (m: &Mux).send_message(msg: any) -> Error {
    let p = marshal(msg)
    if DEBUG_MUX {
        log::printf("send global(%d): %#v", m.chan_list.offset, msg)
    }
    return m.conn.write_packet(p)
}

export function (m: &Mux).send_request(name: string, want_reply: boolean, payload: [byte]) -> (boolean, [byte], Error) {
    if want_reply {
        m.global_sent_mu.lock()
        defer m.global_sent_mu.unlock()
        m.global_sent_pending.store(true)
        defer m.global_sent_pending.store(false)
        label 'drain:
        loop {
            wait race {
                let (_, ok) = m.global_responses.receive() => {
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
    {
        let err = m.send_message(GlobalRequestMsg { type: name, want_reply: want_reply, data: payload })
        if err != nil {
            return (false, nil, err)
        }
    }
    if not want_reply {
        return (false, nil, nil)
    }
    let (msg, ok_1) = m.global_responses.receive()
    if not ok_1 {
        return (false, nil, io::eof)
    }
    when msg is {
        &GlobalRequestFailureMsg as msg_1 => {
            return (false, msg_1.data, nil)
        }
        &GlobalRequestSuccessMsg as msg_1 => {
            return (true, msg_1.data, nil)
        }
        _ => {
            let msg_1 = msg
            return (false, nil, fmt::errorf("ssh: unexpected response to request: %#v", msg_1))
        }
    }
}

// ackRequest must be called after processing a global request that
// has WantReply set.
function (m: &Mux).ack_request(ok: boolean, data: [byte]) -> Error {
    if ok {
        return m.send_message(GlobalRequestSuccessMsg { data: data })
    }
    return m.send_message(GlobalRequestFailureMsg { data: data })
}

export function (m: &Mux).close() -> Error {
    return m.conn.close()
}

// loop runs the connection machine. It will process packets until an
// error is encountered. To synchronize on loop exit, use mux.Wait.
function (mutable m: &Mux).loop() {
    let mutable err: Error = nil
    while err == nil {
        err = m.one_packet()
    }
    for ch in m.chan_list.drop_all() {
        ch.close_1()
    }
    close(m.incoming_channels)
    close(m.incoming_requests)
    close(m.global_responses)
    m.conn.close()
    m.err_cond.l.lock()
    m.err = err
    m.err_cond.broadcast()
    m.err_cond.l.unlock()
    if DEBUG_MUX {
        log::println("loop exit", err)
    }
}

// onePacket reads and processes one packet.
function (m: &Mux).one_packet() -> Error {
    let (packet, err) = m.conn.read_packet()
    if err != nil {
        return err
    }
    if DEBUG_MUX {
        if (packet[0] == MSG_CHANNEL_DATA) or (packet[0] == MSG_CHANNEL_EXTENDED_DATA) {
            log::printf("decoding(%d): data packet - %d bytes", m.chan_list.offset, packet.length())
        } else {
            let (p, _) = decode(packet)
            log::printf("decoding(%d): %d %#v - %d bytes", m.chan_list.offset, packet[0], p, packet.length())
        }
    }
    when packet[0] is {
        MSG_CHANNEL_OPEN => {
            return m.handle_channel_open_1(packet)
        }
        MSG_GLOBAL_REQUEST | MSG_REQUEST_SUCCESS | MSG_REQUEST_FAILURE => {
            return m.handle_global_packet(packet)
        }
        MSG_PING => {
            let msg: PingMsg = PingMsg {}
            {
                let err_1 = unmarshal(packet, &msg)
                if err_1 != nil {
                    return fmt::errorf("failed to unmarshal ping@openssh.com message: %w", err_1)
                }
            }
            return m.send_message((msg as PongMsg))
        }
    }
    if packet.length() < 5 {
        return parse_error(packet[0])
    }
    let id = binary::big_endian.uint32(packet[1..])
    let ch = m.chan_list.get_chan(id)
    if ch == nil {
        return m.handle_unknown_channel_packet(id, packet)
    }
    return ch.handle_packet(packet)
}

function (mutable m: &Mux).handle_global_packet(packet: [byte]) -> Error {
    let (msg, err) = decode(packet)
    if err != nil {
        return err
    }
    when msg is {
        &GlobalRequestMsg as msg_1 => {
            m.incoming_requests.send(&Request { type: msg_1.type, want_reply: msg_1.want_reply, payload: msg_1.data, mux: m })
        }
        &GlobalRequestSuccessMsg | &GlobalRequestFailureMsg as msg_1 => {
            if not m.global_sent_pending.load() {
                return nil
            }
            wait race {
                m.global_responses.send(msg_1) => {
                }
                _ => {
                }
            }
        }
        _ => {
            let msg_1 = msg
            panic(fmt::sprintf("not a global message %#v", msg_1))
        }
    }
    return nil
}

// handleChannelOpen schedules a channel to be Accept()ed.
function (mutable m: &Mux).handle_channel_open_1(packet: [byte]) -> Error {
    let msg: ChannelOpenMsg = ChannelOpenMsg {}
    {
        let err = unmarshal(packet, &msg)
        if err != nil {
            return err
        }
    }
    if (msg.max_packet_size < MIN_PACKET_LENGTH) or (msg.max_packet_size > (1 << 31)) {
        let fail_msg = ChannelOpenFailureMsg { peers_id: msg.peers_id, reason: CONNECTION_FAILED, message: "invalid request", language: "en_US.UTF-8" }
        return m.send_message(fail_msg)
    }
    let mutable c = m.new_channel(msg.chan_type, CHANNEL_INBOUND, msg.type_specific_data)
    c.remote_id = msg.peers_id
    c.max_remote_payload = msg.max_packet_size
    c.remote_win.add(msg.peers_window)
    m.incoming_channels.send(c)
    return nil
}

export function (m: &Mux).open_channel(chan_type: string, extra: [byte]) -> (Channel, Channel<&Request>, Error) {
    let (ch, err) = m.open_channel_1(chan_type, extra)
    if err != nil {
        return (nil, nil, err)
    }
    return (ch, ch.incoming_requests, nil)
}

function (m: &Mux).open_channel_1(chan_type: string, extra: [byte]) -> (&Channel_1, Error) {
    let ch = m.new_channel(chan_type, CHANNEL_OUTBOUND, extra)
    if m.chan_list.is_closed() {
        return (nil, io::eof)
    }
    let open = ChannelOpenMsg { chan_type: chan_type, peers_window: ch.my_window, max_packet_size: CHANNEL_MAX_PACKET, type_specific_data: extra, peers_id: ch.local_id }
    {
        let err = m.send_message(open)
        if err != nil {
            return (nil, err)
        }
    }
    let (msg, ok) = ch.msg.receive()
    if not ok {
        return (nil, io::eof)
    }
    when msg is {
        &ChannelOpenConfirmMsg => {
            return (ch, nil)
        }
        &ChannelOpenFailureMsg as msg_1 => {
            return (nil, &OpenChannelError { reason: msg_1.reason, message: msg_1.message })
        }
        _ => {
            let msg_1 = msg
            return (nil, fmt::errorf("ssh: unexpected packet in response to channel open: %T", msg_1))
        }
    }
}

function (m: &Mux).handle_unknown_channel_packet(id: uint32, packet: [byte]) -> Error {
    let (msg, err) = decode(packet)
    if err != nil {
        return err
    }
    when msg is {
        &ChannelRequestMsg as msg_1 => {
            if msg_1.want_reply {
                return m.send_message(ChannelRequestFailureMsg { peers_id: msg_1.peers_id })
            }
            return nil
        }
        _ => {
            return fmt::errorf("ssh: invalid channel %d", id)
        }
    }
}
