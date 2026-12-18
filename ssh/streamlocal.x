module ssh

import errors
import io
import net

// streamLocalChannelOpenDirectMsg is a struct used for SSH_MSG_CHANNEL_OPEN message
// with "direct-streamlocal@openssh.com" string.
//
// See openssh-portable/PROTOCOL, section 2.4. connection: Unix domain socket forwarding
// https://github.com/openssh/openssh-portable/blob/master/PROTOCOL#L235
struct StreamLocalChannelOpenDirectMsg {
    socket_path: string,
    reserved0: string,
    reserved1: uint32,
}

// forwardedStreamLocalPayload is a struct used for SSH_MSG_CHANNEL_OPEN message
// with "forwarded-streamlocal@openssh.com" string.
struct ForwardedStreamLocalPayload {
    export socket_path: string `json:"SocketPath" xml:"SocketPath,xdefault"`,
    export reserved0: string `json:"Reserved0" xml:"Reserved0,xdefault"`,
}

// streamLocalChannelForwardMsg is a struct used for SSH2_MSG_GLOBAL_REQUEST message
// with "streamlocal-forward@openssh.com"/"cancel-streamlocal-forward@openssh.com" string.
struct StreamLocalChannelForwardMsg {
    socket_path: string,
}

// ListenUnix is similar to ListenTCP but uses a Unix domain socket.
export function (c: &Client).listen_unix(socket_path: string) -> (net::Listener, Error) {
    c.handle_forwards_once.do(c.handle_forwards)
    let m = StreamLocalChannelForwardMsg { socket_path: socket_path }
    let (ok, _, err) = c.send_request("streamlocal-forward@openssh.com", true, marshal(&m))
    if err != nil {
        return (nil, err)
    }
    if not ok {
        return (nil, errors::new("ssh: streamlocal-forward@openssh.com request denied by peer"))
    }
    let ch = c.forwards.add("unix", socket_path)
    return (&UnixListener { socket_path: socket_path, conn: c, in: ch }, nil)
}

function (c: &Client).dial_stream_local(socket_path: string) -> (Channel, Error) {
    let msg = StreamLocalChannelOpenDirectMsg { socket_path: socket_path }
    let (ch, in, err) = c.open_channel("direct-streamlocal@openssh.com", marshal(&msg))
    if err != nil {
        return (nil, err)
    }
    concurrently { discard_requests(in) }
    concurrently { io::copy(io::discard, ch.stderr()) }
    return (ch, err)
}

struct UnixListener {
    socket_path: string,
    conn: &Client,
    in: Channel<Forward>,
}

// Accept waits for and returns the next connection to the listener.
export function (l: &UnixListener).accept() -> (net::Conn, Error) {
    let (s, ok) = l.in.receive()
    if not ok {
        return (nil, io::eof)
    }
    let (ch, incoming, err) = s.new_ch.accept()
    if err != nil {
        return (nil, err)
    }
    concurrently { discard_requests(incoming) }
    concurrently { io::copy(io::discard, ch.stderr()) }
    return (&ChanConn { Channel: ch, laddr: &net::UnixAddr { name: l.socket_path, net: "unix" }, raddr: &net::UnixAddr { name: "@", net: "unix" } }, nil)
}

// Close closes the listener.
export function (l: &UnixListener).close() -> Error {
    l.conn.forwards.remove("unix", l.socket_path)
    let m = StreamLocalChannelForwardMsg { socket_path: l.socket_path }
    let (ok, _, mutable err) = l.conn.send_request("cancel-streamlocal-forward@openssh.com", true, marshal(&m))
    if (err == nil) and not ok {
        err = errors::new("ssh: cancel-streamlocal-forward@openssh.com failed")
    }
    return err
}

// Addr returns the listener's network address.
export function (l: &UnixListener).addr() -> net::Addr {
    return &net::UnixAddr { name: l.socket_path, net: "unix" }
}
