// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Socket control messages

module unix

import unsafe

// UnixCredentials encodes credentials into a socket control message
// for sending to another process. This can be used for
// authentication.
export function unix_credentials(ucred: &Ucred) -> [byte] {
    let b = ([byte])::with_length(cmsg_space(SIZEOF_UCRED))
    let mutable h = (((&b[0]) as unsafe::Pointer) as (&Cmsghdr))
    h.level = SOL_SOCKET
    h.type = SCM_CREDENTIALS
    h.set_len(cmsg_len(SIZEOF_UCRED))
    *(h.data(0) as (&Ucred)) = *ucred
    return b
}

// ParseUnixCredentials decodes a socket control message that contains
// credentials in a Ucred structure. To receive such a message, the
// SO_PASSCRED option must be enabled on the socket.
export function parse_unix_credentials(m: &SocketControlMessage) -> (&Ucred, Error) {
    if m.header.level != SOL_SOCKET {
        return (nil, EINVAL)
    }
    if m.header.type != SCM_CREDENTIALS {
        return (nil, EINVAL)
    }
    let ucred = *(((&m.data[0]) as unsafe::Pointer) as (&Ucred))
    return (&ucred, nil)
}

// PktInfo4 encodes Inet4Pktinfo into a socket control message of type IP_PKTINFO.
export function pkt_info4(info: &Inet4Pktinfo) -> [byte] {
    let b = ([byte])::with_length(cmsg_space(SIZEOF_INET4_PKTINFO))
    let mutable h = (((&b[0]) as unsafe::Pointer) as (&Cmsghdr))
    h.level = SOL_IP
    h.type = IP_PKTINFO
    h.set_len(cmsg_len(SIZEOF_INET4_PKTINFO))
    *(h.data(0) as (&Inet4Pktinfo)) = *info
    return b
}

// PktInfo6 encodes Inet6Pktinfo into a socket control message of type IPV6_PKTINFO.
export function pkt_info6(info: &Inet6Pktinfo) -> [byte] {
    let b = ([byte])::with_length(cmsg_space(SIZEOF_INET6_PKTINFO))
    let mutable h = (((&b[0]) as unsafe::Pointer) as (&Cmsghdr))
    h.level = SOL_IPV6
    h.type = IPV6_PKTINFO
    h.set_len(cmsg_len(SIZEOF_INET6_PKTINFO))
    *(h.data(0) as (&Inet6Pktinfo)) = *info
    return b
}
