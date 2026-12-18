// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module autocert

import crypto.tls
import log
import net
import os
import path.filepath
import time

// NewListener returns a net.Listener that listens on the standard TLS
// port (443) on all interfaces and returns *tls.Conn connections with
// LetsEncrypt certificates for the provided domain or domains.
//
// It enables one-line HTTPS servers:
//
//	log.Fatal(http.Serve(autocert.NewListener("example.com"), handler))
//
// NewListener is a convenience function for a common configuration.
// More complex or custom configurations can use the autocert.Manager
// type instead.
//
// Use of this function implies acceptance of the LetsEncrypt Terms of
// Service. If domains is not empty, the provided domains are passed
// to HostWhitelist. If domains is empty, the listener will do
// LetsEncrypt challenges for any requested domain, which is not
// recommended.
//
// Certificates are cached in a "golang-autocert" directory under an
// operating system-specific cache or temp directory. This may not
// be suitable for servers spanning multiple machines.
//
// The returned listener uses a *tls.Config that enables HTTP/2, and
// should only be used with servers that support HTTP/2.
//
// The returned Listener also enables TCP keep-alives on the accepted
// connections. The returned *tls.Conn are returned before their TLS
// handshake has completed.
export function new_listener(domains: [string]...) -> net::Listener {
    let mutable m = &Manager { prompt: accept_tos }
    if domains.length() > 0 {
        m.host_policy_field = host_whitelist(domains...)
    }
    let dir = cache_dir()
    {
        let err = os::mkdir_all(dir, 0700)
        if err != nil {
            log::printf("warning: autocert.NewListener not using a cache: %v", err)
        } else {
            m.cache = (dir as DirCache)
        }
    }
    return m.listener()
}

// Listener listens on the standard TLS port (443) on all interfaces
// and returns a net.Listener returning *tls.Conn connections.
//
// The returned listener uses a *tls.Config that enables HTTP/2, and
// should only be used with servers that support HTTP/2.
//
// The returned Listener also enables TCP keep-alives on the accepted
// connections. The returned *tls.Conn are returned before their TLS
// handshake has completed.
//
// Unlike NewListener, it is the caller's responsibility to initialize
// the Manager m's Prompt, Cache, HostPolicy, and other desired options.
export function (m: &Manager).listener() -> net::Listener {
    let mutable ln = &Listener { conf: m.tls_config() }
    (ln.tcp_listener, ln.tcp_listen_err) = net::listen("tcp", ":443")
    return ln
}

struct Listener {
    conf: &tls::Config,
    tcp_listener: net::Listener,
    tcp_listen_err: Error,
}

export function (ln: &Listener).accept() -> (net::Conn, Error) {
    if ln.tcp_listen_err != nil {
        return (nil, ln.tcp_listen_err)
    }
    let (conn, err) = ln.tcp_listener.accept()
    if err != nil {
        return (nil, err)
    }
    let tcp_conn = assert_as<&net::TCPConn>(conn)
    tcp_conn.set_keep_alive(true)
    tcp_conn.set_keep_alive_period(3 * time::MINUTE)
    return (tls::server(tcp_conn, ln.conf), nil)
}

export function (ln: &Listener).addr() -> net::Addr {
    if ln.tcp_listener != nil {
        return ln.tcp_listener.addr()
    }
    return &net::TCPAddr { ip: net::IP { 0, 0, 0, 0 }, port: 443 }
}

export function (ln: &Listener).close() -> Error {
    if ln.tcp_listen_err != nil {
        return ln.tcp_listen_err
    }
    return ln.tcp_listener.close()
}

function cache_dir() -> string {
    const BASE = "golang-autocert"
    let (mutable cache, err) = os::user_cache_dir()
    if err != nil {
        cache = "/.cache"
    }
    return filepath::join(cache, BASE)
}
