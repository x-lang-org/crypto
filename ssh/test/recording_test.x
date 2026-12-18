// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module test

import bufio
import bytes
import encoding.hex
import errors
import flag
import fmt
import io
import log
import net
import os
import os.user
import strconv
import strings
import sync
import testing
import text.template
import time
import "golang.org/x/crypto/sha3"
import "golang.org/x/crypto/ssh"

const DEFAULT_SSHD_CONFIG = "\nProtocol 2\nBanner {{.Dir}}/banner\nHostKey {{.Dir}}/id_rsa\nHostKey {{.Dir}}/id_ecdsa\nHostCertificate {{.Dir}}/id_rsa-sha2-512-cert.pub\nPidfile {{.Dir}}/sshd.pid\nKeyRegenerationInterval 3600\nServerKeyBits 768\nSyslogFacility AUTH\nLogLevel DEBUG2\nLoginGraceTime 120\nPermitRootLogin no\nStrictModes no\nRSAAuthentication yes\nPubkeyAuthentication yes\nAuthorizedKeysFile\t{{.Dir}}/authorized_keys\nTrustedUserCAKeys {{.Dir}}/id_ecdsa.pub\nIgnoreRhosts yes\nRhostsRSAAuthentication no\nHostbasedAuthentication no\nPubkeyAcceptedKeyTypes=*\n# In recent versions of OpenSSH, Diffie-Hellman key exchange algorithms\n# are disabled by default. However, they are still included in our default\n# Key Exchange (KEX) configuration. We explicitly enable them here to\n# maintain compatibility for our test cases.\nKexAlgorithms +diffie-hellman-group14-sha1,diffie-hellman-group14-sha256,diffie-hellman-group14-sha256,diffie-hellman-group16-sha512,diffie-hellman-group-exchange-sha256\n"
const MULTI_AUTH_SSHD_CONFIG_TAIL = "\nUsePAM yes\nPasswordAuthentication yes\nChallengeResponseAuthentication yes\nAuthenticationMethods {{.AuthMethods}}\n"
const MAX_AUTH_TRIES_SSHD_CONFIG_TAIL = "\nPasswordAuthentication yes\nMaxAuthTries 1\n"

let config_tmpl = ({string: &template::Template}) { "default": template::must(template::new("").parse(DEFAULT_SSHD_CONFIG)), "MultiAuth": template::must(template::new("").parse(DEFAULT_SSHD_CONFIG + MULTI_AUTH_SSHD_CONFIG_TAIL)), "MaxAuthTries": template::must(template::new("").parse(DEFAULT_SSHD_CONFIG + MAX_AUTH_TRIES_SSHD_CONFIG_TAIL)) }

struct Server {
    t: &testing::T,
    configfile: string,
    test_user: string,
    test_passwd: string,
    sshd_test_pw_so: string,
    last_dial_conn: net::Conn,
}

struct StoredHostKey {
    keys: {string: [byte]},
    check_count: integer,
}

export function (mutable k: &StoredHostKey).add(key: ssh::PublicKey) {
    if k.keys == nil {
        k.keys = ({string: [byte]})::new()
    }
    k.keys[key.type()] = key.marshal()
}

export function (mutable k: &StoredHostKey).check(addr: string, remote: net::Addr, key: ssh::PublicKey) -> Error {
    k.check_count += 1
    let algo = key.type()
    if (k.keys == nil) or not bytes::equal(key.marshal(), k.keys[algo]) {
        return fmt::errorf("host key mismatch. Got %q, want %q", key, k.keys[algo])
    }
    return nil
}

function host_key_db() -> &StoredHostKey {
    let key_checker = &StoredHostKey {}
    key_checker.add(test_public_keys["ecdsa"])
    key_checker.add(test_public_keys["rsa"])
    return key_checker
}

function client_config() -> &ssh::ClientConfig {
    let config = &ssh::ClientConfig { user: username(), auth: ([ssh::AuthMethod]) { ssh::public_keys(test_signers["user"]) }, host_key_callback: host_key_db().check, host_key_algorithms: ([string]) { ssh::KEY_ALGO_ECDSA256, ssh::KEY_ALGO_ECDSA384, ssh::KEY_ALGO_ECDSA521, ssh::KEY_ALGO_RSA, ssh::KEY_ALGO_ED25519 } }
    return config
}

let update = flag::bool_val("update", false, "update golden files on failure")

let recordings_key_exchanges = ([string]) { ssh::KEY_EXCHANGE_CURVE25519, ssh::KEY_EXCHANGE_ECDHP256, ssh::KEY_EXCHANGE_ECDHP384, ssh::KEY_EXCHANGE_ECDHP521, ssh::KEY_EXCHANGE_DH14_SHA256, ssh::INSECURE_KEY_EXCHANGE_DH14_SHA1 }

function run_test_and_update_if_needed(t: &testing::T, name: string, run: (t: &testing::T, update: boolean) -> unit) {
    let success = t.run(name, function(t_1: &testing::T) {
        if not *update {
            t_1.parallel()
        }
        run(t_1, false)
    })
    if not success and *update {
        t.run(name + "#update", function(t_2: &testing::T) {
            run(t_2, true)
        })
    }
}

// recordingConn is a net.Conn that records the traffic that passes through it.
// WriteTo can be used to produce output that can be later be loaded with
// ParseTestData.
struct RecordingConn {
    export Conn: net::Conn,
    client_to_server: boolean,
    export sync::Mutex,
    flows: [[byte]],
    reading: boolean,
}

export function (recv_target: RecordingConn).close() -> Error {
    return recv_target.Conn.close()
}

export function (recv_target: RecordingConn).local_addr() -> net::Addr {
    return recv_target.Conn.local_addr()
}

export function (recv_target: RecordingConn).remote_addr() -> net::Addr {
    return recv_target.Conn.remote_addr()
}

export function (recv_target: RecordingConn).set_deadline(t: time::Time) -> Error {
    return recv_target.Conn.set_deadline(t)
}

export function (recv_target: RecordingConn).set_read_deadline(t: time::Time) -> Error {
    return recv_target.Conn.set_read_deadline(t)
}

export function (recv_target: RecordingConn).set_write_deadline(t: time::Time) -> Error {
    return recv_target.Conn.set_write_deadline(t)
}

export function (mutable r: &RecordingConn).read(mutable b: [byte]) -> (integer, Error) {
    let mutable n: integer = 0
    let mutable err: Error = nil
    function() {
        {
            (n, err) = r.Conn.read(b)
            if n == 0 {
                return
            }
        }
        b = b[..<n]
        r.lock()
        defer r.unlock()
        {
            let l = r.flows.length()
            if (l == 0) or not r.reading {
                let buf = ([byte])::with_length(b.length())
                buf.copy_from(b)
                r.flows = r.flows.appending(buf)
            } else {
                r.flows[l - 1] = r.flows[l - 1].extend(b[..<n])
            }
        }
        r.reading = true
        return
    }()
    return (n, err)
}

export function (mutable r: &RecordingConn).write(mutable b: [byte]) -> (integer, Error) {
    let mutable n: integer = 0
    let mutable err: Error = nil
    function() {
        {
            (n, err) = r.Conn.write(b)
            if n == 0 {
                return
            }
        }
        b = b[..<n]
        r.lock()
        defer r.unlock()
        {
            let l = r.flows.length()
            if (l == 0) or r.reading {
                let buf = ([byte])::with_length(b.length())
                buf.copy_from(b)
                r.flows = r.flows.appending(buf)
            } else {
                r.flows[l - 1] = r.flows[l - 1].extend(b[..<n])
            }
        }
        r.reading = false
        return
    }()
    return (n, err)
}

// WriteTo writes Go source code to w that contains the recorded traffic.
export function (mutable r: &RecordingConn).write_to(w: io::Writer) -> (int64, Error) {
    let mutable written: int64 = 0
    for (i, flow) in r.flows {
        let (mutable source, mutable dest) = ("client", "server")
        if not r.client_to_server {
            (source, dest) = (dest, source)
        }
        let (mutable n, mutable err) = fmt::fprintf(w, ">>> Flow %d (%s to %s)\n", i + 1, source, dest)
        written += (n as int64)
        if err != nil {
            return (written, err)
        }
        let dumper = hex::dumper(w)
        (n, err) = dumper.write(flow)
        written += (n as int64)
        if err != nil {
            return (written, err)
        }
        err = dumper.close()
        if err != nil {
            return (written, err)
        }
        r.client_to_server = not r.client_to_server
    }
    return (written, nil)
}

function parse_test_data(r: io::Reader) -> ([[byte]], Error) {
    let mutable flows: [[byte]] = nil
    _ = flows
    let mutable current_flow: [byte] = nil
    let scanner = bufio::new_scanner(r)
    while scanner.scan() {
        let mutable line = scanner.text()
        if strings::has_prefix(line, ">>> ") {
            if (current_flow.length() > 0) or (flows.length() > 0) {
                flows = flows.appending(current_flow)
                current_flow = nil
            }
            continue
        }
        let (_, after, mutable ok) = strings::cut(line, " ")
        if not ok {
            return (nil, errors::new("invalid test data"))
        }
        line = after
        let (before, _, _tmp) = strings::cut(line, "|")
        ok = _tmp
        if not ok {
            return (nil, errors::new("invalid test data"))
        }
        line = before
        let hex_bytes = strings::fields(line)
        for hex_byte in hex_bytes {
            let (val, err_1) = strconv::parse_uint(hex_byte, 16, 8)
            if err_1 != nil {
                return (nil, errors::new("invalid hex byte in test data: " + err_1.error()))
            }
            current_flow = current_flow.appending((val as byte))
        }
    }
    if current_flow.length() > 0 {
        flows = flows.appending(current_flow)
    }
    return (flows, nil)
}

function new_replaying_conn(t: testing::TB, flows: [[byte]]) -> net::Conn {
    let mutable r = &ReplayingConn { t: t, flows: flows, reading: false }
    r.read_cond = sync::new_cond(&r.Mutex)
    return r
}

// replayingConn is a net.Conn that replays flows recorded by recordingConn.
struct ReplayingConn {
    t: testing::TB,
    export sync::Mutex,
    flows: [[byte]],
    reading: boolean,
    read_cond: &sync::Cond,
}

let _: net::Conn = (nil as (&ReplayingConn))

export function (mutable r: &ReplayingConn).read(b: [byte]) -> (integer, Error) {
    let mutable n: integer = 0
    let mutable err: Error = nil
    function() {
        r.lock()
        defer r.unlock()
        while not r.reading {
            r.read_cond.wait()
        }
        if r.flows.length() == 0 {
            (n, err) = (0, nil)
            return
        }
        n = b.copy_from(r.flows[0])
        r.flows[0] = r.flows[0][n..]
        if r.flows[0].length() == 0 {
            r.flows = r.flows[1..]
            r.reading = false
            r.read_cond.broadcast()
            if r.flows.length() == 0 {
                (n, err) = (n, io::eof)
                return
            }
        }
        (n, err) = (n, nil)
        return
    }()
    return (n, err)
}

export function (mutable r: &ReplayingConn).write(b: [byte]) -> (integer, Error) {
    r.lock()
    defer r.unlock()
    while r.reading {
        r.read_cond.wait()
    }
    if not bytes::has_prefix(r.flows[0], b) {
        r.t.errorf("write mismatch: expected %x, got %x", r.flows[0], b)
        r.reading = true
        r.read_cond.broadcast()
        return (0, fmt::errorf("write mismatch"))
    }
    r.flows[0] = r.flows[0][b.length()..]
    if r.flows[0].length() == 0 {
        r.flows = r.flows[1..]
        r.reading = true
        r.read_cond.broadcast()
    }
    return (b.length(), nil)
}

export function (r: &ReplayingConn).close() -> Error {
    r.lock()
    defer r.unlock()
    if r.flows.length() > 0 {
        r.t.errorf("closed with unfinished flows: %d", r.flows.length())
        return fmt::errorf("unexpected close")
    }
    return nil
}

export function (r: &ReplayingConn).local_addr() -> net::Addr {
    return nil
}

export function (r: &ReplayingConn).remote_addr() -> net::Addr {
    return nil
}

export function (r: &ReplayingConn).set_deadline(_: time::Time) -> Error {
    return nil
}

export function (r: &ReplayingConn).set_read_deadline(_: time::Time) -> Error {
    return nil
}

export function (r: &ReplayingConn).set_write_deadline(_: time::Time) -> Error {
    return nil
}

function username() -> string {
    let mutable username_1: string = ""
    {
        let (user_1, err) = user::current()
        if err == nil {
            username_1 = user_1.username
        } else {
            log::printf("user.Current: %v; falling back on $USER", err)
            username_1 = os::getenv("USER")
        }
    }
    if username_1 == "" {
        panic("Unable to get username")
    }
    return username_1
}

function write_file(path: string, contents: [byte]) {
    let (f, err) = os::open_file(path, os::O_WRONLY | os::O_TRUNC | os::O_CREATE, 0600)
    if err != nil {
        panic(err)
    }
    defer f.close()
    {
        let (_, err_1) = f.write(contents)
        if err_1 != nil {
            panic(err_1)
        }
    }
}

// setDeterministicRandomSource sets a deterministic random source for the
// provided ssh.Config. It is intended solely for use in test cases, as
// deterministic randomness is insecure and should never be used in production
// environments. A deterministic random source is required to enable consistent
// testing against recorded session files.
function set_deterministic_random_source(mutable config: &ssh::Config) {
    config.rand = sha3::new_shake128()
}

export function test_main(m: &testing::M) {
    flag::usage = function() {
        fmt::fprintf(flag::command_line.output(), "Usage of %s:\n", os::args)
        flag::print_defaults()
    }
    flag::parse()
    os::exit(m.run())
}
