// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh_test

import bufio
import bytes
import crypto.rand
import crypto.rsa
import fmt
import log
import net
import net.http
import os
import path.filepath
import strings
import sync
import unicode
import "golang.org/x/crypto/ssh"
import "golang.org/x/crypto/ssh/terminal"
import "golang.org/x/term"

export function example_new_server_conn() {
    let (mutable authorized_keys_bytes, mutable err) = os::read_file("authorized_keys")
    if err != nil {
        log::fatalf("Failed to load authorized_keys, err: %v", err)
    }
    let mutable authorized_keys_map = ({string: boolean})::new()
    while authorized_keys_bytes.length() > 0 {
        let (pub_key, _, _, rest, mutable err_1) = ssh::parse_authorized_key(authorized_keys_bytes)
        if err_1 != nil {
            log::fatal(err_1)
        }
        authorized_keys_map[(pub_key.marshal() as string)] = true
        authorized_keys_bytes = rest
    }
    let config = &ssh::ServerConfig { password_callback: function(c: ssh::ConnMetadata, pass: [byte]) -> (&ssh::Permissions, Error) {
        if (c.user() == "testuser") and ((pass as string) == "tiger") {
            return (nil, nil)
        }
        return (nil, fmt::errorf("password rejected for %q", c.user()))
    }, public_key_callback: function(c_1: ssh::ConnMetadata, pub_key_1: ssh::PublicKey) -> (&ssh::Permissions, Error) {
        if authorized_keys_map[(pub_key_1.marshal() as string)] {
            return (&ssh::Permissions { extensions: ({string: string}) { "pubkey-fp": ssh::fingerprint_sha256(pub_key_1) } }, nil)
        }
        return (nil, fmt::errorf("unknown public key for %q", c_1.user()))
    } }
    let (private_bytes, _tmp) = os::read_file("id_rsa")
    err = _tmp
    if err != nil {
        log::fatal("Failed to load private key: ", err)
    }
    let (private_, _tmp_1) = ssh::parse_private_key(private_bytes)
    err = _tmp_1
    if err != nil {
        log::fatal("Failed to parse private key: ", err)
    }
    config.add_host_key(private_)
    let (listener, _tmp_2) = net::listen("tcp", "0.0.0.0:2022")
    err = _tmp_2
    if err != nil {
        log::fatal("failed to listen for connection: ", err)
    }
    let (n_conn, _tmp_3) = listener.accept()
    err = _tmp_3
    if err != nil {
        log::fatal("failed to accept incoming connection: ", err)
    }
    let (conn, chans, reqs, _tmp_4) = ssh::new_server_conn(n_conn, config)
    err = _tmp_4
    if err != nil {
        log::fatal("failed to handshake: ", err)
    }
    log::printf("logged in with key %s", conn.permissions.extensions["pubkey-fp"])
    let wg: sync::WaitGroup = sync::WaitGroup {}
    defer wg.wait()
    wg.add(1)
    concurrently { function() {
        ssh::discard_requests(reqs)
        wg.done()
    }() }
    for new_channel in chans {
        if new_channel.channel_type() != "session" {
            new_channel.reject(ssh::UNKNOWN_CHANNEL_TYPE, "unknown channel type")
            continue
        }
        let (channel, requests, mutable err_2) = new_channel.accept()
        if err_2 != nil {
            log::fatalf("Could not accept channel: %v", err_2)
        }
        wg.add(1)
        concurrently { function(in: Channel<&ssh::Request>) {
                for req in in {
                    req.reply(req.type == "shell", nil)
                }
                wg.done()
            }(requests) }
        let term_1 = terminal::new_terminal(channel, "> ")
        wg.add(1)
        concurrently { function() {
            defer function() {
                channel.close()
                wg.done()
            }()
            loop {
                let (line, err_3) = term_1.read_line()
                if err_3 != nil {
                    break
                }
                fmt::println(line)
            }
        }() }
    }
}

export function example_server_config() {
    let algorithms = ssh::supported_algorithms()
    let (mutable authorized_keys_bytes, mutable err) = os::read_file("authorized_keys")
    if err != nil {
        log::fatalf("Failed to load authorized_keys, err: %v", err)
    }
    let mutable authorized_keys_map = ({string: boolean})::new()
    while authorized_keys_bytes.length() > 0 {
        let (pub_key, _, _, rest, mutable err_1) = ssh::parse_authorized_key(authorized_keys_bytes)
        if err_1 != nil {
            log::fatal(err_1)
        }
        authorized_keys_map[(pub_key.marshal() as string)] = true
        authorized_keys_bytes = rest
    }
    let config = &ssh::ServerConfig { Config: ssh::Config { key_exchanges: algorithms.key_exchanges, ciphers: algorithms.ciphers, ma_cs: algorithms.ma_cs }, public_key_auth_algorithms: algorithms.public_key_auths, public_key_callback: function(c: ssh::ConnMetadata, pub_key_1: ssh::PublicKey) -> (&ssh::Permissions, Error) {
        if authorized_keys_map[(pub_key_1.marshal() as string)] {
            return (&ssh::Permissions { extensions: ({string: string}) { "pubkey-fp": ssh::fingerprint_sha256(pub_key_1) } }, nil)
        }
        return (nil, fmt::errorf("unknown public key for %q", c.user()))
    } }
    let (private_bytes, _tmp) = os::read_file("id_rsa")
    err = _tmp
    if err != nil {
        log::fatal("Failed to load private key: ", err)
    }
    let (private_, _tmp_1) = ssh::parse_private_key(private_bytes)
    err = _tmp_1
    if err != nil {
        log::fatal("Failed to parse private key: ", err)
    }
    let (signer, _tmp_2) = ssh::new_signer_with_algorithms(assert_as<ssh::AlgorithmSigner>(private_), ([string]) { ssh::KEY_ALGO_RSASHA256, ssh::KEY_ALGO_RSASHA512 })
    err = _tmp_2
    if err != nil {
        log::fatal("Failed to create private key with restricted algorithms: ", err)
    }
    config.add_host_key(signer)
}

export function example_server_config_add_host_key() {
    let config = &ssh::ServerConfig { password_callback: function(c: ssh::ConnMetadata, pass: [byte]) -> (&ssh::Permissions, Error) {
        if (c.user() == "testuser") and ((pass as string) == "tiger") {
            return (nil, nil)
        }
        return (nil, fmt::errorf("password rejected for %q", c.user()))
    } }
    let (private_bytes, mutable err) = os::read_file("id_rsa")
    if err != nil {
        log::fatal("Failed to load private key: ", err)
    }
    let (private_, _tmp) = ssh::parse_private_key(private_bytes)
    err = _tmp
    if err != nil {
        log::fatal("Failed to parse private key: ", err)
    }
    let (signer, _tmp_1) = ssh::new_signer_with_algorithms(assert_as<ssh::AlgorithmSigner>(private_), ([string]) { ssh::KEY_ALGO_RSASHA256, ssh::KEY_ALGO_RSASHA512 })
    err = _tmp_1
    if err != nil {
        log::fatal("Failed to create private key with restricted algorithms: ", err)
    }
    config.add_host_key(signer)
}

export function example_client_config_host_key_callback() {
    let host = "hostname"
    let (file, mutable err) = os::open(filepath::join(os::getenv("HOME"), ".ssh", "known_hosts"))
    if err != nil {
        log::fatal(err)
    }
    defer file.close()
    let scanner = bufio::new_scanner(file)
    let mutable host_key: ssh::PublicKey = nil
    while scanner.scan() {
        let fields = strings::split(scanner.text(), " ")
        if fields.length() != 3 {
            continue
        }
        if strings::contains(fields[0], host) {
            let mutable err_1: Error = nil
            (host_key, _, _, _, err_1) = ssh::parse_authorized_key(scanner.bytes())
            if err_1 != nil {
                log::fatalf("error parsing %q: %v", fields[2], err_1)
            }
            break
        }
    }
    if host_key == nil {
        log::fatalf("no hostkey for %s", host)
    }
    let config = ssh::ClientConfig { user: os::getenv("USER"), host_key_callback: ssh::fixed_host_key(host_key) }
    (_, err) = ssh::dial("tcp", host + ":22", &config)
    log::println(err)
}

export function example_dial() {
    let host_key: ssh::PublicKey = nil
    let config = &ssh::ClientConfig { user: "username", auth: ([ssh::AuthMethod]) { ssh::password("yourpassword") }, host_key_callback: ssh::fixed_host_key(host_key) }
    let (client, mutable err) = ssh::dial("tcp", "yourserver.com:22", config)
    if err != nil {
        log::fatal("Failed to dial: ", err)
    }
    defer client.close()
    let (mutable session, _tmp) = client.new_session()
    err = _tmp
    if err != nil {
        log::fatal("Failed to create session: ", err)
    }
    defer session.close()
    let b: bytes::Buffer = bytes::Buffer {}
    session.stdout_field = &b
    {
        let mutable err_1 = session.run("/usr/bin/whoami")
        if err_1 != nil {
            log::fatal("Failed to run: " + err_1.error())
        }
    }
    fmt::println(b.string())
}

export function example_client_config() {
    let host_key: ssh::PublicKey = nil
    let (key, mutable err) = os::read_file("/home/user/.ssh/id_rsa")
    if err != nil {
        log::fatalf("unable to read private key: %v", err)
    }
    let (signer, _tmp) = ssh::parse_private_key(key)
    err = _tmp
    if err != nil {
        log::fatalf("unable to parse private key: %v", err)
    }
    let algorithms = ssh::supported_algorithms()
    let config = &ssh::ClientConfig { Config: ssh::Config { key_exchanges: algorithms.key_exchanges, ciphers: algorithms.ciphers, ma_cs: algorithms.ma_cs }, user: "username", auth: ([ssh::AuthMethod]) { ssh::public_keys(signer) }, host_key_callback: ssh::fixed_host_key(host_key), host_key_algorithms: algorithms.host_keys }
    let (client, _tmp_1) = ssh::dial("tcp", "yourserver.com:22", config)
    err = _tmp_1
    if err != nil {
        log::fatal("Failed to dial: ", err)
    }
    defer client.close()
}

export function example_public_keys() {
    let host_key: ssh::PublicKey = nil
    let (key, mutable err) = os::read_file("/home/user/.ssh/id_rsa")
    if err != nil {
        log::fatalf("unable to read private key: %v", err)
    }
    let (signer, _tmp) = ssh::parse_private_key(key)
    err = _tmp
    if err != nil {
        log::fatalf("unable to parse private key: %v", err)
    }
    let config = &ssh::ClientConfig { user: "user", auth: ([ssh::AuthMethod]) { ssh::public_keys(signer) }, host_key_callback: ssh::fixed_host_key(host_key) }
    let (client, _tmp_1) = ssh::dial("tcp", "host.com:22", config)
    err = _tmp_1
    if err != nil {
        log::fatalf("unable to connect: %v", err)
    }
    defer client.close()
}

export function example_keyboard_interactive() {
    let host_key: ssh::PublicKey = nil
    let stdin = bufio::new_reader(os::stdin)
    let sanitize = function(s: string) -> string {
        return strings::map(function(r: character) -> character {
            if unicode::is_control(r) and (r != '\n') {
                return -1
            }
            return r
        }, s)
    }
    let challenge = function(name: string, instruction: string, questions: [string], echos: [boolean]) -> ([string], Error) {
        if name != "" {
            fmt::println(sanitize(name))
        }
        if instruction != "" {
            fmt::println(sanitize(instruction))
        }
        let mutable answers = ([string])::with_length(questions.length())
        for (i, question) in questions {
            fmt::print(sanitize(question))
            if echos[i] {
                let (answer, err) = stdin.read_string('\n')
                if err != nil {
                    return (nil, err)
                }
                answers[i] = strings::trim_right(answer, "\r\n")
            } else {
                let (answer_1, err_1) = term::read_password((os::stdin.fd() as integer))
                fmt::println()
                if err_1 != nil {
                    return (nil, err_1)
                }
                answers[i] = (answer_1 as string)
            }
        }
        return (answers, nil)
    }
    let config = &ssh::ClientConfig { user: "user", auth: ([ssh::AuthMethod]) { ssh::keyboard_interactive(challenge) }, host_key_callback: ssh::fixed_host_key(host_key) }
    let (client, err_2) = ssh::dial("tcp", "host.com:22", config)
    if err_2 != nil {
        log::fatalf("unable to connect: %v", err_2)
    }
    defer client.close()
}

export function example_client_listen() {
    let host_key: ssh::PublicKey = nil
    let config = &ssh::ClientConfig { user: "username", auth: ([ssh::AuthMethod]) { ssh::password("password") }, host_key_callback: ssh::fixed_host_key(host_key) }
    let (conn, mutable err) = ssh::dial("tcp", "localhost:22", config)
    if err != nil {
        log::fatal("unable to connect: ", err)
    }
    defer conn.close()
    let (l, _tmp) = conn.listen("tcp", "0.0.0.0:8080")
    err = _tmp
    if err != nil {
        log::fatal("unable to register tcp forward: ", err)
    }
    defer l.close()
    http::serve(l, (function(resp: http::ResponseWriter, req: &http::Request) {
        fmt::fprintf(resp, "Hello world!\n")
    } as http::HandlerFunc))
}

export function example_session_request_pty() {
    let host_key: ssh::PublicKey = nil
    let config = &ssh::ClientConfig { user: "username", auth: ([ssh::AuthMethod]) { ssh::password("password") }, host_key_callback: ssh::fixed_host_key(host_key) }
    let (conn, mutable err) = ssh::dial("tcp", "localhost:22", config)
    if err != nil {
        log::fatal("unable to connect: ", err)
    }
    defer conn.close()
    let (session, _tmp) = conn.new_session()
    err = _tmp
    if err != nil {
        log::fatal("unable to create session: ", err)
    }
    defer session.close()
    let modes = ssh::TerminalModes { ssh::ECHO: 0, ssh::TTY_OP_ISPEED: 14400, ssh::TTY_OP_OSPEED: 14400 }
    {
        let mutable err_1 = session.request_pty("xterm", 40, 80, modes)
        if err_1 != nil {
            log::fatal("request for pseudo terminal failed: ", err_1)
        }
    }
    {
        let mutable err_2 = session.shell()
        if err_2 != nil {
            log::fatal("failed to start shell: ", err_2)
        }
    }
}

export function example_certificate_sign_cert() {
    let (private_key, mutable err) = rsa::generate_key(rand::reader, 3072)
    if err != nil {
        log::fatal("unable to generate RSA key: ", err)
    }
    let (public_key, _tmp) = ssh::new_public_key(&private_key.public_key)
    err = _tmp
    if err != nil {
        log::fatal("unable to get RSA public key: ", err)
    }
    let (ca_key, _tmp_1) = rsa::generate_key(rand::reader, 3072)
    err = _tmp_1
    if err != nil {
        log::fatal("unable to generate CA key: ", err)
    }
    let (signer, _tmp_2) = ssh::new_signer_from_key(ca_key)
    err = _tmp_2
    if err != nil {
        log::fatal("unable to generate signer from key: ", err)
    }
    let (mas, _tmp_3) = ssh::new_signer_with_algorithms(assert_as<ssh::AlgorithmSigner>(signer), ([string]) { ssh::KEY_ALGO_RSASHA256 })
    err = _tmp_3
    if err != nil {
        log::fatal("unable to create signer with algorithms: ", err)
    }
    let certificate = ssh::Certificate { key: public_key, cert_type: ssh::USER_CERT, valid_principals: ([string]) { "gopher" } }
    {
        let mutable err_1 = certificate.sign_cert(rand::reader, mas)
        if err_1 != nil {
            log::fatal("unable to sign certificate: ", err_1)
        }
    }
    fmt::println((ssh::marshal_authorized_key(&certificate) as string))
}
