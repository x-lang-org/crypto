// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package knownhosts implements a parser for the OpenSSH known_hosts
// host key database, and provides utility functions for writing
// OpenSSH compliant known_hosts files.

module knownhosts

import bufio
import bytes
import crypto.hmac
import crypto.rand
import crypto.sha1
import encoding.base64
import errors
import fmt
import io
import net
import os
import strings
import "golang.org/x/crypto/ssh"

struct Addr {
    host: string,
    port: string,
}

export function (a: &Addr).string() -> string {
    let mutable h = a.host
    if strings::contains(h, ":") {
        h = "[" + h + "]"
    }
    return h + ":" + a.port
}

interface Matcher {
    private function match(Addr) -> boolean
}

struct HostPattern {
    negate: boolean,
    addr: Addr,
}

export function (p: &HostPattern).string() -> string {
    let mutable n = ""
    if p.negate {
        n = "!"
    }
    return n + p.addr.string()
}

type HostPatterns = [HostPattern]

function (ps: HostPatterns).match(a: Addr) -> boolean {
    let mutable matched = false
    for p in ps {
        if not p.match(a) {
            continue
        }
        if p.negate {
            return false
        }
        matched = true
    }
    return matched
}

// See
// https://android.googlesource.com/platform/external/openssh/+/ab28f5495c85297e7a597c1ba62e996416da7c7e/addrmatch.c
// The matching of * has no regard for separators, unlike filesystem globs
function wildcard_match(mutable pat: [byte], mutable str: [byte]) -> boolean {
    loop {
        if pat.length() == 0 {
            return str.length() == 0
        }
        if str.length() == 0 {
            return false
        }
        if pat[0] == '*' {
            if pat.length() == 1 {
                return true
            }
            for j in 0..<str.length() {
                if wildcard_match(pat[1..], str[j..]) {
                    return true
                }
            }
            return false
        }
        if (pat[0] == '?') or (pat[0] == str[0]) {
            pat = pat[1..]
            str = str[1..]
        } else {
            return false
        }
    }
}

function (p: &HostPattern).match(a: Addr) -> boolean {
    return wildcard_match((p.addr.host as [byte]), (a.host as [byte])) and (p.addr.port == a.port)
}

struct KeyDBLine {
    cert: boolean,
    matcher: Matcher,
    known_key: KnownKey,
}

function serialize(k: ssh::PublicKey) -> string {
    return k.type() + " " + base64::std_encoding.encode_to_string(k.marshal())
}

function (l: &KeyDBLine).match(a: Addr) -> boolean {
    return l.matcher.match(a)
}

struct HostKeyDB {
    revoked: {string: &KnownKey},
    lines: [KeyDBLine],
}

function new_host_key_db() -> &HostKeyDB {
    let db = &HostKeyDB { revoked: ({string: &KnownKey})::new() }
    return db
}

function key_eq(a: ssh::PublicKey, b: ssh::PublicKey) -> boolean {
    return bytes::equal(a.marshal(), b.marshal())
}

// plainKeyBlob returns the serialized public portion of key: for a
// certificate this is the certified key, otherwise the key itself.
function plain_key_blob(key: ssh::PublicKey) -> string {
    {
        let (cert, ok) = try_as<&ssh::Certificate>(key)
        if ok {
            return (cert.key.marshal() as string)
        }
    }
    return (key.marshal() as string)
}

// IsHostAuthority can be used as a callback in ssh.CertChecker
export function (db: &HostKeyDB).is_host_authority(remote: ssh::PublicKey, address: string) -> boolean {
    let (h, p, err) = net::split_host_port(address)
    if err != nil {
        return false
    }
    let a = Addr { host: h, port: p }
    for l in db.lines {
        if l.cert and key_eq(l.known_key.key, remote) and l.match(a) {
            return true
        }
    }
    return false
}

// IsRevoked can be used as a callback in ssh.CertChecker
export function (db: &HostKeyDB).is_revoked(key: &ssh::Certificate) -> boolean {
    {
        let (_, ok) = db.revoked[plain_key_blob(key)]
        if ok {
            return true
        }
    }
    {
        let (_, ok_1) = db.revoked[plain_key_blob(key.signature_key)]
        if ok_1 {
            return true
        }
    }
    return false
}

const MARKER_CERT = "@cert-authority"

const MARKER_REVOKED = "@revoked"

function next_word(line_1: [byte]) -> (string, [byte]) {
    let i = bytes::index_any(line_1, "\t ")
    if i == -1 {
        return ((line_1 as string), nil)
    }
    return ((line_1[..<i] as string), trim_space(line_1[i..]))
}

function parse_line(mutable line_1: [byte]) -> (string, string, ssh::PublicKey, Error) {
    let mutable marker: string = ""
    _ = marker
    let mutable host: string = ""
    _ = host
    let mutable key: ssh::PublicKey = nil
    _ = key
    let mutable err: Error = nil
    _ = err
    {
        let (w, next) = next_word(line_1)
        if (w == MARKER_CERT) or (w == MARKER_REVOKED) {
            marker = w
            line_1 = next
        }
    }
    (host, line_1) = next_word(line_1)
    if (host.length() > 0) and (host[0] == '@') {
        return ("", "", nil, fmt::errorf("knownhosts: unexpected marker: %q", host))
    }
    if line_1.length() == 0 {
        return ("", "", nil, errors::new("knownhosts: missing host pattern"))
    }
    let (want_type, _tmp) = next_word(line_1)
    line_1 = _tmp
    if line_1.length() == 0 {
        return ("", "", nil, errors::new("knownhosts: missing key type pattern"))
    }
    let (key_blob, _) = next_word(line_1)
    let (key_bytes, _tmp_1) = base64::std_encoding.decode_string(key_blob)
    err = _tmp_1
    if err != nil {
        return ("", "", nil, err)
    }
    (key, err) = ssh::parse_public_key(key_bytes)
    if err != nil {
        return ("", "", nil, err)
    }
    if key.type() != want_type {
        return ("", "", nil, fmt::errorf("knownhosts: key type mismatch: found %q, want %q", key.type(), want_type))
    }
    return (marker, host, key, nil)
}

function (mutable db: &HostKeyDB).parse_line(line_1: [byte], filename: string, linenum: integer) -> Error {
    let (marker, pattern, key, mutable err) = parse_line(line_1)
    if err != nil {
        return err
    }
    if marker == MARKER_REVOKED {
        db.revoked[plain_key_blob(key)] = &KnownKey { key: key, filename: filename, line: linenum }
        return nil
    }
    let mutable entry = KeyDBLine { cert: marker == MARKER_CERT, known_key: KnownKey { filename: filename, line: linenum, key: key } }
    if pattern[0] == '|' {
        (entry.matcher, err) = new_hashed_host(pattern)
    } else {
        (entry.matcher, err) = new_hostname_matcher(pattern)
    }
    if err != nil {
        return err
    }
    db.lines = db.lines.appending(entry)
    return nil
}

function new_hostname_matcher(pattern: string) -> (Matcher, Error) {
    let mutable hps: HostPatterns = nil
    for p in strings::split(pattern, ",") {
        if p.length() == 0 {
            continue
        }
        let mutable a: Addr = Addr {}
        let mutable negate: boolean = false
        if p[0] == '!' {
            negate = true
            p = p[1..]
        }
        if p.length() == 0 {
            return (nil, errors::new("knownhosts: negation without following hostname"))
        }
        let mutable err: Error = nil
        if p[0] == '[' {
            (a.host, a.port, err) = net::split_host_port(p)
            if err != nil {
                return (nil, err)
            }
        } else {
            (a.host, a.port, err) = net::split_host_port(p)
            if err != nil {
                a.host = p
                a.port = "22"
            }
        }
        hps = hps.appending(HostPattern { negate: negate, addr: a })
    }
    return (hps, nil)
}

// KnownKey represents a key declared in a known_hosts file.
export struct KnownKey {
    export key: ssh::PublicKey `json:"Key" xml:"Key,xdefault"`,
    export filename: string `json:"Filename" xml:"Filename,xdefault"`,
    export line: integer `json:"Line" xml:"Line,xdefault"`,
}

export function (k: &KnownKey).string() -> string {
    return fmt::sprintf("%s:%d: %s", k.filename, k.line, serialize(k.key))
}

// KeyError is returned if we did not find the key in the host key
// database, or there was a mismatch.  Typically, in batch
// applications, this should be interpreted as failure. Interactive
// applications can offer an interactive prompt to the user.
export struct KeyError {
    export want: [KnownKey] `json:"Want" xml:"Want,xdefault"`,
}

export function (u: &KeyError).error() -> string {
    if u.want.length() == 0 {
        return "knownhosts: key is unknown"
    }
    return "knownhosts: key mismatch"
}

// RevokedError is returned if we found a key that was revoked.
export struct RevokedError {
    export revoked: KnownKey `json:"Revoked" xml:"Revoked,xdefault"`,
}

export function (r: &RevokedError).error() -> string {
    return "knownhosts: key is revoked"
}

// check checks a key against the host database. This should not be
// used for verifying certificates.
function (db: &HostKeyDB).check(address: string, remote: net::Addr, remote_key: ssh::PublicKey) -> Error {
    {
        let revoked = db.revoked[plain_key_blob(remote_key)]
        if revoked != nil {
            return &RevokedError { revoked: *revoked }
        }
    }
    let (host, port, err) = net::split_host_port(remote.string())
    if err != nil {
        return fmt::errorf("knownhosts: SplitHostPort(%s): %v", remote, err)
    }
    let mutable host_to_check = Addr { host: host, port: port }
    if address != "" {
        let (host_1, port_1, err_1) = net::split_host_port(address)
        if err_1 != nil {
            return fmt::errorf("knownhosts: SplitHostPort(%s): %v", address, err_1)
        }
        host_to_check = Addr { host: host_1, port: port_1 }
    }
    return db.check_addr(host_to_check, remote_key)
}

// checkAddr checks if we can find the given public key for the
// given address.  If we only find an entry for the IP address,
// or only the hostname, then this still succeeds.
function (db: &HostKeyDB).check_addr(a: Addr, remote_key: ssh::PublicKey) -> Error {
    let mutable key_err = &KeyError {}
    for l in db.lines {
        if not l.match(a) {
            continue
        }
        key_err.want = key_err.want.appending(l.known_key)
        if key_eq(l.known_key.key, remote_key) {
            return nil
        }
    }
    return key_err
}

// The Read function parses file contents. Lines that cannot be parsed are
// skipped, but if there are invalid lines and no valid ones, an error
// reporting the first invalid line is returned.
export function (db: &HostKeyDB).read(r: io::Reader, filename: string) -> Error {
    let scanner = bufio::new_scanner(r)
    let mutable first_err: Error = nil
    let mutable first_err_line = 0
    let mutable valid = 0
    let mutable line_num = 0
    while scanner.scan() {
        line_num += 1
        let mutable line_1 = scanner.bytes()
        line_1 = trim_space(line_1)
        if (line_1.length() == 0) or (line_1[0] == '#') {
            continue
        }
        {
            let err = db.parse_line(line_1, filename, line_num)
            if err != nil {
                if first_err == nil {
                    first_err = err
                    first_err_line = line_num
                }
                continue
            }
        }
        valid += 1
    }
    {
        let err_1 = scanner.err()
        if err_1 != nil {
            return err_1
        }
    }
    if (valid == 0) and (first_err != nil) {
        return fmt::errorf("knownhosts: %s: no valid entries, line %d: %w", filename, first_err_line, first_err)
    }
    return nil
}

// New creates a host key callback from the given OpenSSH host key
// files. The returned callback is for use in
// ssh.ClientConfig.HostKeyCallback. By preference, the key check
// operates on the hostname if available, i.e. if a server changes its
// IP address, the host key check will still succeed, even though a
// record of the new IP address is not available. Lines that cannot be
// parsed are skipped, but an error is returned if a file contains invalid
// lines and no valid ones.
export function new(files: [string]...) -> (ssh::HostKeyCallback, Error) {
    let db = new_host_key_db()
    for fn in files {
        let (f, err) = os::open(fn)
        if err != nil {
            return (nil, err)
        }
        defer f.close()
        {
            let err_1 = db.read(f, fn)
            if err_1 != nil {
                return (nil, err_1)
            }
        }
    }
    let mutable cert_checker: ssh::CertChecker = ssh::CertChecker {}
    cert_checker.is_host_authority = db.is_host_authority
    cert_checker.is_revoked = db.is_revoked
    cert_checker.host_key_fallback = db.check
    return (cert_checker.check_host_key, nil)
}

// Normalize normalizes an address into the form used in known_hosts. Supports
// IPv4, hostnames, bracketed IPv6. Any other non-standard formats are returned
// with minimal transformation.
export function normalize(address: string) -> string {
    const DEFAULT_SSH_PORT = "22"
    let (mutable host, mutable port, err) = net::split_host_port(address)
    if err != nil {
        host = address
        port = DEFAULT_SSH_PORT
    }
    if strings::has_prefix(host, "[") and strings::has_suffix(host, "]") {
        host = host[1..<host.length() - 1]
    }
    if port == DEFAULT_SSH_PORT {
        return host
    }
    return "[" + host + "]:" + port
}

// Line returns a line to add append to the known_hosts files.
export function line(addresses: [string], key: ssh::PublicKey) -> string {
    let mutable trimmed: [string] = nil
    for a in addresses {
        trimmed = trimmed.appending(normalize(a))
    }
    return strings::join(trimmed, ",") + " " + serialize(key)
}

// HashHostname hashes the given hostname. The hostname is not
// normalized before hashing.
export function hash_hostname(hostname: string) -> string {
    let salt = ([byte])::with_length(sha1::SIZE)
    let (_, err) = rand::read(salt)
    if err != nil {
        panic(fmt::sprintf("crypto/rand failure %v", err))
    }
    let hash = hash_host(hostname, salt)
    return encode_hash(SHA1_HASH_TYPE, salt, hash)
}

function decode_hash(encoded: string) -> (string, [byte], [byte], Error) {
    let mutable hash_type: string = ""
    _ = hash_type
    let mutable salt: [byte] = nil
    _ = salt
    let mutable hash: [byte] = nil
    _ = hash
    let mutable err: Error = nil
    _ = err
    if (encoded.length() == 0) or (encoded[0] != '|') {
        err = errors::new("knownhosts: hashed host must start with '|'")
        return (hash_type, salt, hash, err)
    }
    let components = strings::split(encoded, "|")
    if components.length() != 4 {
        err = fmt::errorf("knownhosts: got %d components, want 3", components.length())
        return (hash_type, salt, hash, err)
    }
    hash_type = components[1]
    {
        (salt, err) = base64::std_encoding.decode_string(components[2])
        if err != nil {
            return (hash_type, salt, hash, err)
        }
    }
    {
        (hash, err) = base64::std_encoding.decode_string(components[3])
        if err != nil {
            return (hash_type, salt, hash, err)
        }
    }
    return (hash_type, salt, hash, err)
}

function encode_hash(typ: string, salt: [byte], hash: [byte]) -> string {
    return strings::join(([string]) { "", typ, base64::std_encoding.encode_to_string(salt), base64::std_encoding.encode_to_string(hash) }, "|")
}

// See https://android.googlesource.com/platform/external/openssh/+/ab28f5495c85297e7a597c1ba62e996416da7c7e/hostfile.c#120
function hash_host(hostname: string, salt: [byte]) -> [byte] {
    let mac = hmac::new(sha1::new, salt)
    mac.write((hostname as [byte]))
    return mac.sum(nil)
}

struct HashedHost {
    salt: [byte],
    hash: [byte],
}

const SHA1_HASH_TYPE = "1"

function new_hashed_host(encoded: string) -> (&HashedHost, Error) {
    let (typ, salt, hash, err) = decode_hash(encoded)
    if err != nil {
        return (nil, err)
    }
    if typ != SHA1_HASH_TYPE {
        return (nil, fmt::errorf("knownhosts: got hash type %s, must be '1'", typ))
    }
    return (&HashedHost { salt: salt, hash: hash }, nil)
}

function (h: &HashedHost).match(a: Addr) -> boolean {
    return bytes::equal(hash_host(normalize(a.string()), h.salt), h.hash)
}

// trimSpace removes leading and trailing ASCII space and tab.
function trim_space(in: [byte]) -> [byte] {
    return bytes::trim(in, " \t")
}
