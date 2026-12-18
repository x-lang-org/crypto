// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module knownhosts

import bytes
import crypto.ed25519
import crypto.rand
import encoding.base64
import fmt
import net
import reflect
import strings
import testing
import "golang.org/x/crypto/ssh"

const ED_KEY_STR = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGBAarftlLeoyf+v+nVchEZII/vna2PCV8FaX4vsF5BX"

const DSA_KEY_STR = "ssh-dss AAAAB3NzaC1kc3MAAACBAP1/U4EddRIpUt9KnC7s5Of2EbdSPO9EAMMeP4C2USZpRV1AIlH7WT2NWPq/xfW6MPbLm1Vs14E7gB00b/JmYLdrmVClpJ+f6AR7ECLCT7up1/63xhv4O1fnxqimFQ8E+4P208UewwI1VBNaFpEy9nXzrith1yrv8iIDGZ3RSAHHAAAAFQCXYFCPFSMLzLKSuYKi64QL8Fgc9QAAAIEA9+GghdabPd7LvKtcNrhXuXmUr7v6OuqC+VdMCz0HgmdRWVeOutRZT+ZxBxCBgLRJFnEj6EwoFhO3zwkyjMim4TwWeotUfI0o4KOuHiuzpnWRbqN/C/ohNWLx+2J6ASQ7zKTxvqhRkImog9/hWuWfBpKLZl6Ae1UlZAFMO/7PSSoAAACBAPZwRh7RHMh3DL1qX3E2xOxvV8UMqqaw4u1z3G81b/6rkFbKjjQS/2zU1W0r3jSKt0P+xUjRZbpbBSHy6ZA8Xb2Ow/k1q0Z+RgjN0hXBpPMH1eD41i/QFsjj7b+Kg/ot8GlhFGH7X3kfQ/Vnh+BA3ieCbg2YkwBPqfABwg0Ow+wq"

const ALTERNATE_ED_KEY_STR = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIXffBYeYL+WVzVru8npl5JHt2cjlr4ornFTWzoij9sx"

const EC_KEY_STR = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBNLCu01+wpXe3xB5olXCN4SqU2rQu0qjSRKJO4Bg+JRCPU+ENcgdA5srTU8xYDz/GEa4dzK5ldPw4J/gZgSXCMs="

let mutable ec_key: ssh::PublicKey
let mutable alternate_ed_key: ssh::PublicKey
let mutable ed_key: ssh::PublicKey

let test_addr = &net::TCPAddr { ip: net::IP { 198, 41, 30, 196 }, port: 22 }

let test_addr6 = &net::TCPAddr { ip: net::IP { 198, 41, 30, 196, 1, 2, 3, 4, 1, 2, 3, 4, 1, 2, 3, 4 }, port: 22 }

function init() {
    let mutable err: Error = nil
    (ec_key, _, _, _, err) = ssh::parse_authorized_key((EC_KEY_STR as [byte]))
    if err != nil {
        panic(err)
    }
    (ed_key, _, _, _, err) = ssh::parse_authorized_key((ED_KEY_STR as [byte]))
    if err != nil {
        panic(err)
    }
    (alternate_ed_key, _, _, _, err) = ssh::parse_authorized_key((ALTERNATE_ED_KEY_STR as [byte]))
    if err != nil {
        panic(err)
    }
}

function test_db(t: &testing::T, s: string) -> &HostKeyDB {
    let db = new_host_key_db()
    {
        let err = db.read(bytes::new_buffer_string(s), "testdb")
        if err != nil {
            t.fatalf("Read: %v", err)
        }
    }
    return db
}

export function test_revoked(t: &testing::T) {
    let db = test_db(t, "\n\n@revoked * " + ED_KEY_STR + "\n")
    let want = &RevokedError { revoked: KnownKey { key: ed_key, filename: "testdb", line: 3 } }
    {
        let err = db.check("", &net::TCPAddr { port: 42 }, ed_key)
        if err == nil {
            t.fatal("no error for revoked key")
        } else if not reflect::deep_equal(want, err) {
            t.fatalf("got %#v, want %#v", want, err)
        }
    }
}

export function test_host_authority(t: &testing::T) {
    for m in ([struct { authority_for: string, address: string, good: boolean }]) { struct { authority_for: string, address: string, good: boolean } { authority_for: "localhost", address: "localhost:22", good: true }, struct { authority_for: string, address: string, good: boolean } { authority_for: "localhost", address: "localhost", good: false }, struct { authority_for: string, address: string, good: boolean } { authority_for: "localhost", address: "localhost:1234", good: false }, struct { authority_for: string, address: string, good: boolean } { authority_for: "[localhost]:1234", address: "localhost:1234", good: true }, struct { authority_for: string, address: string, good: boolean } { authority_for: "[localhost]:1234", address: "localhost:22", good: false }, struct { authority_for: string, address: string, good: boolean } { authority_for: "[localhost]:1234", address: "localhost", good: false } } {
        let db = test_db(t, "@cert-authority " + m.authority_for + " " + ED_KEY_STR)
        {
            let ok = db.is_host_authority(db.lines[0].known_key.key, m.address)
            if ok != m.good {
                t.errorf("IsHostAuthority: authority %s, address %s, wanted good = %v, got good = %v", m.authority_for, m.address, m.good, ok)
            }
        }
    }
}

export function test_bracket(t: &testing::T) {
    let db = test_db(t, "[git.eclipse.org]:29418,[198.41.30.196]:29418 " + ED_KEY_STR)
    {
        let err = db.check("git.eclipse.org:29418", &net::TCPAddr { ip: net::IP { 198, 41, 30, 196 }, port: 29418 }, ed_key)
        if err != nil {
            t.errorf("got error %v, want none", err)
        }
    }
    {
        let err_1 = db.check("git.eclipse.org:29419", &net::TCPAddr { port: 42 }, ed_key)
        if err_1 == nil {
            t.fatalf("no error for unknown address")
        } else {
            {
                let (ke, ok) = try_as<&KeyError>(err_1)
                if not ok {
                    t.fatalf("got type %T, want *KeyError", err_1)
                } else if ke.want.length() > 0 {
                    t.fatalf("got Want %v, want []", ke.want)
                }
            }
        }
    }
}

export function test_new_key_type(t: &testing::T) {
    let str = fmt::sprintf("%s %s", test_addr, ED_KEY_STR)
    let db = test_db(t, str)
    {
        let err = db.check("", test_addr, ec_key)
        if err == nil {
            t.fatalf("no error for unknown address")
        } else {
            {
                let (ke, ok) = try_as<&KeyError>(err)
                if not ok {
                    t.fatalf("got type %T, want *KeyError", err)
                } else if ke.want.length() == 0 {
                    t.fatalf("got empty KeyError.Want")
                }
            }
        }
    }
}

export function test_same_key_type(t: &testing::T) {
    let str = fmt::sprintf("%s %s", test_addr, ED_KEY_STR)
    let db = test_db(t, str)
    {
        let err = db.check("", test_addr, alternate_ed_key)
        if err == nil {
            t.fatalf("no error for unknown address")
        } else {
            {
                let (ke, ok) = try_as<&KeyError>(err)
                if not ok {
                    t.fatalf("got type %T, want *KeyError", err)
                } else if ke.want.length() == 0 {
                    t.fatalf("got empty KeyError.Want")
                } else {
                    {
                        let (got, want) = (ke.want[0].key.marshal(), ed_key.marshal())
                        if not bytes::equal(got, want) {
                            t.fatalf("got key %q, want %q", got, want)
                        }
                    }
                }
            }
        }
    }
}

export function test_ip_address(t: &testing::T) {
    let str = fmt::sprintf("%s %s", test_addr, ED_KEY_STR)
    let db = test_db(t, str)
    {
        let err = db.check("", test_addr, ed_key)
        if err != nil {
            t.errorf("got error %q, want none", err)
        }
    }
}

export function test_i_pv6_address(t: &testing::T) {
    let str = fmt::sprintf("%s %s", test_addr6, ED_KEY_STR)
    let db = test_db(t, str)
    {
        let err = db.check("", test_addr6, ed_key)
        if err != nil {
            t.errorf("got error %q, want none", err)
        }
    }
}

export function test_basic(t: &testing::T) {
    let str = fmt::sprintf("#comment\n\nserver.org,%s %s\notherhost %s", test_addr, ED_KEY_STR, EC_KEY_STR)
    let db = test_db(t, str)
    {
        let err = db.check("server.org:22", test_addr, ed_key)
        if err != nil {
            t.errorf("got error %v, want none", err)
        }
    }
    let want = KnownKey { key: ed_key, filename: "testdb", line: 3 }
    {
        let err_1 = db.check("server.org:22", test_addr, ec_key)
        if err_1 == nil {
            t.errorf("succeeded, want KeyError")
        } else {
            {
                let (ke, ok) = try_as<&KeyError>(err_1)
                if not ok {
                    t.errorf("got %T, want *KeyError", err_1)
                } else if ke.want.length() != 1 {
                    t.errorf("got %v, want 1 entry", ke)
                } else if not reflect::deep_equal(ke.want[0], want) {
                    t.errorf("got %v, want %v", ke.want[0], want)
                }
            }
        }
    }
}

export function test_host_name_precedence(t: &testing::T) {
    let evil_addr = &net::TCPAddr { ip: net::IP { 66, 66, 66, 66 }, port: 22 }
    let str = fmt::sprintf("server.org,%s %s\nevil.org,%s %s", test_addr, ED_KEY_STR, evil_addr, EC_KEY_STR)
    let db = test_db(t, str)
    {
        let err = db.check("server.org:22", evil_addr, ec_key)
        if err == nil {
            t.errorf("check succeeded")
        } else {
            {
                let (_, ok) = try_as<&KeyError>(err)
                if not ok {
                    t.errorf("got %T, want *KeyError", err)
                }
            }
        }
    }
}

export function test_negate(t: &testing::T) {
    let str = fmt::sprintf("%s,!server.org %s", test_addr, ED_KEY_STR)
    let db = test_db(t, str)
    {
        let err = db.check("server.org:22", test_addr, ec_key)
        if err == nil {
            t.errorf("succeeded")
        } else {
            {
                let (ke, ok) = try_as<&KeyError>(err)
                if not ok {
                    t.errorf("got error type %T, want *KeyError", err)
                } else if ke.want.length() != 0 {
                    t.errorf("got expected keys %d (first of type %s), want []", ke.want.length(), ke.want[0].key.type())
                }
            }
        }
    }
}

export function test_wildcard(t: &testing::T) {
    let str = fmt::sprintf("server*.domain %s", ED_KEY_STR)
    let db = test_db(t, str)
    let want = &KeyError { want: ([KnownKey]) { KnownKey { filename: "testdb", line: 1, key: ed_key } } }
    let got = db.check("server.domain:22", &net::TCPAddr {}, ec_key)
    if not reflect::deep_equal(got, want) {
        t.errorf("got %s, want %s", got, want)
    }
}

export function test_line(t: &testing::T) {
    for (in, want) in ({string: string}) { "server.org": "server.org " + ED_KEY_STR, "server.org:22": "server.org " + ED_KEY_STR, "server.org:23": "[server.org]:23 " + ED_KEY_STR, "[c629:1ec4:102:304:102:304:102:304]:22": "c629:1ec4:102:304:102:304:102:304 " + ED_KEY_STR, "[c629:1ec4:102:304:102:304:102:304]:23": "[c629:1ec4:102:304:102:304:102:304]:23 " + ED_KEY_STR } {
        {
            let got = line(([string]) { in }, ed_key)
            if got != want {
                t.errorf("Line(%q) = %q, want %q", in, got, want)
            }
        }
    }
}

export function test_wildcard_match(t: &testing::T) {
    for c in ([struct { pat: string, str: string, want: boolean }]) { struct { pat: string, str: string, want: boolean } { pat: "a?b", str: "abb", want: true }, struct { pat: string, str: string, want: boolean } { pat: "ab", str: "abc", want: false }, struct { pat: string, str: string, want: boolean } { pat: "abc", str: "ab", want: false }, struct { pat: string, str: string, want: boolean } { pat: "a*b", str: "axxxb", want: true }, struct { pat: string, str: string, want: boolean } { pat: "a*b", str: "axbxb", want: true }, struct { pat: string, str: string, want: boolean } { pat: "a*b", str: "axbxbc", want: false }, struct { pat: string, str: string, want: boolean } { pat: "a*?", str: "axbxc", want: true }, struct { pat: string, str: string, want: boolean } { pat: "a*b*", str: "axxbxxxxxx", want: true }, struct { pat: string, str: string, want: boolean } { pat: "a*b*c", str: "axxbxxxxxxc", want: true }, struct { pat: string, str: string, want: boolean } { pat: "a*b*?", str: "axxbxxxxxxc", want: true }, struct { pat: string, str: string, want: boolean } { pat: "a*b*z", str: "axxbxxbxxxz", want: true }, struct { pat: string, str: string, want: boolean } { pat: "a*b*z", str: "axxbxxzxxxz", want: true }, struct { pat: string, str: string, want: boolean } { pat: "a*b*z", str: "axxbxxzxxx", want: false } } {
        let got = wildcard_match((c.pat as [byte]), (c.str as [byte]))
        if got != c.want {
            t.errorf("wildcardMatch(%q, %q) = %v, want %v", c.pat, c.str, got, c.want)
        }
    }
}

export function test_revoked_ca(t: &testing::T) {
    let (_, ca_priv, mutable err) = ed25519::generate_key(rand::reader)
    if err != nil {
        t.fatal(err)
    }
    let (ca_signer, _tmp) = ssh::new_signer_from_key(ca_priv)
    err = _tmp
    if err != nil {
        t.fatal(err)
    }
    let ca_key = ca_signer.public_key()
    let (_, host_priv, _tmp_1) = ed25519::generate_key(rand::reader)
    err = _tmp_1
    if err != nil {
        t.fatal(err)
    }
    let (host_key, _tmp_2) = ssh::new_public_key(host_priv.public())
    err = _tmp_2
    if err != nil {
        t.fatal(err)
    }
    let cert = &ssh::Certificate { cert_type: ssh::HOST_CERT, key: host_key, valid_before: ssh::CERT_TIME_INFINITY, valid_principals: ([string]) { "server.org" } }
    {
        let mutable err_1 = cert.sign_cert(rand::reader, ca_signer)
        if err_1 != nil {
            t.fatal(err_1)
        }
    }
    let ca_line = "ssh-ed25519 " + serialize(ca_key)["ssh-ed25519 ".length()..]
    let known_hosts_data = "@revoked server.org " + ca_line + "\n" + "@cert-authority server.org " + ca_line + "\n"
    let db = test_db(t, known_hosts_data)
    if not db.is_revoked(cert) {
        t.error("IsRevoked returned false for certificate signed by revoked CA")
    }
}

export function test_revoked_certified_key(t: &testing::T) {
    let (_, ca_priv, mutable err) = ed25519::generate_key(rand::reader)
    if err != nil {
        t.fatal(err)
    }
    let (ca_signer, _tmp) = ssh::new_signer_from_key(ca_priv)
    err = _tmp
    if err != nil {
        t.fatal(err)
    }
    let (_, host_priv, _tmp_1) = ed25519::generate_key(rand::reader)
    err = _tmp_1
    if err != nil {
        t.fatal(err)
    }
    let (host_key, _tmp_2) = ssh::new_public_key(host_priv.public())
    err = _tmp_2
    if err != nil {
        t.fatal(err)
    }
    let sign_cert = function(serial: uint64, principal: string) -> &ssh::Certificate {
        let cert = &ssh::Certificate { cert_type: ssh::HOST_CERT, key: host_key, serial: serial, valid_before: ssh::CERT_TIME_INFINITY, valid_principals: ([string]) { principal } }
        {
            let err_1 = cert.sign_cert(rand::reader, ca_signer)
            if err_1 != nil {
                t.fatal(err_1)
            }
        }
        return cert
    }
    let cert_1 = sign_cert(1, "server.org")
    let mutable db = test_db(t, "@revoked server.org " + serialize(host_key) + "\n" + "@cert-authority server.org " + serialize(ca_signer.public_key()) + "\n")
    if not db.is_revoked(cert_1) {
        t.error("IsRevoked returned false for certificate with revoked certified key")
    }
    db = test_db(t, "@revoked server.org " + serialize(cert_1) + "\n")
    {
        let mutable err_2 = db.check("server.org:22", test_addr, host_key)
        if err_2 == nil {
            t.error("no error for plain key revoked via certificate")
        } else {
            {
                let (_, ok) = try_as<&RevokedError>(err_2)
                if not ok {
                    t.errorf("got %T (%v), want *RevokedError", err_2, err_2)
                }
            }
        }
    }
    let sibling = sign_cert(2, "other.org")
    db = test_db(t, "@revoked * " + serialize(cert_1) + "\n" + "@cert-authority * " + serialize(ca_signer.public_key()) + "\n")
    if not db.is_revoked(sibling) {
        t.error("IsRevoked returned false for sibling certificate of a revoked certificate")
    }
}

const TEST_HOSTNAME = "hostname"

// generated with keygen -H -f
const ENCODED_TEST_HOSTNAME_HASH = "|1|IHXZvQMvTcZTUU29+2vXFgx8Frs=|UGccIWfRVDwilMBnA3WJoRAC75Y="

export function test_host_hash(t: &testing::T) {
    test_host_hash_1(t, TEST_HOSTNAME, ENCODED_TEST_HOSTNAME_HASH)
}

export function test_hash_list(t: &testing::T) {
    let encoded = hash_hostname(TEST_HOSTNAME)
    test_host_hash_1(t, TEST_HOSTNAME, encoded)
}

function test_host_hash_1(t: &testing::T, hostname: string, encoded: string) {
    let (typ, salt, hash, err) = decode_hash(encoded)
    if err != nil {
        t.fatalf("decodeHash: %v", err)
    }
    {
        let got = encode_hash(typ, salt, hash)
        if got != encoded {
            t.errorf("got encoding %s want %s", got, encoded)
        }
    }
    if typ != SHA1_HASH_TYPE {
        t.fatalf("got hash type %q, want %q", typ, SHA1_HASH_TYPE)
    }
    let got_1 = hash_host(hostname, salt)
    if not bytes::equal(got_1, hash) {
        t.errorf("got hash %x want %x", got_1, hash)
    }
}

export function test_normalize(t: &testing::T) {
    for (in, want) in ({string: string}) { "127.0.0.1": "127.0.0.1", "127.0.0.1:22": "127.0.0.1", "[127.0.0.1]:22": "127.0.0.1", "[127.0.0.1]:23": "[127.0.0.1]:23", "127.0.0.1:23": "[127.0.0.1]:23", "[a.b.c]:22": "a.b.c", "[a.b.c]:23": "[a.b.c]:23", "abcd::abcd:abcd:abcd": "abcd::abcd:abcd:abcd", "[abcd::abcd:abcd:abcd]": "abcd::abcd:abcd:abcd", "[abcd::abcd:abcd:abcd]:22": "abcd::abcd:abcd:abcd", "[abcd::abcd:abcd:abcd]:23": "[abcd::abcd:abcd:abcd]:23", "2001:db8::1": "2001:db8::1", "2001:db8::1:22": "2001:db8::1:22", "[2001:db8::1]:22": "2001:db8::1", "2001:db8::1:2200": "2001:db8::1:2200", "a.b.c.d.com:2200": "[a.b.c.d.com]:2200", "2001::db8:1": "2001::db8:1", "2001::db8:1:22": "2001::db8:1:22", "2001::db8:1:2200": "2001::db8:1:2200" } {
        let got = normalize(in)
        if got != want {
            t.errorf("Normalize(%q) = %q, want %q", in, got, want)
        }
    }
}

export function test_hashed_hostkey_check(t: &testing::T) {
    let str = fmt::sprintf("%s %s", hash_hostname(TEST_HOSTNAME), ED_KEY_STR)
    let db = test_db(t, str)
    {
        let err = db.check(TEST_HOSTNAME + ":22", test_addr, ed_key)
        if err != nil {
            t.errorf("check(%s): %v", TEST_HOSTNAME, err)
        }
    }
    let want = &KeyError { want: ([KnownKey]) { KnownKey { filename: "testdb", line: 1, key: ed_key } } }
    {
        let got = db.check(TEST_HOSTNAME + ":22", test_addr, alternate_ed_key)
        if not reflect::deep_equal(got, want) {
            t.errorf("got error %v, want %v", got, want)
        }
    }
}

export function test_issue36126(t: &testing::T) {
    let str = fmt::sprintf("server.org,%s %s\nserver.org,%s %s", test_addr, ED_KEY_STR, test_addr, ALTERNATE_ED_KEY_STR)
    let db = test_db(t, str)
    {
        let err = db.check("server.org:22", test_addr, ed_key)
        if err != nil {
            t.errorf("should have passed the check, got %v", err)
        }
    }
    {
        let err_1 = db.check("server.org:22", test_addr, alternate_ed_key)
        if err_1 != nil {
            t.errorf("should have passed the check, got %v", err_1)
        }
    }
}

export function test_unicode_space(t: &testing::T) {
    let line_1 = fmt::sprintf("server.org %s  %s", ed_key.type(), base64::std_encoding.encode_to_string(ed_key.marshal()))
    {
        let (_, _, _, err) = parse_line((line_1 as [byte]))
        if err == nil {
            t.fatal("parseLine succeeded on line with Unicode space, expected error due to strict ASCII parsing")
        }
    }
}

export function test_unicode_space_trimming(t: &testing::T) {
    const UNICODE_SPACE = " "
    let line_1 = fmt::sprintf("%sserver.org %s", UNICODE_SPACE, ED_KEY_STR)
    let db = new_host_key_db()
    let err = db.read(bytes::new_buffer_string(line_1), "testdb")
    if err != nil {
        t.fatalf("Read failed: %v", err)
    }
    let lines = db.lines
    if lines.length() != 1 {
        t.fatalf("Expected 1 line, got %d", lines.length())
    }
    let clean_addr = Addr { host: "server.org", port: "22" }
    let dirty_addr = Addr { host: UNICODE_SPACE + "server.org", port: "22" }
    if lines[0].match(clean_addr) {
        t.errorf("Matched clean host 'server.org', implying Unicode space was trimmed")
    }
    if not lines[0].match(dirty_addr) {
        t.errorf("Did not match dirty host, implying parsing issue")
    }
}

export function test_key_type_mismatch(t: &testing::T) {
    let line_1 = fmt::sprintf("server.org ssh-rsa %s", base64::std_encoding.encode_to_string(ed_key.marshal()))
    let (_, _, _, err) = parse_line((line_1 as [byte]))
    if err == nil {
        t.fatal("parseLine succeeded on line with key type mismatch, expected error")
    }
    let expected_err = "knownhosts: key type mismatch: found \"ssh-ed25519\", want \"ssh-rsa\""
    if not strings::contains(err.error(), expected_err) {
        t.fatalf("got error %q, want to contain %q", err.error(), expected_err)
    }
}

export function test_multiple_markers(t: &testing::T) {
    let line_double = fmt::sprintf("@cert-authority @revoked server.org %s %s", ed_key.type(), base64::std_encoding.encode_to_string(ed_key.marshal()))
    let (_, _, _, mutable err) = parse_line((line_double as [byte]))
    if err == nil {
        t.fatal("parseLine succeeded on line with multiple markers, expected error")
    }
    let expected_error = "unexpected marker"
    if not strings::contains(err.error(), expected_error) {
        t.errorf("got error %q, want it to contain %q", err.error(), expected_error)
    }
    let line_unknown = fmt::sprintf("@unknown-marker server.org %s %s", ed_key.type(), base64::std_encoding.encode_to_string(ed_key.marshal()))
    (_, _, _, err) = parse_line((line_unknown as [byte]))
    if err == nil {
        t.fatal("parseLine succeeded on line with unknown marker, expected error")
    }
    if not strings::contains(err.error(), expected_error) {
        t.errorf("got error %q, want it to contain %q", err.error(), expected_error)
    }
}

export function test_unknown_marker(t: &testing::T) {
    let line_1 = fmt::sprintf("@unknown-marker server.org %s %s", ed_key.type(), base64::std_encoding.encode_to_string(ed_key.marshal()))
    let (_, _, _, err) = parse_line((line_1 as [byte]))
    if err == nil {
        t.fatal("parseLine succeeded on line with unknown marker, expected error")
    }
    let expected_error = "unexpected marker"
    if not strings::contains(err.error(), expected_error) {
        t.errorf("got error %q, want it to contain %q", err.error(), expected_error)
    }
}

export function test_read_skips_invalid_lines(t: &testing::T) {
    let ed_key_blob = base64::std_encoding.encode_to_string(ed_key.marshal())
    let invalid = ([string]) { "server.org", "server.org ssh-ed25519", "server.org ssh-ed25519 !!!", "server.org ssh-rsa " + ed_key_blob, "server.org ssh-unknown " + ed_key_blob, "@unknown-marker server.org " + ED_KEY_STR, "@cert-authority @revoked server.org " + ED_KEY_STR, "@revoked * " + DSA_KEY_STR, "@cert-authority * " + DSA_KEY_STR, "server.org " + DSA_KEY_STR, "|1|bad|hash " + ED_KEY_STR, "[server.org " + ED_KEY_STR }
    let input = strings::join(invalid, "\n") + "\nserver.org " + ED_KEY_STR + "\n"
    let db = new_host_key_db()
    {
        let err = db.read(strings::new_reader(input), "testdb")
        if err != nil {
            t.fatalf("Read: %v", err)
        }
    }
    if db.revoked.length() != 0 {
        t.errorf("got %d revoked keys, want 0", db.revoked.length())
    }
    if db.lines.length() != 1 {
        t.fatalf("got %d lines, want 1", db.lines.length())
    }
    {
        let (got, want) = (db.lines[0].known_key.line, invalid.length() + 1)
        if got != want {
            t.errorf("got line %d, want %d", got, want)
        }
    }
    {
        let err_1 = db.check("server.org:22", test_addr, ed_key)
        if err_1 != nil {
            t.errorf("check: %v", err_1)
        }
    }
}

export function test_read_no_valid_lines(t: &testing::T) {
    let input = "# comment\n\nserver.org " + DSA_KEY_STR + "\nserver.org ssh-ed25519 !!!\n"
    let mutable db = new_host_key_db()
    let err = db.read(strings::new_reader(input), "testdb")
    if err == nil {
        t.fatal("Read succeeded with no valid lines, expected error")
    }
    {
        let want = "knownhosts: testdb: no valid entries, line 3: "
        if not strings::has_prefix(err.error(), want) {
            t.errorf("got error %q, want prefix %q", err.error(), want)
        }
    }
    db = new_host_key_db()
    {
        let err_1 = db.read(strings::new_reader("# comment\n\n"), "testdb")
        if err_1 != nil {
            t.errorf("Read of file without entries: %v", err_1)
        }
    }
    db = new_host_key_db()
    {
        let err_2 = db.read(strings::new_reader("@revoked * " + ED_KEY_STR + "\n" + input), "testdb")
        if err_2 != nil {
            t.errorf("Read with a valid revoked line: %v", err_2)
        }
    }
}
