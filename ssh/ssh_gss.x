// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import encoding.asn1
import errors

let mutable krb5_oid: [byte]

function init() {
    (krb5_oid, _) = asn1::marshal(krb5_mesh)
}

// GSSAPIClient provides the API to plug-in GSSAPI authentication for client logins.
export interface GSSAPIClient {
    function init_sec_context(target: string, token: [byte], is_gss_deleg_creds: boolean) -> ([byte], boolean, Error)
    function get_mic(mic_filed: [byte]) -> ([byte], Error)
    function delete_sec_context() -> Error
}

// GSSAPIServer provides the API to plug in GSSAPI authentication for server logins.
export interface GSSAPIServer {
    function accept_sec_context(token: [byte]) -> ([byte], string, boolean, Error)
    function verify_mic(mic_field: [byte], mic_token: [byte]) -> Error
    function delete_sec_context() -> Error
}

// OpenSSH supports Kerberos V5 mechanism only for GSS-API authentication,
// so we also support the krb5 mechanism only.
// See RFC 1964 section 1.
let krb5_mesh = asn1::ObjectIdentifier { 1, 2, 840, 113554, 1, 2, 2 }

// The GSS-API authentication method is initiated when the client sends an SSH_MSG_USERAUTH_REQUEST
// See RFC 4462 section 3.2.
struct UserAuthRequestGSSAPI {
    export n: uint32 `json:"N" xml:"N,xdefault"`,
    export oids: [asn1::ObjectIdentifier] `json:"OIDS" xml:"OIDS,xdefault"`,
}

function parse_gssapi_payload(payload: [byte]) -> (&UserAuthRequestGSSAPI, Error) {
    let (n, mutable rest, mutable ok) = parse_uint32(payload)
    if not ok {
        return (nil, errors::new("parse uint32 failed"))
    }
    const MAX_MECHS = 64
    if (n > MAX_MECHS) or (((n as integer) * 2) > rest.length()) {
        return (nil, errors::new("invalid mechanism count"))
    }
    let s = &UserAuthRequestGSSAPI { n: n, oids: ([asn1::ObjectIdentifier])::with_length(n) }
    {
        let mutable i = 0
        while i < (n as integer) {
            let mutable desired_mech: [byte] = nil
            (desired_mech, rest, ok) = parse_string(rest)
            if not ok {
                return (nil, errors::new("parse string failed"))
            }
            let (trailing, err) = asn1::unmarshal(desired_mech, &s.oids[i])
            if err != nil {
                return (nil, err)
            }
            if trailing.length() != 0 {
                return (nil, errors::new("trailing bytes after OID"))
            }
            i += 1
        }
    }
    if rest.length() != 0 {
        return (nil, errors::new("trailing bytes after mechanisms"))
    }
    return (s, nil)
}

// See RFC 4462 section 3.6.
function build_mic(session_id: string, username: string, service: string, auth_method: string) -> [byte] {
    let mutable out = ([byte])::with_length(0)
    out = append_string(out, session_id)
    out = out.appending(MSG_USER_AUTH_REQUEST)
    out = append_string(out, username)
    out = append_string(out, service)
    out = append_string(out, auth_method)
    return out
}
