// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import bytes
import errors
import fmt
import io
import slices
import strings

type AuthResult = integer

const AUTH_FAILURE: AuthResult = 0
const AUTH_PARTIAL_SUCCESS: AuthResult = 1
const AUTH_SUCCESS: AuthResult = 2

// maxAuthClientTried bounds the total number of authentication attempts
// (failures and partial successes combined) the client makes before
// aborting the loop, to prevent unbounded growth when an AuthCallback
// keeps supplying methods.
const MAX_AUTH_CLIENT_TRIED = 64

// clientAuthenticate authenticates with the remote server. See RFC 4252.
function (c: &Connection).client_authenticate(config: &ClientConfig) -> Error {
    {
        let mutable err = c.transport.write_packet(marshal(&ServiceRequestMsg { service: SERVICE_USER_AUTH }))
        if err != nil {
            return err
        }
    }
    let (mutable packet, mutable err_1) = c.transport.read_packet()
    if err_1 != nil {
        return err_1
    }
    let mutable extensions = ({string: [byte]})::new()
    if (packet.length() > 0) and (packet[0] == MSG_EXT_INFO) {
        let ext_info: ExtInfoMsg = ExtInfoMsg {}
        {
            let mutable err_2 = unmarshal(packet, &ext_info)
            if err_2 != nil {
                return err_2
            }
        }
        let mutable payload = ext_info.payload
        {
            let mutable i = (0 as uint32)
            while i < ext_info.num_extensions {
                let (name, mutable rest, mutable ok) = parse_string(payload)
                if not ok {
                    return parse_error(MSG_EXT_INFO)
                }
                let (value, _tmp, _tmp_1) = parse_string(rest)
                rest = _tmp
                ok = _tmp_1
                if not ok {
                    return parse_error(MSG_EXT_INFO)
                }
                extensions[(name as string)] = value
                payload = rest
                i += 1
            }
        }
        (packet, err_1) = c.transport.read_packet()
        if err_1 != nil {
            return err_1
        }
    }
    let service_accept: ServiceAcceptMsg = ServiceAcceptMsg {}
    {
        let mutable err_3 = unmarshal(packet, &service_accept)
        if err_3 != nil {
            return err_3
        }
    }
    let mutable tried: [string] = nil
    let mutable last_methods: [string] = nil
    let mutable partial_success: [string] = nil
    let session_id = c.transport.get_session_id()
    {
        let mutable auth = (new(NoneAuth) as AuthMethod)
        while auth != nil {
            let (mutable ok_1, mutable methods, mutable err_4) = auth.auth(session_id, config.user, c.transport, config.rand, extensions)
            if err_4 != nil {
                {
                    let (_, is_disconnect) = try_as<&DisconnectMsg>(err_4)
                    if is_disconnect {
                        return err_4
                    }
                }
                ok_1 = AUTH_FAILURE
            }
            when ok_1 is {
                AUTH_SUCCESS => {
                    return nil
                }
                AUTH_PARTIAL_SUCCESS => {
                    partial_success = partial_success.appending(auth.method())
                }
                AUTH_FAILURE => {
                    tried = tried.appending(auth.method())
                }
            }
            if (partial_success.length() + tried.length()) > MAX_AUTH_CLIENT_TRIED {
                return fmt::errorf("ssh: too many authentication attempts (%d), aborting", partial_success.length() + tried.length())
            }
            if methods == nil {
                methods = last_methods
            }
            last_methods = methods
            if config.auth_callback != nil {
                let ctx = &ClientAuthContext { metadata: c, algorithms: c.algorithms(), allowed_methods: slices::clone(methods), partial_success_methods: slices::clone(partial_success), tried_methods: slices::clone(tried) }
                let (alt_auth, cb_err) = config.auth_callback(ctx)
                if cb_err != nil {
                    return cb_err
                }
                if alt_auth != nil {
                    auth = alt_auth
                    continue
                }
            }
            auth = nil
            label 'find_next:
            for a in config.auth {
                let candidate_method = a.method()
                if slices::contains(tried, candidate_method) {
                    continue
                }
                for meth in methods {
                    if meth == candidate_method {
                        auth = a
                        break 'find_next
                    }
                }
            }
            if (auth == nil) and (err_4 != nil) {
                return err_4
            }
        }
    }
    return fmt::errorf("ssh: unable to authenticate, attempted methods %v, no supported methods remain", tried)
}

// An AuthMethod represents an instance of an RFC 4252 authentication method.
export interface AuthMethod {
    private function auth(session: [byte], user: string, p: PacketConn, rand: io::Reader, extensions: {string: [byte]}) -> (AuthResult, [string], Error)
    private function method() -> string
}

// "none" authentication, RFC 4252 section 5.2.
type NoneAuth = integer

function (n: &NoneAuth).auth(session: [byte], user: string, c: PacketConn, rand: io::Reader, _: {string: [byte]}) -> (AuthResult, [string], Error) {
    {
        let err = c.write_packet(marshal(&UserAuthRequestMsg { user: user, service: SERVICE_SSH, method: "none" }))
        if err != nil {
            return (AUTH_FAILURE, nil, err)
        }
    }
    return handle_auth_response(c)
}

function (n: &NoneAuth).method() -> string {
    return "none"
}

// passwordCallback is an AuthMethod that fetches the password through
// a function call, e.g. by prompting the user.
type PasswordCallback = () -> (string, Error)

function (cb: PasswordCallback).auth(session: [byte], user: string, c: PacketConn, rand: io::Reader, _: {string: [byte]}) -> (AuthResult, [string], Error) {
    struct PasswordAuthMsg {
        export user: string `sshtype:"50" json:"User" xml:"User,xdefault"`,
        export service: string `json:"Service" xml:"Service,xdefault"`,
        export method: string `json:"Method" xml:"Method,xdefault"`,
        export reply: boolean `json:"Reply" xml:"Reply,xdefault"`,
        export password: string `json:"Password" xml:"Password,xdefault"`,
    }
    let (pw, err) = cb()
    if err != nil {
        return (AUTH_FAILURE, nil, err)
    }
    {
        let err_1 = c.write_packet(marshal(&PasswordAuthMsg { user: user, service: SERVICE_SSH, method: cb.method(), reply: false, password: pw }))
        if err_1 != nil {
            return (AUTH_FAILURE, nil, err_1)
        }
    }
    return handle_auth_response(c)
}

function (cb: PasswordCallback).method() -> string {
    return "password"
}

// Password returns an AuthMethod using the given password.
export function password(secret: string) -> AuthMethod {
    return (function() -> (string, Error) {
        return (secret, nil)
    } as PasswordCallback)
}

// PasswordCallback returns an AuthMethod that uses a callback for
// fetching a password.
export function password_callback(prompt: () -> (string, Error)) -> AuthMethod {
    return (prompt as PasswordCallback)
}

struct PublickeyAuthMsg {
    export user: string `sshtype:"50" json:"User" xml:"User,xdefault"`,
    export service: string `json:"Service" xml:"Service,xdefault"`,
    export method: string `json:"Method" xml:"Method,xdefault"`,
    export has_sig: boolean `json:"HasSig" xml:"HasSig,xdefault"`,
    export algoname: string `json:"Algoname" xml:"Algoname,xdefault"`,
    export pub_key: [byte] `json:"PubKey" xml:"PubKey,xdefault"`,
    export sig: [byte] `ssh:"rest" json:"Sig" xml:"Sig,xdefault"`,
}

// publicKeyCallback is an AuthMethod that uses a set of key
// pairs for authentication.
type PublicKeyCallback = () -> ([Signer], Error)

function (cb: PublicKeyCallback).method() -> string {
    return "publickey"
}

function pick_signature_algorithm(signer: Signer, extensions: {string: [byte]}) -> (MultiAlgorithmSigner, string, Error) {
    let mutable as_: MultiAlgorithmSigner = nil
    let key_format = signer.public_key().type()
    when signer is {
        MultiAlgorithmSigner as s => {
            as_ = s
        }
        AlgorithmSigner as s => {
            as_ = &MultiAlgorithmSigner_1 { AlgorithmSigner: s, supported_algorithms: algorithms_for_key_format(underlying_algo(key_format)) }
        }
        _ => {
            as_ = &MultiAlgorithmSigner_1 { AlgorithmSigner: AlgorithmSignerWrapper { Signer: signer }, supported_algorithms: ([string]) { underlying_algo(key_format) } }
        }
    }
    let get_fallback_algo = function() -> (string, Error) {
        if not slices::contains(as_.algorithms(), underlying_algo(key_format)) {
            return ("", fmt::errorf("ssh: no common public key signature algorithm, server only supports %q for key type %q, signer only supports %v", underlying_algo(key_format), key_format, as_.algorithms()))
        }
        return (key_format, nil)
    }
    let (ext_payload, ok) = extensions["server-sig-algs"]
    if not ok {
        let (algo, err) = get_fallback_algo()
        return (as_, algo, err)
    }
    let mutable server_algos = strings::split((ext_payload as string), ",")
    for algo_1 in server_algos {
        {
            let (cert_algo, ok_1) = certificate_algo(algo_1)
            if ok_1 {
                server_algos = server_algos.appending(cert_algo)
            }
        }
    }
    let supported_key_algos = algorithms_for_key_format(key_format)
    let mutable key_algos: [string] = nil
    for signer_algo in as_.algorithms() {
        {
            let idx = slices::index_func(supported_key_algos, function(algo_2: string) -> boolean {
                return underlying_algo(algo_2) == signer_algo
            })
            if idx >= 0 {
                key_algos = key_algos.appending(supported_key_algos[idx])
            }
        }
    }
    let (algo_3, err_1) = find_common("public key signature algorithm", key_algos, server_algos, true)
    if err_1 != nil {
        let (algo_4, err_2) = get_fallback_algo()
        return (as_, algo_4, err_2)
    }
    return (as_, algo_3, nil)
}

function (cb: PublicKeyCallback).auth(session: [byte], user: string, c: PacketConn, rand: io::Reader, extensions: {string: [byte]}) -> (AuthResult, [string], Error) {
    let (mutable signers, mutable err) = cb()
    if err != nil {
        return (AUTH_FAILURE, nil, err)
    }
    let mutable methods: [string] = nil
    let mutable err_sig_algo: Error = nil
    let orig_signers_len = signers.length()
    {
        let mutable idx = 0
        while idx < signers.length() {
            let signer = signers[idx]
            let pub = signer.public_key()
            let (as_, algo, mutable err_1) = pick_signature_algorithm(signer, extensions)
            if (err_1 != nil) and (err_sig_algo == nil) {
                err_sig_algo = err_1
                idx += 1
                continue
            }
            let (ok, _tmp) = validate_key(pub, algo, user, c)
            err_1 = _tmp
            if err_1 != nil {
                return (AUTH_FAILURE, nil, err_1)
            }
            if not ok and (idx < orig_signers_len) and is_rsa_cert(algo) and (algo != CERT_ALGO_RS_AV01) {
                if slices::contains(as_.algorithms(), KEY_ALGO_RSA) {
                    signers = signers.appending(&MultiAlgorithmSigner_1 { AlgorithmSigner: as_, supported_algorithms: ([string]) { KEY_ALGO_RSA } })
                }
            }
            if not ok {
                idx += 1
                continue
            }
            let pub_key = pub.marshal()
            let data = build_data_signed_for_auth(session, UserAuthRequestMsg { user: user, service: SERVICE_SSH, method: cb.method() }, algo, pub_key)
            let (sign, _tmp_1) = as_.sign_with_algorithm(rand, data, underlying_algo(algo))
            err_1 = _tmp_1
            if err_1 != nil {
                return (AUTH_FAILURE, nil, err_1)
            }
            let s = marshal(sign)
            let sig = ([byte])::with_length(string_length(s.length()))
            marshal_string(sig, s)
            let msg = PublickeyAuthMsg { user: user, service: SERVICE_SSH, method: cb.method(), has_sig: true, algoname: algo, pub_key: pub_key, sig: sig }
            let p = marshal(&msg)
            {
                let mutable err_2 = c.write_packet(p)
                if err_2 != nil {
                    return (AUTH_FAILURE, nil, err_2)
                }
            }
            let mutable success: AuthResult = 0
            (success, methods, err_1) = handle_auth_response(c)
            if err_1 != nil {
                return (AUTH_FAILURE, nil, err_1)
            }
            if (success == AUTH_SUCCESS) or (success == AUTH_PARTIAL_SUCCESS) or not slices::contains(methods, cb.method()) {
                return (success, methods, err_1)
            }
            idx += 1
        }
    }
    return (AUTH_FAILURE, methods, err_sig_algo)
}

// validateKey validates the key provided is acceptable to the server.
function validate_key(key: PublicKey, algo: string, user: string, c: PacketConn) -> (boolean, Error) {
    let pub_key = key.marshal()
    let msg = PublickeyAuthMsg { user: user, service: SERVICE_SSH, method: "publickey", has_sig: false, algoname: algo, pub_key: pub_key }
    {
        let err = c.write_packet(marshal(&msg))
        if err != nil {
            return (false, err)
        }
    }
    return confirm_key_ack(key, c)
}

function confirm_key_ack(key: PublicKey, c: PacketConn) -> (boolean, Error) {
    let pub_key = key.marshal()
    loop {
        let (packet, err) = c.read_packet()
        if err != nil {
            return (false, err)
        }
        when packet[0] is {
            MSG_USER_AUTH_BANNER => {
                {
                    let err_1 = handle_banner_response(c, packet)
                    if err_1 != nil {
                        return (false, err_1)
                    }
                }
            }
            MSG_USER_AUTH_PUB_KEY_OK => {
                let msg: UserAuthPubKeyOkMsg = UserAuthPubKeyOkMsg {}
                {
                    let err_2 = unmarshal(packet, &msg)
                    if err_2 != nil {
                        return (false, err_2)
                    }
                }
                if not slices::contains(algorithms_for_key_format(key.type()), msg.algo) {
                    return (false, nil)
                }
                if not bytes::equal(msg.pub_key, pub_key) {
                    return (false, nil)
                }
                return (true, nil)
            }
            MSG_USER_AUTH_FAILURE => {
                return (false, nil)
            }
            _ => {
                return (false, unexpected_message_error(MSG_USER_AUTH_PUB_KEY_OK, packet[0]))
            }
        }
    }
}

// PublicKeys returns an AuthMethod that uses the given key
// pairs.
export function public_keys(signers: [Signer]...) -> AuthMethod {
    return (function() -> ([Signer], Error) {
        return (signers, nil)
    } as PublicKeyCallback)
}

// PublicKeysCallback returns an AuthMethod that runs the given
// function to obtain a list of key pairs.
export function public_keys_callback(get_signers: () -> ([Signer], Error)) -> AuthMethod {
    return (get_signers as PublicKeyCallback)
}

// handleAuthResponse returns whether the preceding authentication request succeeded
// along with a list of remaining authentication methods to try next and
// an error if an unexpected response was received.
function handle_auth_response(c: PacketConn) -> (AuthResult, [string], Error) {
    let mutable got_msg_ext_info = false
    loop {
        let (packet, err) = c.read_packet()
        if err != nil {
            return (AUTH_FAILURE, nil, err)
        }
        when packet[0] is {
            MSG_USER_AUTH_BANNER => {
                {
                    let err_1 = handle_banner_response(c, packet)
                    if err_1 != nil {
                        return (AUTH_FAILURE, nil, err_1)
                    }
                }
            }
            MSG_EXT_INFO => {
                if got_msg_ext_info {
                    return (AUTH_FAILURE, nil, unexpected_message_error(MSG_USER_AUTH_SUCCESS, packet[0]))
                }
                got_msg_ext_info = true
            }
            MSG_USER_AUTH_FAILURE => {
                let msg: UserAuthFailureMsg = UserAuthFailureMsg {}
                {
                    let err_2 = unmarshal(packet, &msg)
                    if err_2 != nil {
                        return (AUTH_FAILURE, nil, err_2)
                    }
                }
                if msg.partial_success {
                    return (AUTH_PARTIAL_SUCCESS, msg.methods, nil)
                }
                return (AUTH_FAILURE, msg.methods, nil)
            }
            MSG_USER_AUTH_SUCCESS => {
                return (AUTH_SUCCESS, nil, nil)
            }
            _ => {
                return (AUTH_FAILURE, nil, unexpected_message_error(MSG_USER_AUTH_SUCCESS, packet[0]))
            }
        }
    }
}

function handle_banner_response(c: PacketConn, packet: [byte]) -> Error {
    let msg: UserAuthBannerMsg = UserAuthBannerMsg {}
    {
        let err = unmarshal(packet, &msg)
        if err != nil {
            return err
        }
    }
    let (transport, ok) = try_as<&HandshakeTransport>(c)
    if not ok {
        return nil
    }
    if transport.banner_callback != nil {
        return transport.banner_callback(msg.message)
    }
    return nil
}

// KeyboardInteractiveChallenge should print questions, optionally
// disabling echoing (e.g. for passwords), and return all the answers.
// Challenge may be called multiple times in a single session. After
// successful authentication, the server may send a challenge with no
// questions, for which the name and instruction messages should be
// printed.  RFC 4256 section 3.3 details how the UI should behave for
// both CLI and GUI environments.
export type KeyboardInteractiveChallenge = (name: string, instruction: string, questions: [string], echos: [boolean]) -> ([string], Error)

// KeyboardInteractive returns an AuthMethod using a prompt/response
// sequence controlled by the server.
export function keyboard_interactive(challenge: KeyboardInteractiveChallenge) -> AuthMethod {
    return challenge
}

function (cb: KeyboardInteractiveChallenge).method() -> string {
    return "keyboard-interactive"
}

function (cb: KeyboardInteractiveChallenge).auth(session: [byte], user: string, c: PacketConn, rand: io::Reader, _: {string: [byte]}) -> (AuthResult, [string], Error) {
    struct InitiateMsg {
        export user: string `sshtype:"50" json:"User" xml:"User,xdefault"`,
        export service: string `json:"Service" xml:"Service,xdefault"`,
        export method: string `json:"Method" xml:"Method,xdefault"`,
        export language: string `json:"Language" xml:"Language,xdefault"`,
        export submethods: string `json:"Submethods" xml:"Submethods,xdefault"`,
    }
    {
        let mutable err = c.write_packet(marshal(&InitiateMsg { user: user, service: SERVICE_SSH, method: "keyboard-interactive" }))
        if err != nil {
            return (AUTH_FAILURE, nil, err)
        }
    }
    let mutable got_msg_ext_info = false
    let mutable got_user_auth_info_request = false
    loop {
        let (packet, mutable err_1) = c.read_packet()
        if err_1 != nil {
            return (AUTH_FAILURE, nil, err_1)
        }
        when packet[0] is {
            MSG_USER_AUTH_BANNER => {
                {
                    let mutable err_2 = handle_banner_response(c, packet)
                    if err_2 != nil {
                        return (AUTH_FAILURE, nil, err_2)
                    }
                }
                continue
            }
            MSG_EXT_INFO => {
                if got_msg_ext_info {
                    return (AUTH_FAILURE, nil, unexpected_message_error(MSG_USER_AUTH_INFO_REQUEST, packet[0]))
                }
                got_msg_ext_info = true
                continue
            }
            MSG_USER_AUTH_INFO_REQUEST => {
            }
            MSG_USER_AUTH_FAILURE => {
                let msg: UserAuthFailureMsg = UserAuthFailureMsg {}
                {
                    let mutable err_3 = unmarshal(packet, &msg)
                    if err_3 != nil {
                        return (AUTH_FAILURE, nil, err_3)
                    }
                }
                if msg.partial_success {
                    return (AUTH_PARTIAL_SUCCESS, msg.methods, nil)
                }
                if not got_user_auth_info_request {
                    return (AUTH_FAILURE, msg.methods, unexpected_message_error(MSG_USER_AUTH_INFO_REQUEST, packet[0]))
                }
                return (AUTH_FAILURE, msg.methods, nil)
            }
            MSG_USER_AUTH_SUCCESS => {
                return (AUTH_SUCCESS, nil, nil)
            }
            _ => {
                return (AUTH_FAILURE, nil, unexpected_message_error(MSG_USER_AUTH_INFO_REQUEST, packet[0]))
            }
        }
        let msg_1: UserAuthInfoRequestMsg = UserAuthInfoRequestMsg {}
        {
            let mutable err_4 = unmarshal(packet, &msg_1)
            if err_4 != nil {
                return (AUTH_FAILURE, nil, err_4)
            }
        }
        got_user_auth_info_request = true
        let mutable rest = msg_1.prompts
        let mutable prompts: [string] = nil
        let mutable echos: [boolean] = nil
        {
            let mutable i = 0
            while i < (msg_1.num_prompts as integer) {
                let (prompt, r, ok) = parse_string(rest)
                if not ok or (r.length() == 0) {
                    return (AUTH_FAILURE, nil, errors::new("ssh: prompt format error"))
                }
                prompts = prompts.appending((prompt as string))
                echos = echos.appending(r[0] != 0)
                rest = r[1..]
                i += 1
            }
        }
        if rest.length() != 0 {
            return (AUTH_FAILURE, nil, errors::new("ssh: extra data following keyboard-interactive pairs"))
        }
        let (answers, _tmp) = cb(msg_1.name, msg_1.instruction, prompts, echos)
        err_1 = _tmp
        if err_1 != nil {
            return (AUTH_FAILURE, nil, err_1)
        }
        if answers.length() != prompts.length() {
            return (AUTH_FAILURE, nil, fmt::errorf("ssh: incorrect number of answers from keyboard-interactive callback %d (expected %d)", answers.length(), prompts.length()))
        }
        let mutable response_length = 1 + 4
        for a in answers {
            response_length += string_length(a.length())
        }
        let serialized = ([byte])::with_length(response_length)
        let mutable p = serialized
        p[0] = MSG_USER_AUTH_INFO_RESPONSE
        p = p[1..]
        p = marshal_uint32(p, (answers.length() as uint32))
        for a_1 in answers {
            p = marshal_string(p, (a_1 as [byte]))
        }
        {
            let mutable err_5 = c.write_packet(serialized)
            if err_5 != nil {
                return (AUTH_FAILURE, nil, err_5)
            }
        }
    }
}

struct RetryableAuthMethod {
    auth_method: AuthMethod,
    max_tries: integer,
}

function (r: &RetryableAuthMethod).auth(session: [byte], user: string, c: PacketConn, rand: io::Reader, extensions: {string: [byte]}) -> (AuthResult, [string], Error) {
    let mutable ok: AuthResult = 0
    _ = ok
    let mutable methods: [string] = nil
    _ = methods
    let mutable err: Error = nil
    _ = err
    {
        let mutable i = 0
        while (r.max_tries <= 0) or (i < r.max_tries) {
            (ok, methods, err) = r.auth_method.auth(session, user, c, rand, extensions)
            if (ok != AUTH_FAILURE) or (err != nil) {
                return (ok, methods, err)
            }
            i += 1
        }
    }
    return (ok, methods, err)
}

function (r: &RetryableAuthMethod).method() -> string {
    return r.auth_method.method()
}

// RetryableAuthMethod is a decorator for other auth methods enabling them to
// be retried up to maxTries before considering that AuthMethod itself failed.
// If maxTries is <= 0, will retry indefinitely
//
// This is useful for interactive clients using challenge/response type
// authentication (e.g. Keyboard-Interactive, Password, etc) where the user
// could mistype their response resulting in the server issuing a
// SSH_MSG_USERAUTH_FAILURE (rfc4252 #8 [password] and rfc4256 #3.4
// [keyboard-interactive]); Without this decorator, the non-retryable
// AuthMethod would be removed from future consideration, and never tried again
// (and so the user would never be able to retry their entry).
export function retryable_auth_method(auth: AuthMethod, max_tries: integer) -> AuthMethod {
    return &RetryableAuthMethod { auth_method: auth, max_tries: max_tries }
}

// GSSAPIWithMICAuthMethod is an AuthMethod with "gssapi-with-mic" authentication.
// See RFC 4462 section 3
// gssAPIClient is implementation of the GSSAPIClient interface, see the definition of the interface for details.
// target is the server host you want to log in to.
export function gssapi_with_mic_auth_method(gss_api_client: GSSAPIClient, target: string) -> AuthMethod {
    if gss_api_client == nil {
        panic("gss-api client must be not nil with enable gssapi-with-mic")
    }
    return &GssAPIWithMICCallback { gss_api_client: gss_api_client, target: target }
}

struct GssAPIWithMICCallback {
    gss_api_client: GSSAPIClient,
    target: string,
}

function (g: &GssAPIWithMICCallback).auth(session: [byte], user: string, c: PacketConn, rand: io::Reader, _: {string: [byte]}) -> (AuthResult, [string], Error) {
    let mutable m = &UserAuthRequestMsg { user: user, service: SERVICE_SSH, method: g.method() }
    m.payload = append_u32(m.payload, 1)
    m.payload = append_string(m.payload, (krb5_oid as string))
    {
        let mutable err = c.write_packet(marshal(m))
        if err != nil {
            return (AUTH_FAILURE, nil, err)
        }
    }
    let (mutable packet, mutable err_1) = c.read_packet()
    if err_1 != nil {
        return (AUTH_FAILURE, nil, err_1)
    }
    let user_auth_gssapi_resp = &UserAuthGSSAPIResponse {}
    {
        let mutable err_2 = unmarshal(packet, user_auth_gssapi_resp)
        if err_2 != nil {
            return (AUTH_FAILURE, nil, err_2)
        }
    }
    let mutable token: [byte] = nil
    defer g.gss_api_client.delete_sec_context()
    loop {
        let (next_token, need_continue, mutable err_3) = g.gss_api_client.init_sec_context("host@" + g.target, token, false)
        if err_3 != nil {
            return (AUTH_FAILURE, nil, err_3)
        }
        if next_token.length() > 0 {
            {
                let mutable err_4 = c.write_packet(marshal(&UserAuthGSSAPIToken { token: next_token }))
                if err_4 != nil {
                    return (AUTH_FAILURE, nil, err_4)
                }
            }
        }
        if not need_continue {
            break
        }
        (packet, err_3) = c.read_packet()
        if err_3 != nil {
            return (AUTH_FAILURE, nil, err_3)
        }
        when packet[0] is {
            MSG_USER_AUTH_FAILURE => {
                let msg: UserAuthFailureMsg = UserAuthFailureMsg {}
                {
                    let mutable err_5 = unmarshal(packet, &msg)
                    if err_5 != nil {
                        return (AUTH_FAILURE, nil, err_5)
                    }
                }
                if msg.partial_success {
                    return (AUTH_PARTIAL_SUCCESS, msg.methods, nil)
                }
                return (AUTH_FAILURE, msg.methods, nil)
            }
            MSG_USER_AUTH_GSSAPI_ERROR => {
                let user_auth_gssapi_error_resp = &UserAuthGSSAPIError {}
                {
                    let mutable err_6 = unmarshal(packet, user_auth_gssapi_error_resp)
                    if err_6 != nil {
                        return (AUTH_FAILURE, nil, err_6)
                    }
                }
                return (AUTH_FAILURE, nil, fmt::errorf("GSS-API Error:\n" + "Major Status: %d\n" + "Minor Status: %d\n" + "Error Message: %q\n", user_auth_gssapi_error_resp.major_status, user_auth_gssapi_error_resp.minor_status, user_auth_gssapi_error_resp.message))
            }
            MSG_USER_AUTH_GSSAPI_TOKEN => {
                let user_auth_gssapi_token_req = &UserAuthGSSAPIToken {}
                {
                    let mutable err_7 = unmarshal(packet, user_auth_gssapi_token_req)
                    if err_7 != nil {
                        return (AUTH_FAILURE, nil, err_7)
                    }
                }
                token = user_auth_gssapi_token_req.token
            }
        }
    }
    let mic_field = build_mic((session as string), user, "ssh-connection", "gssapi-with-mic")
    let (mic_token, _tmp) = g.gss_api_client.get_mic(mic_field)
    err_1 = _tmp
    if err_1 != nil {
        return (AUTH_FAILURE, nil, err_1)
    }
    {
        let mutable err_8 = c.write_packet(marshal(&UserAuthGSSAPIMIC { mic: mic_token }))
        if err_8 != nil {
            return (AUTH_FAILURE, nil, err_8)
        }
    }
    return handle_auth_response(c)
}

function (g: &GssAPIWithMICCallback).method() -> string {
    return "gssapi-with-mic"
}
