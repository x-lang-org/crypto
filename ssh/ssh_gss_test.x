module ssh

import encoding.asn1
import fmt
import testing

export function test_parse_gssapi_payload(t: &testing::T) {
    let payload = ([byte]) { 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02 }
    let (res, err) = parse_gssapi_payload(payload)
    if err != nil {
        t.fatal(err)
    }
    {
        let ok = res.oids[0].equal(krb5_mesh)
        if not ok {
            t.fatalf("got %v, want %v", res, krb5_mesh)
        }
    }
}

export function test_parse_gssapi_payload_multiple_mechs(t: &testing::T) {
    let payload = ([byte]) { 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x00, 0x00, 0x00, 0x08, 0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02 }
    let (res, err) = parse_gssapi_payload(payload)
    if err != nil {
        t.fatal(err)
    }
    if res.oids.length() != 2 {
        t.fatalf("got %d OIDs, want 2", res.oids.length())
    }
    if not res.oids[0].equal(krb5_mesh) {
        t.errorf("OIDS[0]: got %v, want %v", res.oids[0], krb5_mesh)
    }
    let spnego = asn1::ObjectIdentifier { 1, 3, 6, 1, 5, 5, 2 }
    if not res.oids[1].equal(spnego) {
        t.errorf("OIDS[1]: got %v, want %v", res.oids[1], spnego)
    }
}

export function test_parse_dubious_gssapi_payload(t: &testing::T) {
    for tc in ([struct { name: string, payload: [byte], wanterr: boolean }]) { struct { name: string, payload: [byte], wanterr: boolean } { name: "num mechanisms is unrealistic", payload: ([byte]) { 0xFF, 0x00, 0x00, 0xFF, 0x00, 0x00, 0x00, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02 }, wanterr: true }, struct { name: string, payload: [byte], wanterr: boolean } { name: "num mechanisms greater than payload", payload: ([byte]) { 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02 }, wanterr: true } } {
        t.run(tc.name, function(t_1: &testing::T) {
            let (_, err) = parse_gssapi_payload(tc.payload)
            if tc.wanterr and (err == nil) {
                t_1.errorf("got nil, want error")
            }
            if not tc.wanterr and (err != nil) {
                t_1.errorf("got %v, want nil", err)
            }
        })
    }
}

export function test_build_mic(t: &testing::T) {
    let session_id = ([byte]) { 134, 180, 134, 194, 62, 145, 171, 82, 119, 149, 254, 196, 125, 173, 177, 145, 187, 85, 53, 183, 44, 150, 219, 129, 166, 195, 19, 33, 209, 246, 175, 121 }
    let username = "testuser"
    let service = "ssh-connection"
    let auth_method = "gssapi-with-mic"
    let expected = ([byte]) { 0, 0, 0, 32, 134, 180, 134, 194, 62, 145, 171, 82, 119, 149, 254, 196, 125, 173, 177, 145, 187, 85, 53, 183, 44, 150, 219, 129, 166, 195, 19, 33, 209, 246, 175, 121, 50, 0, 0, 0, 8, 116, 101, 115, 116, 117, 115, 101, 114, 0, 0, 0, 14, 115, 115, 104, 45, 99, 111, 110, 110, 101, 99, 116, 105, 111, 110, 0, 0, 0, 15, 103, 115, 115, 97, 112, 105, 45, 119, 105, 116, 104, 45, 109, 105, 99 }
    let result = build_mic((session_id as string), username, service, auth_method)
    if (result as string) != (expected as string) {
        t.fatalf("buildMic: got %v, want %v", result, expected)
    }
}

struct Exchange {
    out_token: string,
    expected_token: string,
}

export struct FakeClient {
    exchanges: [&Exchange],
    round: integer,
    mic: [byte],
    max_round: integer,
}

export function (mutable f: &FakeClient).init_sec_context(target: string, token: [byte], is_gss_deleg_creds: boolean) -> ([byte], boolean, Error) {
    let mutable output_token: [byte] = nil
    _ = output_token
    let mutable need_continue: boolean = false
    _ = need_continue
    let mutable err: Error = nil
    _ = err
    if token == nil {
        if f.exchanges[f.round].expected_token != "" {
            err = fmt::errorf("got empty token, want %q", f.exchanges[f.round].expected_token)
        } else {
            output_token = (f.exchanges[f.round].out_token as [byte])
        }
    } else {
        if (token as string) != (f.exchanges[f.round].expected_token as string) {
            err = fmt::errorf("got %q, want token %q", token, f.exchanges[f.round].expected_token)
        } else {
            output_token = (f.exchanges[f.round].out_token as [byte])
        }
    }
    f.round += 1
    need_continue = f.round < f.max_round
    return (output_token, need_continue, err)
}

export function (f: &FakeClient).get_mic(mic_field: [byte]) -> ([byte], Error) {
    return (f.mic, nil)
}

export function (f: &FakeClient).delete_sec_context() -> Error {
    return nil
}

export struct FakeServer {
    exchanges: [&Exchange],
    round: integer,
    expected_mic: [byte],
    src_name: string,
    max_round: integer,
}

export function (mutable f: &FakeServer).accept_sec_context(token: [byte]) -> ([byte], string, boolean, Error) {
    let mutable output_token: [byte] = nil
    _ = output_token
    let mutable src_name: string = ""
    _ = src_name
    let mutable need_continue: boolean = false
    _ = need_continue
    let mutable err: Error = nil
    _ = err
    if token == nil {
        if f.exchanges[f.round].expected_token != "" {
            err = fmt::errorf("got empty token, want %q", f.exchanges[f.round].expected_token)
        } else {
            output_token = (f.exchanges[f.round].out_token as [byte])
        }
    } else {
        if (token as string) != (f.exchanges[f.round].expected_token as string) {
            err = fmt::errorf("got %q, want token %q", token, f.exchanges[f.round].expected_token)
        } else {
            output_token = (f.exchanges[f.round].out_token as [byte])
        }
    }
    f.round += 1
    need_continue = f.round < f.max_round
    src_name = f.src_name
    return (output_token, src_name, need_continue, err)
}

export function (f: &FakeServer).verify_mic(mic_field: [byte], mic_token: [byte]) -> Error {
    if (mic_token as string) != (f.expected_mic as string) {
        return fmt::errorf("got MICToken %q, want %q", mic_token, f.expected_mic)
    }
    return nil
}

export function (f: &FakeServer).delete_sec_context() -> Error {
    return nil
}
