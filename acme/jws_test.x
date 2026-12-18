// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module acme

import crypto
import crypto.ecdsa
import crypto.elliptic
import crypto.rsa
import crypto.sha256
import crypto.x509
import encoding.base64
import encoding.json
import encoding.pem
import errors
import fmt
import io
import math.big
import testing

// Modulus in raw base64:
// 4xgZ3eRPkwoRvy7qeRUbmMDe0V-xH9eWLdu0iheeLlrmD2mqWXfP9IeSKApbn34
// g8TuAS9g5zhq8ELQ3kmjr-KV86GAMgI6VAcGlq3QrzpTCf_30Ab7-zawrfRaFON
// a1HwEzPY1KHnGVkxJc85gNkwYI9SY2RHXtvln3zs5wITNrdosqEXeaIkVYBEhbh
// Nu54pp3kxo6TuWLi9e6pXeWetEwmlBwtWZlPoib2j3TxLBksKZfoyFyek380mHg
// JAumQ_I2fjj98_97mk3ihOY4AgVdCDj1z_GCoZkG5Rq7nbCGyosyKWyDX00Zs-n
// NqVhoLeIvXC4nnWdJMZ6rogxyQQ
const TEST_KEY_PEM = "\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA4xgZ3eRPkwoRvy7qeRUbmMDe0V+xH9eWLdu0iheeLlrmD2mq\nWXfP9IeSKApbn34g8TuAS9g5zhq8ELQ3kmjr+KV86GAMgI6VAcGlq3QrzpTCf/30\nAb7+zawrfRaFONa1HwEzPY1KHnGVkxJc85gNkwYI9SY2RHXtvln3zs5wITNrdosq\nEXeaIkVYBEhbhNu54pp3kxo6TuWLi9e6pXeWetEwmlBwtWZlPoib2j3TxLBksKZf\noyFyek380mHgJAumQ/I2fjj98/97mk3ihOY4AgVdCDj1z/GCoZkG5Rq7nbCGyosy\nKWyDX00Zs+nNqVhoLeIvXC4nnWdJMZ6rogxyQQIDAQABAoIBACIEZTOI1Kao9nmV\n9IeIsuaR1Y61b9neOF/MLmIVIZu+AAJFCMB4Iw11FV6sFodwpEyeZhx2WkpWVN+H\nr19eGiLX3zsL0DOdqBJoSIHDWCCMxgnYJ6nvS0nRxX3qVrBp8R2g12Ub+gNPbmFm\necf/eeERIVxfifd9VsyRu34eDEvcmKFuLYbElFcPh62xE3x12UZvV/sN7gXbawpP\nG+w255vbE5MoaKdnnO83cTFlcHvhn24M/78qP7Te5OAeelr1R89kYxQLpuGe4fbS\nzc6E3ym5Td6urDetGGrSY1Eu10/8sMusX+KNWkm+RsBRbkyKq72ks/qKpOxOa+c6\n9gm+Y8ECgYEA/iNUyg1ubRdH11p82l8KHtFC1DPE0V1gSZsX29TpM5jS4qv46K+s\n8Ym1zmrORM8x+cynfPx1VQZQ34EYeCMIX212ryJ+zDATl4NE0I4muMvSiH9vx6Xc\n7FmhNnaYzPsBL5Tm9nmtQuP09YEn8poiOJFiDs/4olnD5ogA5O4THGkCgYEA5MIL\nqWYBUuqbEWLRtMruUtpASclrBqNNsJEsMGbeqBJmoMxdHeSZckbLOrqm7GlMyNRJ\nNe/5uWRGSzaMYuGmwsPpERzqEvYFnSrpjW5YtXZ+JtxFXNVfm9Z1gLLgvGpOUCIU\nRbpoDckDe1vgUuk3y5+DjZihs+rqIJ45XzXTzBkCgYBWuf3segruJZy5rEKhTv+o\nJqeUvRn0jNYYKFpLBeyTVBrbie6GkbUGNIWbrK05pC+c3K9nosvzuRUOQQL1tJbd\n4gA3oiD9U4bMFNr+BRTHyZ7OQBcIXdz3t1qhuHVKtnngIAN1p25uPlbRFUNpshnt\njgeVoHlsBhApcs5DUc+pyQKBgDzeHPg/+g4z+nrPznjKnktRY1W+0El93kgi+J0Q\nYiJacxBKEGTJ1MKBb8X6sDurcRDm22wMpGfd9I5Cv2v4GsUsF7HD/cx5xdih+G73\nc4clNj/k0Ff5Nm1izPUno4C+0IOl7br39IPmfpSuR6wH/h6iHQDqIeybjxyKvT1G\nN0rRAoGBAKGD+4ZI/E1MoJ5CXB8cDDMHagbE3cq/DtmYzE2v1DFpQYu5I4PCm5c7\nEQeIP6dZtv8IMgtGIb91QX9pXvP0aznzQKwYIA8nZgoENCPfiMTPiEDT9e/0lObO\n9XWsXpbSTsRPj0sv1rB+UzBJ0PgjK4q2zOF0sNo7b1+6nlM3BWPx\n-----END RSA PRIVATE KEY-----\n"
// This thumbprint is for the testKey defined above.
const TEST_KEY_THUMBPRINT = "6nicxzh6WETQlrvdchkz-U3e3DOQZ4heJKU63rfqMqQ"
// openssl ecparam -name secp256k1 -genkey -noout
const TEST_KEY_ECPEM = "\n-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIK07hGLr0RwyUdYJ8wbIiBS55CjnkMD23DWr+ccnypWLoAoGCCqGSM49\nAwEHoUQDQgAE5lhEug5xK4xBDZ2nAbaxLtaLiv85bxJ7ePd1dkO23HThqIrvawF5\nQAaS/RNouybCiRhRjI3EaxLkQwgrCw0gqQ==\n-----END EC PRIVATE KEY-----\n"
// openssl ecparam -name secp384r1 -genkey -noout
const TEST_KEY_EC384_PEM = "\n-----BEGIN EC PRIVATE KEY-----\nMIGkAgEBBDAQ4lNtXRORWr1bgKR1CGysr9AJ9SyEk4jiVnlUWWUChmSNL+i9SLSD\nOe/naPqXJ6CgBwYFK4EEACKhZANiAAQzKtj+Ms0vHoTX5dzv3/L5YMXOWuI5UKRj\nJigpahYCqXD2BA1j0E/2xt5vlPf+gm0PL+UHSQsCokGnIGuaHCsJAp3ry0gHQEke\nWYXapUUFdvaK1R2/2hn5O+eiQM8YzCg=\n-----END EC PRIVATE KEY-----\n"
// openssl ecparam -name secp521r1 -genkey -noout
const TEST_KEY_EC512_PEM = "\n-----BEGIN EC PRIVATE KEY-----\nMIHcAgEBBEIBSNZKFcWzXzB/aJClAb305ibalKgtDA7+70eEkdPt28/3LZMM935Z\nKqYHh/COcxuu3Kt8azRAUz3gyr4zZKhlKUSgBwYFK4EEACOhgYkDgYYABAHUNKbx\n7JwC7H6pa2sV0tERWhHhB3JmW+OP6SUgMWryvIKajlx73eS24dy4QPGrWO9/ABsD\nFqcRSkNVTXnIv6+0mAF25knqIBIg5Q8M9BnOu9GGAchcwt3O7RDHmqewnJJDrbjd\nGGnm6rb+NnWR9DIopM0nKNkToWoF/hzopxu4Ae/GsQ==\n-----END EC PRIVATE KEY-----\n"
// 1. openssl ec -in key.pem -noout -text
// 2. remove first byte, 04 (the header); the rest is X and Y
// 3. convert each with: echo <val> | xxd -r -p | b64raw
const TEST_KEY_EC_PUB_X = "5lhEug5xK4xBDZ2nAbaxLtaLiv85bxJ7ePd1dkO23HQ"
const TEST_KEY_EC_PUB_Y = "4aiK72sBeUAGkv0TaLsmwokYUYyNxGsS5EMIKwsNIKk"
const TEST_KEY_EC384_PUB_X = "MyrY_jLNLx6E1-Xc79_y-WDFzlriOVCkYyYoKWoWAqlw9gQNY9BP9sbeb5T3_oJt"
const TEST_KEY_EC384_PUB_Y = "Dy_lB0kLAqJBpyBrmhwrCQKd68tIB0BJHlmF2qVFBXb2itUdv9oZ-TvnokDPGMwo"
const TEST_KEY_EC512_PUB_X = "AdQ0pvHsnALsfqlraxXS0RFaEeEHcmZb44_pJSAxavK8gpqOXHvd5Lbh3LhA8atY738AGwMWpxFKQ1VNeci_r7SY"
const TEST_KEY_EC512_PUB_Y = "AXbmSeogEiDlDwz0Gc670YYByFzC3c7tEMeap7CckkOtuN0Yaebqtv42dZH0MiikzSco2ROhagX-HOinG7gB78ax"
// echo -n '{"crv":"P-256","kty":"EC","x":"<testKeyECPubX>","y":"<testKeyECPubY>"}' | \
// openssl dgst -binary -sha256 | b64raw
const TEST_KEY_EC_THUMBPRINT = "zedj-Bd1Zshp8KLePv2MB-lJ_Hagp7wAwdkA0NUTniU"

let mutable test_key: &rsa::PrivateKey
let mutable test_key_ec: &ecdsa::PrivateKey
let mutable test_key_ec384: &ecdsa::PrivateKey
let mutable test_key_ec512: &ecdsa::PrivateKey

function init() {
    test_key = parse_rsa(TEST_KEY_PEM, "testKeyPEM")
    test_key_ec = parse_ec(TEST_KEY_ECPEM, "testKeyECPEM")
    test_key_ec384 = parse_ec(TEST_KEY_EC384_PEM, "testKeyEC384PEM")
    test_key_ec512 = parse_ec(TEST_KEY_EC512_PEM, "testKeyEC512PEM")
}

function decode_pem(s: string, name: string) -> [byte] {
    let (d, _) = pem::decode((s as [byte]))
    if d == nil {
        panic("no block found in " + name)
    }
    return d.bytes
}

function parse_rsa(s: string, name: string) -> &rsa::PrivateKey {
    let b = decode_pem(s, name)
    let (k, err) = x509::parse_pkcs1_private_key(b)
    if err != nil {
        panic(fmt::sprintf("%s: %v", name, err))
    }
    return k
}

function parse_ec(s: string, name: string) -> &ecdsa::PrivateKey {
    let b = decode_pem(s, name)
    let (k, err) = x509::parse_ec_private_key(b)
    if err != nil {
        panic(fmt::sprintf("%s: %v", name, err))
    }
    return k
}

export function test_jws_encode_json(t: &testing::T) {
    let claims = struct { export msg: string `json:"Msg" xml:"Msg,xdefault"` } { msg: "Hello JWS" }
    // {"alg":"RS256","jwk":{"e":"AQAB","kty":"RSA","n":"..."},"nonce":"nonce","url":"url"}
    const PROTECTED = "eyJhbGciOiJSUzI1NiIsImp3ayI6eyJlIjoiQVFBQiIsImt0eSI6" + "IlJTQSIsIm4iOiI0eGdaM2VSUGt3b1J2eTdxZVJVYm1NRGUwVi14" + "SDllV0xkdTBpaGVlTGxybUQybXFXWGZQOUllU0tBcGJuMzRnOFR1" + "QVM5ZzV6aHE4RUxRM2ttanItS1Y4NkdBTWdJNlZBY0dscTNRcnpw" + "VENmXzMwQWI3LXphd3JmUmFGT05hMUh3RXpQWTFLSG5HVmt4SmM4" + "NWdOa3dZSTlTWTJSSFh0dmxuM3pzNXdJVE5yZG9zcUVYZWFJa1ZZ" + "QkVoYmhOdTU0cHAza3hvNlR1V0xpOWU2cFhlV2V0RXdtbEJ3dFda" + "bFBvaWIyajNUeExCa3NLWmZveUZ5ZWszODBtSGdKQXVtUV9JMmZq" + "ajk4Xzk3bWszaWhPWTRBZ1ZkQ0RqMXpfR0NvWmtHNVJxN25iQ0d5" + "b3N5S1d5RFgwMFpzLW5OcVZob0xlSXZYQzRubldkSk1aNnJvZ3h5" + "UVEifSwibm9uY2UiOiJub25jZSIsInVybCI6InVybCJ9"
    // {"Msg":"Hello JWS"}
    const PAYLOAD = "eyJNc2ciOiJIZWxsbyBKV1MifQ"
    // printf '<protected>.<payload>' | openssl dgst -binary -sha256 -sign testKey | b64raw
    const SIGNATURE = "YFyl_xz1E7TR-3E1bIuASTr424EgCvBHjt25WUFC2VaDjXYV0Rj_" + "Hd3dJ_2IRqBrXDZZ2n4ZeA_4mm3QFwmwyeDwe2sWElhb82lCZ8iX" + "uFnjeOmSOjx-nWwPa5ibCXzLq13zZ-OBV1Z4oN_TuailQeRoSfA3" + "nO8gG52mv1x2OMQ5MAFtt8jcngBLzts4AyhI6mBJ2w7Yaj3ZCriq" + "DWA3GLFvvHdW1Ba9Z01wtGT2CuZI7DUk_6Qj1b3BkBGcoKur5C9i" + "bUJtCkABwBMvBQNyD3MmXsrRFRTgvVlyU_yMaucYm7nmzEr_2PaQ" + "50rFt_9qOfJ4sfbLtG1Wwae57BQx1g"
    let (b, err) = jws_encode_json(claims, test_key, NO_KEY_ID, "nonce", "url")
    if err != nil {
        t.fatal(err)
    }
    let jws: struct { export protected: string `json:"Protected" xml:"Protected,xdefault"`, export payload: string `json:"Payload" xml:"Payload,xdefault"`, export signature: string `json:"Signature" xml:"Signature,xdefault"` } = struct { export protected: string `json:"Protected" xml:"Protected,xdefault"`, export payload: string `json:"Payload" xml:"Payload,xdefault"`, export signature: string `json:"Signature" xml:"Signature,xdefault"` } {}
    {
        let err_1 = json::unmarshal(b, &jws)
        if err_1 != nil {
            t.fatal(err_1)
        }
    }
    if jws.protected != PROTECTED {
        t.errorf("protected:\n%s\nwant:\n%s", jws.protected, PROTECTED)
    }
    if jws.payload != PAYLOAD {
        t.errorf("payload:\n%s\nwant:\n%s", jws.payload, PAYLOAD)
    }
    if jws.signature != SIGNATURE {
        t.errorf("signature:\n%s\nwant:\n%s", jws.signature, SIGNATURE)
    }
}

export function test_jws_encode_no_nonce(t: &testing::T) {
    let kid = ("https://example.org/account/1" as KeyID)
    let claims = "RawString"
    // {"alg":"ES256","kid":"https://example.org/account/1","nonce":"nonce","url":"url"}
    const PROTECTED = "eyJhbGciOiJFUzI1NiIsImtpZCI6Imh0dHBzOi8vZXhhbXBsZS5vcmcvYWNjb3VudC8xIiwidXJsIjoidXJsIn0"
    // "Raw String"
    const PAYLOAD = "RawString"
    let (b, mutable err) = jws_encode_json(claims, test_key_ec, kid, "", "url")
    if err != nil {
        t.fatal(err)
    }
    let jws: struct { export protected: string `json:"Protected" xml:"Protected,xdefault"`, export payload: string `json:"Payload" xml:"Payload,xdefault"`, export signature: string `json:"Signature" xml:"Signature,xdefault"` } = struct { export protected: string `json:"Protected" xml:"Protected,xdefault"`, export payload: string `json:"Payload" xml:"Payload,xdefault"`, export signature: string `json:"Signature" xml:"Signature,xdefault"` } {}
    {
        let mutable err_1 = json::unmarshal(b, &jws)
        if err_1 != nil {
            t.fatal(err_1)
        }
    }
    if jws.protected != PROTECTED {
        t.errorf("protected:\n%s\nwant:\n%s", jws.protected, PROTECTED)
    }
    if jws.payload != PAYLOAD {
        t.errorf("payload:\n%s\nwant:\n%s", jws.payload, PAYLOAD)
    }
    let (sig, _tmp) = base64::raw_url_encoding.decode_string(jws.signature)
    err = _tmp
    if err != nil {
        t.fatalf("jws.Signature: %v", err)
    }
    let (r, s) = (big::new_int(0), big::new_int(0))
    r.set_bytes(sig[..<sig.length() / 2])
    s.set_bytes(sig[sig.length() / 2..])
    let h = sha256::sum256(((PROTECTED + "." + PAYLOAD) as [byte]))
    if not ecdsa::verify(assert_as<&ecdsa::PublicKey>(test_key_ec.public()), h[..], r, s) {
        t.error("invalid signature")
    }
}

export function test_jws_encode_kid(t: &testing::T) {
    let kid = ("https://example.org/account/1" as KeyID)
    let claims = struct { export msg: string `json:"Msg" xml:"Msg,xdefault"` } { msg: "Hello JWS" }
    // {"alg":"ES256","kid":"https://example.org/account/1","nonce":"nonce","url":"url"}
    const PROTECTED = "eyJhbGciOiJFUzI1NiIsImtpZCI6Imh0dHBzOi8vZXhhbXBsZS5" + "vcmcvYWNjb3VudC8xIiwibm9uY2UiOiJub25jZSIsInVybCI6InVybCJ9"
    // {"Msg":"Hello JWS"}
    const PAYLOAD = "eyJNc2ciOiJIZWxsbyBKV1MifQ"
    let (b, mutable err) = jws_encode_json(claims, test_key_ec, kid, "nonce", "url")
    if err != nil {
        t.fatal(err)
    }
    let jws: struct { export protected: string `json:"Protected" xml:"Protected,xdefault"`, export payload: string `json:"Payload" xml:"Payload,xdefault"`, export signature: string `json:"Signature" xml:"Signature,xdefault"` } = struct { export protected: string `json:"Protected" xml:"Protected,xdefault"`, export payload: string `json:"Payload" xml:"Payload,xdefault"`, export signature: string `json:"Signature" xml:"Signature,xdefault"` } {}
    {
        let mutable err_1 = json::unmarshal(b, &jws)
        if err_1 != nil {
            t.fatal(err_1)
        }
    }
    if jws.protected != PROTECTED {
        t.errorf("protected:\n%s\nwant:\n%s", jws.protected, PROTECTED)
    }
    if jws.payload != PAYLOAD {
        t.errorf("payload:\n%s\nwant:\n%s", jws.payload, PAYLOAD)
    }
    let (sig, _tmp) = base64::raw_url_encoding.decode_string(jws.signature)
    err = _tmp
    if err != nil {
        t.fatalf("jws.Signature: %v", err)
    }
    let (r, s) = (big::new_int(0), big::new_int(0))
    r.set_bytes(sig[..<sig.length() / 2])
    s.set_bytes(sig[sig.length() / 2..])
    let h = sha256::sum256(((PROTECTED + "." + PAYLOAD) as [byte]))
    if not ecdsa::verify(assert_as<&ecdsa::PublicKey>(test_key_ec.public()), h[..], r, s) {
        t.error("invalid signature")
    }
}

export function test_jws_encode_jsonec(t: &testing::T) {
    let tt = ([struct { key: &ecdsa::PrivateKey, x: string, y: string, alg: string, crv: string }]) { struct { key: &ecdsa::PrivateKey, x: string, y: string, alg: string, crv: string } { key: test_key_ec, x: TEST_KEY_EC_PUB_X, y: TEST_KEY_EC_PUB_Y, alg: "ES256", crv: "P-256" }, struct { key: &ecdsa::PrivateKey, x: string, y: string, alg: string, crv: string } { key: test_key_ec384, x: TEST_KEY_EC384_PUB_X, y: TEST_KEY_EC384_PUB_Y, alg: "ES384", crv: "P-384" }, struct { key: &ecdsa::PrivateKey, x: string, y: string, alg: string, crv: string } { key: test_key_ec512, x: TEST_KEY_EC512_PUB_X, y: TEST_KEY_EC512_PUB_Y, alg: "ES512", crv: "P-521" } }
    for (i, test) in tt {
        let claims = struct { export msg: string `json:"Msg" xml:"Msg,xdefault"` } { msg: "Hello JWS" }
        let (mutable b, mutable err) = jws_encode_json(claims, test.key, NO_KEY_ID, "nonce", "url")
        if err != nil {
            t.errorf("%d: %v", i, err)
            continue
        }
        let jws: struct { export protected: string `json:"Protected" xml:"Protected,xdefault"`, export payload: string `json:"Payload" xml:"Payload,xdefault"`, export signature: string `json:"Signature" xml:"Signature,xdefault"` } = struct { export protected: string `json:"Protected" xml:"Protected,xdefault"`, export payload: string `json:"Payload" xml:"Payload,xdefault"`, export signature: string `json:"Signature" xml:"Signature,xdefault"` } {}
        {
            let mutable err_1 = json::unmarshal(b, &jws)
            if err_1 != nil {
                t.errorf("%d: %v", i, err_1)
                continue
            }
        }
        (b, err) = base64::raw_url_encoding.decode_string(jws.protected)
        if err != nil {
            t.errorf("%d: jws.Protected: %v", i, err)
        }
        let head: struct { export alg: string `json:"Alg" xml:"Alg,xdefault"`, export nonce: string `json:"Nonce" xml:"Nonce,xdefault"`, export url: string `json:"url" xml:"URL,xdefault"`, export kid: string `json:"kid" xml:"KID,xdefault"`, export jwk: struct { export crv: string `json:"Crv" xml:"Crv,xdefault"`, export kty: string `json:"Kty" xml:"Kty,xdefault"`, export x: string `json:"X" xml:"X,xdefault"`, export y: string `json:"Y" xml:"Y,xdefault"` } `json:"jwk" xml:"JWK,xdefault"` } = struct { export alg: string `json:"Alg" xml:"Alg,xdefault"`, export nonce: string `json:"Nonce" xml:"Nonce,xdefault"`, export url: string `json:"url" xml:"URL,xdefault"`, export kid: string `json:"kid" xml:"KID,xdefault"`, export jwk: struct { export crv: string `json:"Crv" xml:"Crv,xdefault"`, export kty: string `json:"Kty" xml:"Kty,xdefault"`, export x: string `json:"X" xml:"X,xdefault"`, export y: string `json:"Y" xml:"Y,xdefault"` } `json:"jwk" xml:"JWK,xdefault"` } {}
        {
            let mutable err_2 = json::unmarshal(b, &head)
            if err_2 != nil {
                t.errorf("%d: jws.Protected: %v", i, err_2)
            }
        }
        if head.alg != test.alg {
            t.errorf("%d: head.Alg = %q; want %q", i, head.alg, test.alg)
        }
        if head.nonce != "nonce" {
            t.errorf("%d: head.Nonce = %q; want nonce", i, head.nonce)
        }
        if head.url != "url" {
            t.errorf("%d: head.URL = %q; want 'url'", i, head.url)
        }
        if head.kid != "" {
            t.errorf("%d: head.KID = %q; want empty", i, head.kid)
        }
        if head.jwk.crv != test.crv {
            t.errorf("%d: head.JWK.Crv = %q; want %q", i, head.jwk.crv, test.crv)
        }
        if head.jwk.kty != "EC" {
            t.errorf("%d: head.JWK.Kty = %q; want EC", i, head.jwk.kty)
        }
        if head.jwk.x != test.x {
            t.errorf("%d: head.JWK.X = %q; want %q", i, head.jwk.x, test.x)
        }
        if head.jwk.y != test.y {
            t.errorf("%d: head.JWK.Y = %q; want %q", i, head.jwk.y, test.y)
        }
    }
}

struct CustomTestSigner {
    sig: [byte],
    pub: crypto::PublicKey,
}

export function (s: &CustomTestSigner).public() -> crypto::PublicKey {
    return s.pub
}

export function (s: &CustomTestSigner).sign(_: io::Reader, _: [byte], _: crypto::SignerOpts) -> ([byte], Error) {
    return (s.sig, nil)
}

struct CustomTestMessageSigner {
    private CustomTestSigner,
    msg: [byte],
    opts: crypto::SignerOpts,
}

export function (s: &CustomTestMessageSigner).sign(_: io::Reader, _: [byte], _: crypto::SignerOpts) -> ([byte], Error) {
    return (nil, errors::new("customTestSigner: Sign() called instead of SignMessage()"))
}

export function (mutable s: &CustomTestMessageSigner).sign_message(_: io::Reader, msg: [byte], opts: crypto::SignerOpts) -> ([byte], Error) {
    s.msg = msg
    s.opts = opts
    return (s.sig, nil)
}

export function test_jws_encode_json_custom(t: &testing::T) {
    let claims = struct { export msg: string `json:"Msg" xml:"Msg,xdefault"` } { msg: "hello" }
    // printf '{"Msg":"hello"}' | b64raw
    const PAYLOAD = "eyJNc2ciOiJoZWxsbyJ9"
    // printf 'testsig' | b64raw
    const TESTSIG = "dGVzdHNpZw"
    // the example P256 curve point from https://tools.ietf.org/html/rfc7515#appendix-A.3.1
    // encoded as ASN.1…
    const ES256STDSIG = "MEUCIA7RIVN5Y2xIPC9/FVgH1AKjsigDOvl8fheBmsMWnqZlAiEA" + "xQoH04w8cOXY8S2vCEpUgKZlkMXyk1Cajz9/ioOjVNU"
    // …and RFC7518 (https://tools.ietf.org/html/rfc7518#section-3.4)
    const ES256JWSIG = "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw" + "5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"
    // printf '{"alg":"ES256","jwk":{"crv":"P-256","kty":"EC","x":<testKeyECPubY>,"y":<testKeyECPubY>},"nonce":"nonce","url":"url"}' | b64raw
    const ES256PHEAD = "eyJhbGciOiJFUzI1NiIsImp3ayI6eyJjcnYiOiJQLTI1NiIsImt0" + "eSI6IkVDIiwieCI6IjVsaEV1ZzV4SzR4QkRaMm5BYmF4THRhTGl2" + "ODVieEo3ZVBkMWRrTzIzSFEiLCJ5IjoiNGFpSzcyc0JlVUFHa3Yw" + "VGFMc213b2tZVVl5TnhHc1M1RU1JS3dzTklLayJ9LCJub25jZSI6" + "Im5vbmNlIiwidXJsIjoidXJsIn0"
    // {"alg":"RS256","jwk":{"e":"AQAB","kty":"RSA","n":"..."},"nonce":"nonce","url":"url"}
    const RS256PHEAD = "eyJhbGciOiJSUzI1NiIsImp3ayI6eyJlIjoiQVFBQiIsImt0eSI6" + "IlJTQSIsIm4iOiI0eGdaM2VSUGt3b1J2eTdxZVJVYm1NRGUwVi14" + "SDllV0xkdTBpaGVlTGxybUQybXFXWGZQOUllU0tBcGJuMzRnOFR1" + "QVM5ZzV6aHE4RUxRM2ttanItS1Y4NkdBTWdJNlZBY0dscTNRcnpw" + "VENmXzMwQWI3LXphd3JmUmFGT05hMUh3RXpQWTFLSG5HVmt4SmM4" + "NWdOa3dZSTlTWTJSSFh0dmxuM3pzNXdJVE5yZG9zcUVYZWFJa1ZZ" + "QkVoYmhOdTU0cHAza3hvNlR1V0xpOWU2cFhlV2V0RXdtbEJ3dFda" + "bFBvaWIyajNUeExCa3NLWmZveUZ5ZWszODBtSGdKQXVtUV9JMmZq" + "ajk4Xzk3bWszaWhPWTRBZ1ZkQ0RqMXpfR0NvWmtHNVJxN25iQ0d5" + "b3N5S1d5RFgwMFpzLW5OcVZob0xlSXZYQzRubldkSk1aNnJvZ3h5" + "UVEifSwibm9uY2UiOiJub25jZSIsInVybCI6InVybCJ9"
    let tt = ([struct { name: string, phead: string, pub: crypto::PublicKey, stdsig: string, jwsig: string, msg_signer: boolean }]) { struct { name: string, phead: string, pub: crypto::PublicKey, stdsig: string, jwsig: string, msg_signer: boolean } { name: "ES256", phead: ES256PHEAD, pub: test_key_ec.public(), stdsig: ES256STDSIG, jwsig: ES256JWSIG, msg_signer: false }, struct { name: string, phead: string, pub: crypto::PublicKey, stdsig: string, jwsig: string, msg_signer: boolean } { name: "RS256", phead: RS256PHEAD, pub: test_key.public(), stdsig: TESTSIG, jwsig: TESTSIG, msg_signer: false }, struct { name: string, phead: string, pub: crypto::PublicKey, stdsig: string, jwsig: string, msg_signer: boolean } { name: "ES256-MessageSigner", phead: ES256PHEAD, pub: test_key_ec.public(), stdsig: ES256STDSIG, jwsig: ES256JWSIG, msg_signer: true }, struct { name: string, phead: string, pub: crypto::PublicKey, stdsig: string, jwsig: string, msg_signer: boolean } { name: "RS256-MessageSigner", phead: RS256PHEAD, pub: test_key.public(), stdsig: TESTSIG, jwsig: TESTSIG, msg_signer: true } }
    for tc in tt {
        let tc_1 = tc
        t.run(tc_1.name, function(t_1: &testing::T) {
            let (stdsig, mutable err) = base64::raw_std_encoding.decode_string(tc_1.stdsig)
            if err != nil {
                t_1.errorf("couldn't decode test vector: %v", err)
            }
            let cs = CustomTestSigner { sig: stdsig, pub: tc_1.pub }
            let mutable signer: crypto::Signer = &cs
            let mutable ms: &CustomTestMessageSigner = nil
            if tc_1.msg_signer {
                ms = &CustomTestMessageSigner { CustomTestSigner: cs }
                signer = ms
            }
            let (b, _tmp) = jws_encode_json(claims, signer, NO_KEY_ID, "nonce", "url")
            err = _tmp
            if err != nil {
                t_1.fatal(err)
            }
            let j: JsonWebSignature = JsonWebSignature {}
            {
                let mutable err_1 = json::unmarshal(b, &j)
                if err_1 != nil {
                    t_1.fatal(err_1)
                }
            }
            if j.protected != tc_1.phead {
                t_1.errorf("j.Protected = %q\nwant %q", j.protected, tc_1.phead)
            }
            if j.payload != PAYLOAD {
                t_1.errorf("j.Payload = %q\nwant %q", j.payload, PAYLOAD)
            }
            if j.sig != tc_1.jwsig {
                t_1.errorf("j.Sig = %q\nwant %q", j.sig, tc_1.jwsig)
            }
            if ms != nil {
                {
                    let want = tc_1.phead + "." + PAYLOAD
                    if (ms.msg as string) != want {
                        t_1.errorf("msg = %q; want %q", ms.msg, want)
                    }
                }
                if ms.opts != crypto::SHA256 {
                    t_1.errorf("opts = %v; want %v", ms.opts, crypto::SHA256)
                }
            }
        })
    }
}

export function test_jws_with_mac(t: &testing::T) {
    let b64_key = "hJtXIZ2uSN5kbQfbtTNWbpdmhkV8FJG-Onbc6mxCcYg"
    let raw_payload = (("It\xe2\x80\x99s a dangerous business, Frodo, going out your " + "door. You step onto the road, and if you don't keep your feet, " + "there\xe2\x80\x99s no knowing where you might be swept off " + "to.") as [byte])
    let protected = "eyJhbGciOiJIUzI1NiIsImtpZCI6IjAxOGMwYWU1LTRkOWItNDcxYi1iZmQ2LW" + "VlZjMxNGJjNzAzNyJ9"
    let payload = "SXTigJlzIGEgZGFuZ2Vyb3VzIGJ1c2luZXNzLCBGcm9kbywg" + "Z29pbmcgb3V0IHlvdXIgZG9vci4gWW91IHN0ZXAgb250byB0aGUgcm9h" + "ZCwgYW5kIGlmIHlvdSBkb24ndCBrZWVwIHlvdXIgZmVldCwgdGhlcmXi" + "gJlzIG5vIGtub3dpbmcgd2hlcmUgeW91IG1pZ2h0IGJlIHN3ZXB0IG9m" + "ZiB0by4"
    let sig = "s0h6KThzkfBBBkLspW1h84VsJZFTsPPqMDA7g1Md7p0"
    let (key, mutable err) = base64::raw_url_encoding.decode_string(b64_key)
    if err != nil {
        t.fatalf("unable to decode key: %q", b64_key)
    }
    let (got, _tmp) = jws_with_mac(key, "018c0ae5-4d9b-471b-bfd6-eef314bc7037", "", raw_payload)
    err = _tmp
    if err != nil {
        t.fatalf("jwsWithMAC() = %q", err)
    }
    if got.protected != protected {
        t.errorf("got.Protected = %q\nwant %q", got.protected, protected)
    }
    if got.payload != payload {
        t.errorf("got.Payload = %q\nwant %q", got.payload, payload)
    }
    if got.sig != sig {
        t.errorf("got.Signature = %q\nwant %q", got.sig, sig)
    }
}

export function test_jws_with_mac_error(t: &testing::T) {
    let p = "{}"
    {
        let (_, err) = jws_with_mac(nil, "", "", (p as [byte]))
        if err == nil {
            t.errorf("jwsWithMAC(nil, ...) = success; want err")
        }
    }
}

export function test_jwk_thumbprint_rsa(t: &testing::T) {
    const BASE64_N = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAt" + "VT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn6" + "4tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FD" + "W2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n9" + "1CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINH" + "aQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"
    const BASE64_E = "AQAB"
    const EXPECTED = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
    let (mutable b, mutable err) = base64::raw_url_encoding.decode_string(BASE64_N)
    if err != nil {
        t.fatalf("Error parsing example key N: %v", err)
    }
    let n = (&big::Int {}).set_bytes(b)
    (b, err) = base64::raw_url_encoding.decode_string(BASE64_E)
    if err != nil {
        t.fatalf("Error parsing example key E: %v", err)
    }
    let e = (&big::Int {}).set_bytes(b)
    let pub = &rsa::PublicKey { n: n, e: (e.uint64() as integer) }
    let (th, _tmp) = jwk_thumbprint(pub)
    err = _tmp
    if err != nil {
        t.error(err)
    }
    if th != EXPECTED {
        t.errorf("thumbprint = %q; want %q", th, EXPECTED)
    }
}

export function test_jwk_thumbprint_ec(t: &testing::T) {
    const BASE64_X = "AHKZLLOsCOzz5cY97ewNUajB957y-C-U88c3v13nmGZx6sYl_oJXu9A5RkT" + "KqjqvjyekWF-7ytDyRXYgCF5cj0Kt"
    const BASE64_Y = "AdymlHvOiLxXkEhayXQnNCvDX4h9htZaCJN34kfmC6pV5OhQHiraVySsUda" + "QkAgDPrwQrJmbnX9cwlGfP-HqHZR1"
    const EXPECTED = "dHri3SADZkrush5HU_50AoRhcKFryN-PI6jPBtPL55M"
    let (mutable b, mutable err) = base64::raw_url_encoding.decode_string(BASE64_X)
    if err != nil {
        t.fatalf("Error parsing example key X: %v", err)
    }
    let x = (&big::Int {}).set_bytes(b)
    (b, err) = base64::raw_url_encoding.decode_string(BASE64_Y)
    if err != nil {
        t.fatalf("Error parsing example key Y: %v", err)
    }
    let y = (&big::Int {}).set_bytes(b)
    let pub = &ecdsa::PublicKey { curve: elliptic::p521(), x: x, y: y }
    let (th, _tmp) = jwk_thumbprint(pub)
    err = _tmp
    if err != nil {
        t.error(err)
    }
    if th != EXPECTED {
        t.errorf("thumbprint = %q; want %q", th, EXPECTED)
    }
}

export function test_jwk_thumbprint_err_unsupported_key(t: &testing::T) {
    let (_, err) = jwk_thumbprint(struct {} {})
    if err != err_unsupported_key {
        t.errorf("err = %q; want %q", err, err_unsupported_key)
    }
}
