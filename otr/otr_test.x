// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module otr

import bufio
import bytes
import crypto.rand
import encoding.hex
import math.big
import os
import os.exec
import testing

let is_query_tests = ([struct { msg: string, expected_version: integer }]) { struct { msg: string, expected_version: integer } { msg: "foo", expected_version: 0 }, struct { msg: string, expected_version: integer } { msg: "?OtR", expected_version: 0 }, struct { msg: string, expected_version: integer } { msg: "?OtR?", expected_version: 0 }, struct { msg: string, expected_version: integer } { msg: "?OTR?", expected_version: 0 }, struct { msg: string, expected_version: integer } { msg: "?OTRv?", expected_version: 0 }, struct { msg: string, expected_version: integer } { msg: "?OTRv1?", expected_version: 0 }, struct { msg: string, expected_version: integer } { msg: "?OTR?v1?", expected_version: 0 }, struct { msg: string, expected_version: integer } { msg: "?OTR?v?", expected_version: 0 }, struct { msg: string, expected_version: integer } { msg: "?OTR?v2?", expected_version: 2 }, struct { msg: string, expected_version: integer } { msg: "?OTRv2?", expected_version: 2 }, struct { msg: string, expected_version: integer } { msg: "?OTRv23?", expected_version: 2 }, struct { msg: string, expected_version: integer } { msg: "?OTRv23 ?", expected_version: 0 } }

export function test_is_query(t: &testing::T) {
    for (i, test) in is_query_tests {
        let version = is_query((test.msg as [byte]))
        if version != test.expected_version {
            t.errorf("#%d: got %d, want %d", i, version, test.expected_version)
        }
    }
}

let alice_private_key_hex = "000000000080c81c2cb2eb729b7e6fd48e975a932c638b3a9055478583afa46755683e30102447f6da2d8bec9f386bbb5da6403b0040fee8650b6ab2d7f32c55ab017ae9b6aec8c324ab5844784e9a80e194830d548fb7f09a0410df2c4d5c8bc2b3e9ad484e65412be689cf0834694e0839fb2954021521ffdffb8f5c32c14dbf2020b3ce7500000014da4591d58def96de61aea7b04a8405fe1609308d000000808ddd5cb0b9d66956e3dea5a915d9aba9d8a6e7053b74dadb2fc52f9fe4e5bcc487d2305485ed95fed026ad93f06ebb8c9e8baf693b7887132c7ffdd3b0f72f4002ff4ed56583ca7c54458f8c068ca3e8a4dfa309d1dd5d34e2a4b68e6f4338835e5e0fb4317c9e4c7e4806dafda3ef459cd563775a586dd91b1319f72621bf3f00000080b8147e74d8c45e6318c37731b8b33b984a795b3653c2cd1d65cc99efe097cb7eb2fa49569bab5aab6e8a1c261a27d0f7840a5e80b317e6683042b59b6dceca2879c6ffc877a465be690c15e4a42f9a7588e79b10faac11b1ce3741fcef7aba8ce05327a2c16d279ee1b3d77eb783fb10e3356caa25635331e26dd42b8396c4d00000001420bec691fea37ecea58a5c717142f0b804452f57"

let alice_fingerprint_hex = "0bb01c360424522e94ee9c346ce877a1a4288b2f"

let bob_private_key_hex = "000000000080a5138eb3d3eb9c1d85716faecadb718f87d31aaed1157671d7fee7e488f95e8e0ba60ad449ec732710a7dec5190f7182af2e2f98312d98497221dff160fd68033dd4f3a33b7c078d0d9f66e26847e76ca7447d4bab35486045090572863d9e4454777f24d6706f63e02548dfec2d0a620af37bbc1d24f884708a212c343b480d00000014e9c58f0ea21a5e4dfd9f44b6a9f7f6a9961a8fa9000000803c4d111aebd62d3c50c2889d420a32cdf1e98b70affcc1fcf44d59cca2eb019f6b774ef88153fb9b9615441a5fe25ea2d11b74ce922ca0232bd81b3c0fcac2a95b20cb6e6c0c5c1ace2e26f65dc43c751af0edbb10d669890e8ab6beea91410b8b2187af1a8347627a06ecea7e0f772c28aae9461301e83884860c9b656c722f0000008065af8625a555ea0e008cd04743671a3cda21162e83af045725db2eb2bb52712708dc0cc1a84c08b3649b88a966974bde27d8612c2861792ec9f08786a246fcadd6d8d3a81a32287745f309238f47618c2bd7612cb8b02d940571e0f30b96420bcd462ff542901b46109b1e5ad6423744448d20a57818a8cbb1647d0fea3b664e0000001440f9f2eb554cb00d45a5826b54bfa419b6980e48"

export function test_key_serialization(t: &testing::T) {
    let priv: PrivateKey = PrivateKey {}
    let (alice_private_key, _) = hex::decode_string(alice_private_key_hex)
    let (rest, ok) = priv.parse(alice_private_key)
    if not ok {
        t.error("failed to parse private key")
    }
    if rest.length() > 0 {
        t.error("data remaining after parsing private key")
    }
    let out = priv.serialize(nil)
    if not bytes::equal(alice_private_key, out) {
        t.errorf("serialization (%x) is not equal to original (%x)", out, alice_private_key)
    }
    let (alice_fingerprint, _) = hex::decode_string(alice_fingerprint_hex)
    let fingerprint = priv.PublicKey.fingerprint()
    if not bytes::equal(alice_fingerprint, fingerprint) {
        t.errorf("fingerprint (%x) is not equal to expected value (%x)", fingerprint, alice_fingerprint)
    }
}

const LIB_OTR_PRIVATE_KEY = "(privkeys\n (account\n(name \"foo@example.com\")\n(protocol prpl-jabber)\n(private-key\n (dsa\n  (p #00FC07ABCF0DC916AFF6E9AE47BEF60C7AB9B4D6B2469E436630E36F8A489BE812486A09F30B71224508654940A835301ACC525A4FF133FC152CC53DCC59D65C30A54F1993FE13FE63E5823D4C746DB21B90F9B9C00B49EC7404AB1D929BA7FBA12F2E45C6E0A651689750E8528AB8C031D3561FECEE72EBB4A090D450A9B7A857#)\n  (q #00997BD266EF7B1F60A5C23F3A741F2AEFD07A2081#)\n  (g #535E360E8A95EBA46A4F7DE50AD6E9B2A6DB785A66B64EB9F20338D2A3E8FB0E94725848F1AA6CC567CB83A1CC517EC806F2E92EAE71457E80B2210A189B91250779434B41FC8A8873F6DB94BEA7D177F5D59E7E114EE10A49CFD9CEF88AE43387023B672927BA74B04EB6BBB5E57597766A2F9CE3857D7ACE3E1E3BC1FC6F26#)\n  (y #0AC8670AD767D7A8D9D14CC1AC6744CD7D76F993B77FFD9E39DF01E5A6536EF65E775FCEF2A983E2A19BD6415500F6979715D9FD1257E1FE2B6F5E1E74B333079E7C880D39868462A93454B41877BE62E5EF0A041C2EE9C9E76BD1E12AE25D9628DECB097025DD625EF49C3258A1A3C0FF501E3DC673B76D7BABF349009B6ECF#)\n  (x #14D0345A3562C480A039E3C72764F72D79043216#)\n  )\n )\n )\n)"

export function test_parse_lib_otr_private_key(t: &testing::T) {
    let priv: PrivateKey = PrivateKey {}
    if not priv.import((LIB_OTR_PRIVATE_KEY as [byte])) {
        t.fatalf("Failed to import sample private key")
    }
}

export function test_sign_verify(t: &testing::T) {
    let priv: PrivateKey = PrivateKey {}
    let (alice_private_key, _) = hex::decode_string(alice_private_key_hex)
    let (_, mutable ok) = priv.parse(alice_private_key)
    if not ok {
        t.error("failed to parse private key")
    }
    let msg: [byte; 32] = ([byte; 32])::zero()
    rand::reader.read(msg[..])
    let mutable sig = priv.sign(rand::reader, msg[..])
    let (rest, _tmp) = priv.PublicKey.verify(msg[..], sig)
    ok = _tmp
    if not ok {
        t.errorf("signature (%x) of %x failed to verify", sig, msg[..])
    } else if rest.length() > 0 {
        t.error("signature data remains after verification")
    }
    sig[10] ^= 80
    (_, ok) = priv.PublicKey.verify(msg[..], sig)
    if ok {
        t.errorf("corrupted signature (%x) of %x verified", sig, msg[..])
    }
}

function setup_conversation(t: &testing::T) -> (&Conversation, &Conversation) {
    let mutable alice: &Conversation = nil
    _ = alice
    let mutable bob: &Conversation = nil
    _ = bob
    let (alice_private_key, _) = hex::decode_string(alice_private_key_hex)
    let (bob_private_key, _) = hex::decode_string(bob_private_key_hex)
    (alice, bob) = (&Conversation {}, &Conversation {})
    alice.private_key = &PrivateKey {}
    bob.private_key = &PrivateKey {}
    alice.private_key.parse(alice_private_key)
    bob.private_key.parse(bob_private_key)
    alice.fragment_size = 100
    bob.fragment_size = 100
    if alice.is_encrypted() {
        t.error("Alice believes that the conversation is secure before we've started")
    }
    if bob.is_encrypted() {
        t.error("Bob believes that the conversation is secure before we've started")
    }
    perform_handshake(t, alice, bob)
    return (alice, bob)
}

function perform_handshake(t: &testing::T, alice: &Conversation, bob: &Conversation) {
    let mutable alices_message: [[byte]] = nil
    let mutable bobs_message: [[byte]] = nil
    let mutable out: [byte] = nil
    let mutable alice_change: SecurityChange = 0
    let mutable bob_change: SecurityChange = 0
    let mutable err: Error = nil
    alices_message = alices_message.appending((query_message as [byte]))
    {
        let mutable round = 0
        while (alices_message.length() > 0) or (bobs_message.length() > 0) {
            bobs_message = nil
            for (i, msg) in alices_message {
                (out, _, bob_change, bobs_message, err) = bob.receive(msg)
                if out.length() > 0 {
                    t.errorf("Bob generated output during key exchange, round %d, message %d", round, i)
                }
                if err != nil {
                    t.fatalf("Bob returned an error, round %d, message %d (%x): %s", round, i, msg, err)
                }
                if (bobs_message.length() > 0) and (i != (alices_message.length() - 1)) {
                    t.errorf("Bob produced output while processing a fragment, round %d, message %d", round, i)
                }
            }
            alices_message = nil
            for (i_1, msg_1) in bobs_message {
                (out, _, alice_change, alices_message, err) = alice.receive(msg_1)
                if out.length() > 0 {
                    t.errorf("Alice generated output during key exchange, round %d, message %d", round, i_1)
                }
                if err != nil {
                    t.fatalf("Alice returned an error, round %d, message %d (%x): %s", round, i_1, msg_1, err)
                }
                if (alices_message.length() > 0) and (i_1 != (bobs_message.length() - 1)) {
                    t.errorf("Alice produced output while processing a fragment, round %d, message %d", round, i_1)
                }
            }
            round += 1
        }
    }
    if alice_change != NEW_KEYS {
        t.errorf("Alice terminated without signaling new keys")
    }
    if bob_change != NEW_KEYS {
        t.errorf("Bob terminated without signaling new keys")
    }
    if not bytes::equal(alice.ssid[..], bob.ssid[..]) {
        t.errorf("Session identifiers don't match. Alice has %x, Bob has %x", alice.ssid[..], bob.ssid[..])
    }
    if not alice.is_encrypted() {
        t.error("Alice doesn't believe that the conversation is secure")
    }
    if not bob.is_encrypted() {
        t.error("Bob doesn't believe that the conversation is secure")
    }
}

const FIRST_ROUND_TRIP = 0
const SUBSEQUENT_ROUND_TRIP = 1
const NO_MAC_KEY_CHECK = 2

function round_trip(t: &testing::T, alice: &Conversation, bob: &Conversation, message: [byte], mac_key_check: integer) {
    let (alices_message, mutable err) = alice.send(message)
    if err != nil {
        t.errorf("Error from Alice sending message: %s", err)
    }
    if alice.old_ma_cs.length() != 0 {
        t.errorf("Alice has not revealed all MAC keys")
    }
    for (i, msg) in alices_message {
        let (out, encrypted, _, _, mutable err_1) = bob.receive(msg)
        if err_1 != nil {
            t.errorf("Error generated while processing test message: %s", err_1.error())
        }
        if out.length() > 0 {
            if i != (alices_message.length() - 1) {
                t.fatal("Bob produced a message while processing a fragment of Alice's")
            }
            if not encrypted {
                t.errorf("Message was not marked as encrypted")
            }
            if not bytes::equal(out, message) {
                t.errorf("Message corrupted: got %x, want %x", out, message)
            }
        }
    }
    when mac_key_check is {
        FIRST_ROUND_TRIP => {
            if bob.old_ma_cs.length() != 0 {
                t.errorf("Bob should not have MAC keys to reveal")
            }
        }
        SUBSEQUENT_ROUND_TRIP => {
            if bob.old_ma_cs.length() != 40 {
                t.errorf("Bob has %d bytes of MAC keys to reveal, but should have 40", bob.old_ma_cs.length())
            }
        }
    }
    let (bobs_message, _tmp) = bob.send(message)
    err = _tmp
    if err != nil {
        t.errorf("Error from Bob sending message: %s", err)
    }
    if bob.old_ma_cs.length() != 0 {
        t.errorf("Bob has not revealed all MAC keys")
    }
    for (i_1, msg_1) in bobs_message {
        let (out_1, encrypted_1, _, _, mutable err_2) = alice.receive(msg_1)
        if err_2 != nil {
            t.errorf("Error generated while processing test message: %s", err_2.error())
        }
        if out_1.length() > 0 {
            if i_1 != (bobs_message.length() - 1) {
                t.fatal("Alice produced a message while processing a fragment of Bob's")
            }
            if not encrypted_1 {
                t.errorf("Message was not marked as encrypted")
            }
            if not bytes::equal(out_1, message) {
                t.errorf("Message corrupted: got %x, want %x", out_1, message)
            }
        }
    }
    when mac_key_check is {
        FIRST_ROUND_TRIP => {
            if alice.old_ma_cs.length() != 20 {
                t.errorf("Alice has %d bytes of MAC keys to reveal, but should have 20", alice.old_ma_cs.length())
            }
        }
        SUBSEQUENT_ROUND_TRIP => {
            if alice.old_ma_cs.length() != 40 {
                t.errorf("Alice has %d bytes of MAC keys to reveal, but should have 40", alice.old_ma_cs.length())
            }
        }
    }
}

export function test_conversation(t: &testing::T) {
    let (alice, bob) = setup_conversation(t)
    let test_messages = ([[byte]]) { ("hello" as [byte]), ("bye" as [byte]) }
    let mutable round_trip_type = FIRST_ROUND_TRIP
    for test_message in test_messages {
        round_trip(t, alice, bob, test_message, round_trip_type)
        round_trip_type = SUBSEQUENT_ROUND_TRIP
    }
}

export function test_good_smp(t: &testing::T) {
    let mutable alice: Conversation = Conversation {}
    let mutable bob: Conversation = Conversation {}
    alice.smp.secret = (&big::Int {}).set_int64(42)
    bob.smp.secret = alice.smp.secret
    let mutable alices_messages: [Tlv] = nil
    let mutable bobs_messages: [Tlv] = nil
    let mutable alice_complete: boolean = false
    let mutable bob_complete: boolean = false
    let mutable err: Error = nil
    let mutable out: Tlv = Tlv {}
    alices_messages = alice.start_smp("")
    {
        let mutable round = 0
        while (alices_messages.length() > 0) or (bobs_messages.length() > 0) {
            bobs_messages = bobs_messages[..<0]
            for (i, msg) in alices_messages {
                (out, bob_complete, err) = bob.process_smp(msg)
                if err != nil {
                    t.errorf("Error from Bob in round %d: %s", round, err)
                }
                if bob_complete and (i != (alices_messages.length() - 1)) {
                    t.errorf("Bob returned a completed signal before processing all of Alice's messages in round %d", round)
                }
                if out.typ != 0 {
                    bobs_messages = bobs_messages.appending(out)
                }
            }
            alices_messages = alices_messages[..<0]
            for (i_1, msg_1) in bobs_messages {
                (out, alice_complete, err) = alice.process_smp(msg_1)
                if err != nil {
                    t.errorf("Error from Alice in round %d: %s", round, err)
                }
                if alice_complete and (i_1 != (bobs_messages.length() - 1)) {
                    t.errorf("Alice returned a completed signal before processing all of Bob's messages in round %d", round)
                }
                if out.typ != 0 {
                    alices_messages = alices_messages.appending(out)
                }
            }
            round += 1
        }
    }
    if not alice_complete or not bob_complete {
        t.errorf("SMP completed without both sides reporting success: alice: %v, bob: %v\n", alice_complete, bob_complete)
    }
}

export function test_bad_smp(t: &testing::T) {
    let mutable alice: Conversation = Conversation {}
    let mutable bob: Conversation = Conversation {}
    alice.smp.secret = (&big::Int {}).set_int64(42)
    bob.smp.secret = (&big::Int {}).set_int64(43)
    let mutable alices_messages: [Tlv] = nil
    let mutable bobs_messages: [Tlv] = nil
    alices_messages = alice.start_smp("")
    {
        let mutable round = 0
        while (alices_messages.length() > 0) or (bobs_messages.length() > 0) {
            bobs_messages = bobs_messages[..<0]
            for msg in alices_messages {
                let (out, complete, _) = bob.process_smp(msg)
                if complete {
                    t.errorf("Bob signaled completion in round %d", round)
                }
                if out.typ != 0 {
                    bobs_messages = bobs_messages.appending(out)
                }
            }
            alices_messages = alices_messages[..<0]
            for msg_1 in bobs_messages {
                let (out_1, complete_1, _) = alice.process_smp(msg_1)
                if complete_1 {
                    t.errorf("Alice signaled completion in round %d", round)
                }
                if out_1.typ != 0 {
                    alices_messages = alices_messages.appending(out_1)
                }
            }
            round += 1
        }
    }
}

export function test_rehandshaking(t: &testing::T) {
    let (alice, bob) = setup_conversation(t)
    round_trip(t, alice, bob, ("test" as [byte]), FIRST_ROUND_TRIP)
    round_trip(t, alice, bob, ("test 2" as [byte]), SUBSEQUENT_ROUND_TRIP)
    round_trip(t, alice, bob, ("test 3" as [byte]), SUBSEQUENT_ROUND_TRIP)
    round_trip(t, alice, bob, ("test 4" as [byte]), SUBSEQUENT_ROUND_TRIP)
    round_trip(t, alice, bob, ("test 5" as [byte]), SUBSEQUENT_ROUND_TRIP)
    round_trip(t, alice, bob, ("test 6" as [byte]), SUBSEQUENT_ROUND_TRIP)
    round_trip(t, alice, bob, ("test 7" as [byte]), SUBSEQUENT_ROUND_TRIP)
    round_trip(t, alice, bob, ("test 8" as [byte]), SUBSEQUENT_ROUND_TRIP)
    perform_handshake(t, alice, bob)
    round_trip(t, alice, bob, ("test" as [byte]), NO_MAC_KEY_CHECK)
    round_trip(t, alice, bob, ("test 2" as [byte]), NO_MAC_KEY_CHECK)
}

export function test_against_lib_otr(t: &testing::T) {
    t.skip("This test requires otr.c.test to be built as /tmp/a.out")
    let (alice_private_key, _) = hex::decode_string(alice_private_key_hex)
    let mutable alice: Conversation = Conversation {}
    alice.private_key = &PrivateKey {}
    alice.private_key.parse(alice_private_key)
    let mutable cmd = exec::command("/tmp/a.out")
    cmd.stderr = os::stderr
    let (out, mutable err) = cmd.stdin_pipe()
    if err != nil {
        t.fatal(err)
    }
    defer out.close()
    let (stdout, _tmp) = cmd.stdout_pipe()
    err = _tmp
    if err != nil {
        t.fatal(err)
    }
    let in = bufio::new_reader(stdout)
    {
        let mutable err_1 = cmd.start()
        if err_1 != nil {
            t.fatal(err_1)
        }
    }
    out.write((query_message as [byte]))
    out.write(("\n" as [byte]))
    let expected_text = ("test message" as [byte])
    loop {
        let (line, is_prefix, mutable err_2) = in.read_line()
        if is_prefix {
            t.fatal("line from subprocess too long")
        }
        if err_2 != nil {
            t.fatal(err_2)
        }
        let (text, encrypted, change, alices_message, _tmp_1) = alice.receive(line)
        err_2 = _tmp_1
        if err_2 != nil {
            t.fatal(err_2)
        }
        for msg in alices_message {
            out.write(msg)
            out.write(("\n" as [byte]))
        }
        if change == NEW_KEYS {
            let (alices_message_1, mutable err_3) = alice.send(("Go -> libotr test message" as [byte]))
            if err_3 != nil {
                t.fatalf("error sending message: %s", err_3.error())
            } else {
                for msg_1 in alices_message_1 {
                    out.write(msg_1)
                    out.write(("\n" as [byte]))
                }
            }
        }
        if text.length() > 0 {
            if not bytes::equal(text, expected_text) {
                t.fatalf("expected %x, but got %x", expected_text, text)
            }
            if not encrypted {
                t.fatal("message wasn't encrypted")
            }
        }
    }
}
