// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module agent

import testing

function add_test_key(t: &testing::T, a: Agent, key_name: string) {
    let err = a.add(AddedKey { private_key: test_private_keys[key_name], comment: key_name })
    if err != nil {
        t.fatalf("failed to add key %q: %v", key_name, err)
    }
}

function remove_test_key(t: &testing::T, a: Agent, key_name: string) {
    let err = a.remove(test_public_keys[key_name])
    if err != nil {
        t.fatalf("failed to remove key %q: %v", key_name, err)
    }
}

function validate_listed_keys(t: &testing::T, a: Agent, expected_keys: [string]) {
    let (listed_keys, err) = a.list()
    if err != nil {
        t.fatalf("failed to list keys: %v", err)
        return
    }
    if listed_keys.length() != expected_keys.length() {
        t.fatalf("expected %d key, got %d", expected_keys.length(), listed_keys.length())
        return
    }
    let mutable actual_keys = ({string: boolean})::new()
    for key in listed_keys {
        actual_keys[key.comment] = true
    }
    let mutable matched_keys = ({string: boolean})::new()
    for expected_key in expected_keys {
        if not actual_keys[expected_key] {
            t.fatalf("expected key %q, but was not found", expected_key)
        } else {
            matched_keys[expected_key] = true
        }
    }
    for (actual_key, _) in actual_keys {
        if not matched_keys[actual_key] {
            t.fatalf("key %q was found, but was not expected", actual_key)
        }
    }
}

export function test_keyring_adding_and_removing(t: &testing::T) {
    let mutable key_names = ([string]) { "ecdsa", "ed25519", "rsa", "user" }
    let k = new_keyring()
    for key_name in key_names {
        add_test_key(t, k, key_name)
    }
    validate_listed_keys(t, k, key_names)
    let key_to_remove = key_names[1]
    key_names = key_names[..<1].extend(key_names[2..])
    remove_test_key(t, k, key_to_remove)
    validate_listed_keys(t, k, key_names)
    let err = k.remove_all()
    if err != nil {
        t.fatalf("failed to remove all keys: %v", err)
    }
    validate_listed_keys(t, k, ([string])::with_length(0))
}

export function test_add_duplicate_key(t: &testing::T) {
    let key_names = ([string]) { "rsa", "user" }
    let k = new_keyring()
    for key_name in key_names {
        add_test_key(t, k, key_name)
    }
    validate_listed_keys(t, k, key_names)
    for key_name_1 in key_names {
        add_test_key(t, k, key_name_1)
    }
    validate_listed_keys(t, k, key_names)
    let key_name_2 = key_names[0]
    let added_key = AddedKey { private_key: test_private_keys[key_name_2], comment: "comment updated" }
    let mutable err = k.add(added_key)
    if err != nil {
        t.fatalf("failed to add key %q: %v", key_name_2, err)
    }
    let (keys, _tmp) = k.list()
    err = _tmp
    if err != nil {
        t.fatalf("failed to list keys: %v", err)
    }
    if keys.length() != key_names.length() {
        t.fatalf("expected %d keys, got %d", key_names.length(), keys.length())
    }
    let mutable is_found = false
    for key in keys {
        if key.comment == added_key.comment {
            is_found = true
        }
    }
    if not is_found {
        t.fatal("key with the updated comment not found")
    }
}

export function test_add_key_with_constraints(t: &testing::T) {
    let (agent, cleanup) = start_keyring_agent(t)
    defer cleanup()
    let constraints = ([ConstraintExtension]) { ConstraintExtension { extension_name: "extension1", extension_details: ("details1" as [byte]) } }
    let key = test_private_keys["rsa"]
    let err = agent.add(AddedKey { private_key: key, constraint_extensions: constraints })
    if err == nil {
        t.fatal("adding a key with unsupported constraints succeeded")
    }
}

export function test_add_key_with_confirm_before_use(t: &testing::T) {
    let (agent, cleanup) = start_keyring_agent(t)
    defer cleanup()
    let key = test_private_keys["rsa"]
    let err = agent.add(AddedKey { private_key: key, confirm_before_use: true })
    if err == nil {
        t.fatal("adding a key with confirm before use constraint succeeded")
    }
}
