// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module bcrypt

import bytes
import fmt
import testing

export function test_bcrypting_is_easy(t: &testing::T) {
    let pass = ("mypassword" as [byte])
    let (hp, mutable err) = generate_from_password(pass, 0)
    if err != nil {
        t.fatalf("GenerateFromPassword error: %s", err)
    }
    if compare_hash_and_password(hp, pass) != nil {
        t.errorf("%v should hash %s correctly", hp, pass)
    }
    let not_pass = "notthepass"
    err = compare_hash_and_password(hp, (not_pass as [byte]))
    if err != err_mismatched_hash_and_password {
        t.errorf("%v and %s should be mismatched", hp, not_pass)
    }
}

export function test_bcrypting_is_correct(t: &testing::T) {
    let pass = ("allmine" as [byte])
    let salt = ("XajjQvNhvvRt5GSeFk1xFe" as [byte])
    let expected_hash = ("$2a$10$XajjQvNhvvRt5GSeFk1xFeyqRrsxkhBkUiQeg0dt.wU1qD4aFDcga" as [byte])
    let (hash, mutable err) = bcrypt(pass, 10, salt)
    if err != nil {
        t.fatalf("bcrypt blew up: %v", err)
    }
    if not bytes::has_suffix(expected_hash, hash) {
        t.errorf("%v should be the suffix of %v", hash, expected_hash)
    }
    let (h, _tmp) = new_from_hash(expected_hash)
    err = _tmp
    if err != nil {
        t.errorf("Unable to parse %s: %v", (expected_hash as string), err)
    }
    if (err == nil) and not bytes::equal(expected_hash, h.hash()) {
        t.errorf("Parsed hash %v should equal %v", h.hash(), expected_hash)
    }
}

export function test_very_short_passwords(t: &testing::T) {
    let key = ("k" as [byte])
    let salt = ("XajjQvNhvvRt5GSeFk1xFe" as [byte])
    let (_, err) = bcrypt(key, 10, salt)
    if err != nil {
        t.errorf("One byte key resulted in error: %s", err)
    }
}

export function test_too_long_passwords_work(t: &testing::T) {
    let salt = ("XajjQvNhvvRt5GSeFk1xFe" as [byte])
    let too_long_pass = ("012345678901234567890123456789012345678901234567890123456" as [byte])
    let too_long_expected = ("$2a$10$XajjQvNhvvRt5GSeFk1xFe5l47dONXg781AmZtd869sO8zfsHuw7C" as [byte])
    let (hash, err) = bcrypt(too_long_pass, 10, salt)
    if err != nil {
        t.fatalf("bcrypt blew up on long password: %v", err)
    }
    if not bytes::has_suffix(too_long_expected, hash) {
        t.errorf("%v should be the suffix of %v", hash, too_long_expected)
    }
}

export struct InvalidHashTest {
    err: Error,
    hash: [byte],
}

let invalid_tests = ([InvalidHashTest]) { InvalidHashTest { err: err_hash_too_short, hash: ("$2a$10$fooo" as [byte]) }, InvalidHashTest { err: err_hash_too_short, hash: ("$2a" as [byte]) }, InvalidHashTest { err: ('3' as HashVersionTooNewError), hash: ("$3a$10$sssssssssssssssssssssshhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh" as [byte]) }, InvalidHashTest { err: ('%' as InvalidHashPrefixError), hash: ("%2a$10$sssssssssssssssssssssshhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh" as [byte]) }, InvalidHashTest { err: (32 as InvalidCostError), hash: ("$2a$32$sssssssssssssssssssssshhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh" as [byte]) } }

export function test_invalid_hash_errors(t: &testing::T) {
    let check = function(name: string, expected: Error, err: Error) {
        if err == nil {
            t.errorf("%s: Should have returned an error", name)
        }
        if (err != nil) and (err != expected) {
            t.errorf("%s gave err %v but should have given %v", name, err, expected)
        }
    }
    for iht in invalid_tests {
        let (_, mutable err_1) = new_from_hash(iht.hash)
        check("newFromHash", iht.err, err_1)
        err_1 = compare_hash_and_password(iht.hash, ("anything" as [byte]))
        check("CompareHashAndPassword", iht.err, err_1)
    }
}

export function test_unpadded_base64_encoding(t: &testing::T) {
    let original = ([byte]) { 101, 201, 101, 75, 19, 227, 199, 20, 239, 236, 133, 32, 30, 109, 243, 30 }
    let encoded_original = ("XajjQvNhvvRt5GSeFk1xFe" as [byte])
    let encoded = base64_encode(original)
    if not bytes::equal(encoded_original, encoded) {
        t.errorf("Encoded %v should have equaled %v", encoded, encoded_original)
    }
    let (decoded, err) = base64_decode(encoded_original)
    if err != nil {
        t.fatalf("base64Decode blew up: %s", err)
    }
    if not bytes::equal(decoded, original) {
        t.errorf("Decoded %v should have equaled %v", decoded, original)
    }
}

export function test_cost(t: &testing::T) {
    let suffix = "XajjQvNhvvRt5GSeFk1xFe5l47dONXg781AmZtd869sO8zfsHuw7C"
    for vers in ([string]) { "2a", "2" } {
        for cost_1 in ([integer]) { 4, 10 } {
            let s = fmt::sprintf("$%s$%02d$%s", vers, cost_1, suffix)
            let h = (s as [byte])
            let (actual, err) = cost(h)
            if err != nil {
                t.errorf("Cost, error: %s", err)
                continue
            }
            if actual != cost_1 {
                t.errorf("Cost, expected: %d, actual: %d", cost_1, actual)
            }
        }
    }
    let (_, err_1) = cost((("$a$a$" + suffix) as [byte]))
    if err_1 == nil {
        t.errorf("Cost, malformed but no error returned")
    }
}

export function test_cost_validation_in_hash(t: &testing::T) {
    if testing::short() {
        return
    }
    let pass = ("mypassword" as [byte])
    {
        let mutable c = 0
        while c < MIN_COST {
            let (p, _) = new_from_password(pass, c)
            if p.cost != DEFAULT_COST {
                t.errorf("newFromPassword should default costs below %d to %d, but was %d", MIN_COST, DEFAULT_COST, p.cost)
            }
            c += 1
        }
    }
    let (p_1, _) = new_from_password(pass, 14)
    if p_1.cost != 14 {
        t.errorf("newFromPassword should default cost to 14, but was %d", p_1.cost)
    }
    let (hp, _) = new_from_hash(p_1.hash())
    if p_1.cost != hp.cost {
        t.errorf("newFromHash should maintain the cost at %d, but was %d", p_1.cost, hp.cost)
    }
    let (_, err) = new_from_password(pass, 32)
    if err == nil {
        t.fatalf("newFromPassword: should return a cost error")
    }
    if err != (32 as InvalidCostError) {
        t.errorf("newFromPassword: should return cost error, got %#v", err)
    }
}

export function test_cost_returns_with_leading_zeroes(t: &testing::T) {
    let (hp, _) = new_from_password(("abcdefgh" as [byte]), 7)
    let cost_1 = hp.hash()[4..<7]
    let expected = ("07$" as [byte])
    if not bytes::equal(expected, cost_1) {
        t.errorf("single digit costs in hash should have leading zeros: was %v instead of %v", cost_1, expected)
    }
}

export function test_minor_not_required(t: &testing::T) {
    let no_minor_hash = ("$2$10$XajjQvNhvvRt5GSeFk1xFeyqRrsxkhBkUiQeg0dt.wU1qD4aFDcga" as [byte])
    let (h, err) = new_from_hash(no_minor_hash)
    if err != nil {
        t.fatalf("No minor hash blew up: %s", err)
    }
    if h.minor != 0 {
        t.errorf("Should leave minor version at 0, but was %d", h.minor)
    }
    if not bytes::equal(no_minor_hash, h.hash()) {
        t.errorf("Should generate hash %v, but created %v", no_minor_hash, h.hash())
    }
}

export function benchmark_equal(b: &testing::B) {
    b.stop_timer()
    let passwd = ("somepasswordyoulike" as [byte])
    let (hash, _) = generate_from_password(passwd, DEFAULT_COST)
    b.start_timer()
    {
        let mutable i = 0
        while i < b.n {
            compare_hash_and_password(hash, passwd)
            i += 1
        }
    }
}

export function benchmark_default_cost(b: &testing::B) {
    b.stop_timer()
    let passwd = ("mylongpassword1234" as [byte])
    b.start_timer()
    {
        let mutable i = 0
        while i < b.n {
            generate_from_password(passwd, DEFAULT_COST)
            i += 1
        }
    }
}

// See Issue https://github.com/golang/go/issues/20425.
export function test_no_side_effects_from_compare(t: &testing::T) {
    let source = ("passw0rd123456" as [byte])
    let password = source[..<source.length() - 6]
    let token = source[source.length() - 6..]
    let want = ([byte])::with_length(source.length())
    want.copy_from(source)
    let want_hash = ("$2a$10$LK9XRuhNxHHCvjX3tdkRKei1QiCDUKrJRhZv7WWZPuQGRUM92rOUa" as [byte])
    _ = compare_hash_and_password(want_hash, password)
    let got = bytes::join(([[byte]]) { password, token }, ("" as [byte]))
    if not bytes::equal(got, want) {
        t.errorf("got=%q want=%q", got, want)
    }
}

export function test_password_too_long(t: &testing::T) {
    let (_, err) = generate_from_password(([byte])::with_length(73), 1)
    if err != err_password_too_long {
        t.errorf("unexpected error: got %q, want %q", err, err_password_too_long)
    }
}
