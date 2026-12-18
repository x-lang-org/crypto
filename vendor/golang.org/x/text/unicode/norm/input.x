// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module norm

import unicode.utf8

struct Input {
    str: string,
    bytes: [byte],
}

function input_bytes(str: [byte]) -> Input {
    return Input { bytes: str }
}

function input_string(str: string) -> Input {
    return Input { str: str }
}

function (mutable in: &Input).set_bytes(str: [byte]) {
    in.str = ""
    in.bytes = str
}

function (mutable in: &Input).set_string(str: string) {
    in.str = str
    in.bytes = nil
}

function (in: &Input).byte(p: integer) -> byte {
    if in.bytes == nil {
        return in.str[p]
    }
    return in.bytes[p]
}

function (in: &Input).skip_ascii(mutable p: integer, max_1: integer) -> integer {
    if in.bytes == nil {
        while (p < max_1) and (in.str[p] < utf8::RUNE_SELF) {
            p += 1
        }
    } else {
        while (p < max_1) and (in.bytes[p] < utf8::RUNE_SELF) {
            p += 1
        }
    }
    return p
}

function (in: &Input).skip_continuation_bytes(mutable p: integer) -> integer {
    if in.bytes == nil {
        while (p < in.str.length()) and not utf8::rune_start(in.str[p]) {
            p += 1
        }
    } else {
        while (p < in.bytes.length()) and not utf8::rune_start(in.bytes[p]) {
            p += 1
        }
    }
    return p
}

function (in: &Input).append_slice(mutable buf: [byte], b: integer, e: integer) -> [byte] {
    if in.bytes != nil {
        return buf.extend(in.bytes[b..<e])
    }
    {
        let mutable i = b
        while i < e {
            buf = buf.appending(in.str[i])
            i += 1
        }
    }
    return buf
}

function (in: &Input).copy_slice(buf: [byte], b: integer, e: integer) -> integer {
    if in.bytes == nil {
        return buf.copy_from(in.str[b..<e])
    }
    return buf.copy_from(in.bytes[b..<e])
}

function (in: &Input).charinfo_nfc(p: integer) -> (uint16, integer) {
    if in.bytes == nil {
        return nfc_data.lookup_string(in.str[p..])
    }
    return nfc_data.lookup(in.bytes[p..])
}

function (in: &Input).charinfo_nfkc(p: integer) -> (uint16, integer) {
    if in.bytes == nil {
        return nfkc_data.lookup_string(in.str[p..])
    }
    return nfkc_data.lookup(in.bytes[p..])
}

function (in: &Input).hangul(p: integer) -> character {
    let mutable r: character = 0
    _ = r
    let mutable size: integer = 0
    if in.bytes == nil {
        if not is_hangul_string(in.str[p..]) {
            return 0
        }
        (r, size) = utf8::decode_rune_in_string(in.str[p..])
    } else {
        if not is_hangul(in.bytes[p..]) {
            return 0
        }
        (r, size) = utf8::decode_rune(in.bytes[p..])
    }
    if size != HANGUL_UTF8_SIZE {
        return 0
    }
    return r
}
