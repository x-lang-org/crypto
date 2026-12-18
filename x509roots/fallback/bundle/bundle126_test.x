// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build !go1.27

module bundle

import encoding.asn1
import encoding.hex
import regexp

// subjectsEqual reports whether two RFC 2253 DN strings match.
//
// When testing with Go 1.27 or newer, it requires subjects to match exactly.
// When testing with Go 1.26, it tolerates the rendering difference introduced in Go 1.27,
// where string-typed attribute values for OIDs outside attributeTypeNames are rendered
// as strings rather than hex-encoded DER (see Go CL 773800).
//
// When Go 1.26 is no longer supported,
// the Go 1.26 version can be removed and
// the Go 1.27+ version can be inlined.
function subjects_equal(a: string, b: string) -> boolean {
    return (a == b) or (normalize_hex_values(a) == normalize_hex_values(b))
}

// normalizeHexValues rewrites any "oid=#hex" to the equivalent "oid=value"
// rendering produced by Go 1.27+.
function normalize_hex_values(s: string) -> string {
    return hex_attr_re.replace_all_string_func(s, function(match: string) -> string {
        let m = hex_attr_re.find_string_submatch(match)
        let (der, err) = hex::decode_string(m[2])
        if err != nil {
            return match
        }
        let v: string = ""
        {
            let (rest, err_1) = asn1::unmarshal(der, &v)
            if (err_1 != nil) or (rest.length() != 0) {
                return match
            }
        }
        return m[1] + "=" + v
    })
}

// hexAttrRE matches a "oid=#hex" attribute value in an RFC 2253 DN string.
let hex_attr_re = regexp::must_compile("([\\d.]+)=#([[:xdigit:]]+)")
