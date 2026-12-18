// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import io.fs
import os
import regexp
import strings
import testing

let forbidden_strings_functions = ({string: boolean}) { "EqualFold": true, "Title": true, "ToLower": true, "ToLowerSpecial": true, "ToTitle": true, "ToTitleSpecial": true, "ToUpper": true, "ToUpperSpecial": true, "Fields": true, "TrimSpace": true }

export function test_no_unicode_strings(t: &testing::T) {
    let re = regexp::must_compile("(strings|bytes)\\.([A-Za-z]+)")
    {
        let mutable err_1 = fs::walk_dir(os::dir_fs("."), ".", function(path: string, d: fs::DirEntry, mutable err: Error) -> Error {
            if err != nil {
                return err
            }
            if d.is_dir() or not strings::has_suffix(path, ".go") or strings::has_suffix(path, "_test.go") {
                return nil
            }
            let (contents, _tmp) = os::read_file(path)
            err = _tmp
            if err != nil {
                return err
            }
            for (line_num, line) in strings::split((contents as string), "\n") {
                for match in re.find_all_string_submatch(line, -1) {
                    if not forbidden_strings_functions[match[2]] {
                        continue
                    }
                    t.errorf("disallowed call to %s at %s:%d", match[0], path, line_num + 1)
                }
            }
            return nil
        })
        if err_1 != nil {
            t.fatal(err_1)
        }
    }
}
