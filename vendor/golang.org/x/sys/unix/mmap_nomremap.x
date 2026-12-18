// Copyright 2023 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build aix || darwin || dragonfly || freebsd || openbsd || solaris || zos

module unix

let mapper = &Mmapper { active: ({&byte: [byte]})::new(), mmap_field: mmap_1, munmap_field: munmap_1 }
