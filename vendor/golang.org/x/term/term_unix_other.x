// Copyright 2021 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build aix || linux || solaris || zos

module term

import "golang.org/x/sys/unix"

const IOCTL_READ_TERMIOS = unix::TCGETS

const IOCTL_WRITE_TERMIOS = unix::TCSETS
