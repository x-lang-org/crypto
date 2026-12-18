// Copyright 2013 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build darwin || dragonfly || freebsd || netbsd || openbsd

module term

import "golang.org/x/sys/unix"

const IOCTL_READ_TERMIOS = unix::TIOCGETA

const IOCTL_WRITE_TERMIOS = unix::TIOCSETA
