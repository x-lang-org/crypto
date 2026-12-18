// Copyright 2022 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build 386 && hurd

module unix

export const TIOCGETA = 0x62251713

export struct Winsize {
    export row: uint16 `json:"Row" xml:"Row,xdefault"`,
    export col: uint16 `json:"Col" xml:"Col,xdefault"`,
    export xpixel: uint16 `json:"Xpixel" xml:"Xpixel,xdefault"`,
    export ypixel: uint16 `json:"Ypixel" xml:"Ypixel,xdefault"`,
}

export struct Termios {
    export iflag: uint32 `json:"Iflag" xml:"Iflag,xdefault"`,
    export oflag: uint32 `json:"Oflag" xml:"Oflag,xdefault"`,
    export cflag: uint32 `json:"Cflag" xml:"Cflag,xdefault"`,
    export lflag: uint32 `json:"Lflag" xml:"Lflag,xdefault"`,
    export cc: [uint8; 20] `json:"Cc" xml:"Cc,xdefault"`,
    export ispeed: int32 `json:"Ispeed" xml:"Ispeed,xdefault"`,
    export ospeed: int32 `json:"Ospeed" xml:"Ospeed,xdefault"`,
}
