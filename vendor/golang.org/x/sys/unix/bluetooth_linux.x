// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Bluetooth sockets and messages

module unix

// Bluetooth Protocols
export const BTPROTO_L2_CAP = 0
export const BTPROTO_HCI = 1
export const BTPROTO_SCO = 2
export const BTPROTO_RFCOMM = 3
export const BTPROTO_BNEP = 4
export const BTPROTO_CMTP = 5
export const BTPROTO_HIDP = 6
export const BTPROTO_AVDTP = 7

export const HCI_CHANNEL_RAW = 0
export const HCI_CHANNEL_USER = 1
export const HCI_CHANNEL_MONITOR = 2
export const HCI_CHANNEL_CONTROL = 3
export const HCI_CHANNEL_LOGGING = 4

// Socketoption Level
export const SOL_BLUETOOTH = 0x112
export const SOL_HCI = 0x0
export const SOL_L2_CAP = 0x6
export const SOL_RFCOMM = 0x12
export const SOL_SCO = 0x11
