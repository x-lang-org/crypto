// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build zos && s390x && gc

#include "textflag.h"

//  provide the address of function variable to be fixed up.

TEXT ·get_pipe2_addr(SB), NOSPLIT|NOFRAME, $0-8
	MOVD $·pipe2_2(SB), R8
	MOVD R8, ret+0(FP)
	RET

TEXT ·get_flock_addr(SB), NOSPLIT|NOFRAME, $0-8
	MOVD $·flock_1(SB), R8
	MOVD R8, ret+0(FP)
	RET

TEXT ·get_getxattr_addr(SB), NOSPLIT|NOFRAME, $0-8
	MOVD $·getxattr_2(SB), R8
	MOVD R8, ret+0(FP)
	RET

TEXT ·get_nanosleep_addr(SB), NOSPLIT|NOFRAME, $0-8
	MOVD $·nanosleep_1(SB), R8
	MOVD R8, ret+0(FP)
	RET

TEXT ·get_setxattr_addr(SB), NOSPLIT|NOFRAME, $0-8
	MOVD $·setxattr_2(SB), R8
	MOVD R8, ret+0(FP)
	RET

TEXT ·get_wait4_addr(SB), NOSPLIT|NOFRAME, $0-8
	MOVD $·wait4_2(SB), R8
	MOVD R8, ret+0(FP)
	RET

TEXT ·get_mount_addr(SB), NOSPLIT|NOFRAME, $0-8
	MOVD $·mount_2(SB), R8
	MOVD R8, ret+0(FP)
	RET

TEXT ·get_unmount_addr(SB), NOSPLIT|NOFRAME, $0-8
	MOVD $·unmount_1(SB), R8
	MOVD R8, ret+0(FP)
	RET

TEXT ·get_utimes_nano_at_addr(SB), NOSPLIT|NOFRAME, $0-8
	MOVD $·utimes_nano_at_1(SB), R8
	MOVD R8, ret+0(FP)
	RET

TEXT ·get_utimes_nano_addr(SB), NOSPLIT|NOFRAME, $0-8
	MOVD $·utimes_nano_1(SB), R8
	MOVD R8, ret+0(FP)
	RET

TEXT ·get_mkfifoat_addr(SB), NOSPLIT|NOFRAME, $0-8
	MOVD $·mkfifoat_1(SB), R8
	MOVD R8, ret+0(FP)
	RET

TEXT ·get_chtag_addr(SB), NOSPLIT|NOFRAME, $0-8
	MOVD $·chtag(SB), R8
	MOVD R8, ret+0(FP)
	RET

TEXT ·get_readlinkat_addr(SB), NOSPLIT|NOFRAME, $0-8
	MOVD $·readlinkat_1(SB), R8
	MOVD R8, ret+0(FP)
	RET
	
