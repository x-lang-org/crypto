// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module windows

export struct WSAData {
    export version: uint16 `json:"Version" xml:"Version,xdefault"`,
    export high_version: uint16 `json:"HighVersion" xml:"HighVersion,xdefault"`,
    export max_sockets: uint16 `json:"MaxSockets" xml:"MaxSockets,xdefault"`,
    export max_udp_dg: uint16 `json:"MaxUdpDg" xml:"MaxUdpDg,xdefault"`,
    export vendor_info: &byte `json:"VendorInfo" xml:"VendorInfo,xdefault"`,
    export description: [byte; WSADESCRIPTION_LEN + 1] `json:"Description" xml:"Description,xdefault"`,
    export system_status: [byte; WSASYS_STATUS_LEN + 1] `json:"SystemStatus" xml:"SystemStatus,xdefault"`,
}

export struct Servent {
    export name: &byte `json:"Name" xml:"Name,xdefault"`,
    export aliases: &&byte `json:"Aliases" xml:"Aliases,xdefault"`,
    export proto: &byte `json:"Proto" xml:"Proto,xdefault"`,
    export port: uint16 `json:"Port" xml:"Port,xdefault"`,
}

export struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
    export per_process_user_time_limit: int64 `json:"PerProcessUserTimeLimit" xml:"PerProcessUserTimeLimit,xdefault"`,
    export per_job_user_time_limit: int64 `json:"PerJobUserTimeLimit" xml:"PerJobUserTimeLimit,xdefault"`,
    export limit_flags: uint32 `json:"LimitFlags" xml:"LimitFlags,xdefault"`,
    export minimum_working_set_size: uintptr `json:"MinimumWorkingSetSize" xml:"MinimumWorkingSetSize,xdefault"`,
    export maximum_working_set_size: uintptr `json:"MaximumWorkingSetSize" xml:"MaximumWorkingSetSize,xdefault"`,
    export active_process_limit: uint32 `json:"ActiveProcessLimit" xml:"ActiveProcessLimit,xdefault"`,
    export affinity: uintptr `json:"Affinity" xml:"Affinity,xdefault"`,
    export priority_class: uint32 `json:"PriorityClass" xml:"PriorityClass,xdefault"`,
    export scheduling_class: uint32 `json:"SchedulingClass" xml:"SchedulingClass,xdefault"`,
}

export struct MemoryBasicInformation {
    export base_address: uintptr `json:"BaseAddress" xml:"BaseAddress,xdefault"`,
    export allocation_base: uintptr `json:"AllocationBase" xml:"AllocationBase,xdefault"`,
    export allocation_protect: uint32 `json:"AllocationProtect" xml:"AllocationProtect,xdefault"`,
    export partition_id: uint16 `json:"PartitionId" xml:"PartitionId,xdefault"`,
    export region_size: uintptr `json:"RegionSize" xml:"RegionSize,xdefault"`,
    export state: uint32 `json:"State" xml:"State,xdefault"`,
    export protect: uint32 `json:"Protect" xml:"Protect,xdefault"`,
    export type: uint32 `json:"Type" xml:"Type,xdefault"`,
}
