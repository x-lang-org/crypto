// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build windows

module windows

export const SC_MANAGER_CONNECT = 1
export const SC_MANAGER_CREATE_SERVICE = 2
export const SC_MANAGER_ENUMERATE_SERVICE = 4
export const SC_MANAGER_LOCK = 8
export const SC_MANAGER_QUERY_LOCK_STATUS = 16
export const SC_MANAGER_MODIFY_BOOT_CONFIG = 32
export const SC_MANAGER_ALL_ACCESS = 0xf003f

export const SERVICE_KERNEL_DRIVER = 1
export const SERVICE_FILE_SYSTEM_DRIVER = 2
export const SERVICE_ADAPTER = 4
export const SERVICE_RECOGNIZER_DRIVER = 8
export const SERVICE_WIN32_OWN_PROCESS = 16
export const SERVICE_WIN32_SHARE_PROCESS = 32
export const SERVICE_WIN32 = SERVICE_WIN32_OWN_PROCESS | SERVICE_WIN32_SHARE_PROCESS
export const SERVICE_INTERACTIVE_PROCESS = 256
export const SERVICE_DRIVER = SERVICE_KERNEL_DRIVER | SERVICE_FILE_SYSTEM_DRIVER | SERVICE_RECOGNIZER_DRIVER
export const SERVICE_TYPE_ALL = SERVICE_WIN32 | SERVICE_ADAPTER | SERVICE_DRIVER | SERVICE_INTERACTIVE_PROCESS
export const SERVICE_BOOT_START = 0
export const SERVICE_SYSTEM_START = 1
export const SERVICE_AUTO_START = 2
export const SERVICE_DEMAND_START = 3
export const SERVICE_DISABLED = 4
export const SERVICE_ERROR_IGNORE = 0
export const SERVICE_ERROR_NORMAL = 1
export const SERVICE_ERROR_SEVERE = 2
export const SERVICE_ERROR_CRITICAL = 3
export const SC_STATUS_PROCESS_INFO = 0
export const SC_ACTION_NONE = 0
export const SC_ACTION_RESTART = 1
export const SC_ACTION_REBOOT = 2
export const SC_ACTION_RUN_COMMAND = 3
export const SERVICE_STOPPED = 1
export const SERVICE_START_PENDING = 2
export const SERVICE_STOP_PENDING = 3
export const SERVICE_RUNNING = 4
export const SERVICE_CONTINUE_PENDING = 5
export const SERVICE_PAUSE_PENDING = 6
export const SERVICE_PAUSED = 7
export const SERVICE_NO_CHANGE = 0xffffffff
export const SERVICE_ACCEPT_STOP = 1
export const SERVICE_ACCEPT_PAUSE_CONTINUE = 2
export const SERVICE_ACCEPT_SHUTDOWN = 4
export const SERVICE_ACCEPT_PARAMCHANGE = 8
export const SERVICE_ACCEPT_NETBINDCHANGE = 16
export const SERVICE_ACCEPT_HARDWAREPROFILECHANGE = 32
export const SERVICE_ACCEPT_POWEREVENT = 64
export const SERVICE_ACCEPT_SESSIONCHANGE = 128
export const SERVICE_ACCEPT_PRESHUTDOWN = 256
export const SERVICE_CONTROL_STOP = 1
export const SERVICE_CONTROL_PAUSE = 2
export const SERVICE_CONTROL_CONTINUE = 3
export const SERVICE_CONTROL_INTERROGATE = 4
export const SERVICE_CONTROL_SHUTDOWN = 5
export const SERVICE_CONTROL_PARAMCHANGE = 6
export const SERVICE_CONTROL_NETBINDADD = 7
export const SERVICE_CONTROL_NETBINDREMOVE = 8
export const SERVICE_CONTROL_NETBINDENABLE = 9
export const SERVICE_CONTROL_NETBINDDISABLE = 10
export const SERVICE_CONTROL_DEVICEEVENT = 11
export const SERVICE_CONTROL_HARDWAREPROFILECHANGE = 12
export const SERVICE_CONTROL_POWEREVENT = 13
export const SERVICE_CONTROL_SESSIONCHANGE = 14
export const SERVICE_CONTROL_PRESHUTDOWN = 15
export const SERVICE_ACTIVE = 1
export const SERVICE_INACTIVE = 2
export const SERVICE_STATE_ALL = 3
export const SERVICE_QUERY_CONFIG = 1
export const SERVICE_CHANGE_CONFIG = 2
export const SERVICE_QUERY_STATUS = 4
export const SERVICE_ENUMERATE_DEPENDENTS = 8
export const SERVICE_START = 16
export const SERVICE_STOP = 32
export const SERVICE_PAUSE_CONTINUE = 64
export const SERVICE_INTERROGATE = 128
export const SERVICE_USER_DEFINED_CONTROL = 256
export const SERVICE_ALL_ACCESS = STANDARD_RIGHTS_REQUIRED | SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG | SERVICE_QUERY_STATUS | SERVICE_ENUMERATE_DEPENDENTS | SERVICE_START | SERVICE_STOP | SERVICE_PAUSE_CONTINUE | SERVICE_INTERROGATE | SERVICE_USER_DEFINED_CONTROL
export const SERVICE_RUNS_IN_SYSTEM_PROCESS = 1
export const SERVICE_CONFIG_DESCRIPTION = 1
export const SERVICE_CONFIG_FAILURE_ACTIONS = 2
export const SERVICE_CONFIG_DELAYED_AUTO_START_INFO = 3
export const SERVICE_CONFIG_FAILURE_ACTIONS_FLAG = 4
export const SERVICE_CONFIG_SERVICE_SID_INFO = 5
export const SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO = 6
export const SERVICE_CONFIG_PRESHUTDOWN_INFO = 7
export const SERVICE_CONFIG_TRIGGER_INFO = 8
export const SERVICE_CONFIG_PREFERRED_NODE = 9
export const SERVICE_CONFIG_LAUNCH_PROTECTED = 12
export const SERVICE_SID_TYPE_NONE = 0
export const SERVICE_SID_TYPE_UNRESTRICTED = 1
export const SERVICE_SID_TYPE_RESTRICTED = 2 | SERVICE_SID_TYPE_UNRESTRICTED
export const SC_ENUM_PROCESS_INFO = 0
export const SERVICE_NOTIFY_STATUS_CHANGE = 2
export const SERVICE_NOTIFY_STOPPED = 0x00000001
export const SERVICE_NOTIFY_START_PENDING = 0x00000002
export const SERVICE_NOTIFY_STOP_PENDING = 0x00000004
export const SERVICE_NOTIFY_RUNNING = 0x00000008
export const SERVICE_NOTIFY_CONTINUE_PENDING = 0x00000010
export const SERVICE_NOTIFY_PAUSE_PENDING = 0x00000020
export const SERVICE_NOTIFY_PAUSED = 0x00000040
export const SERVICE_NOTIFY_CREATED = 0x00000080
export const SERVICE_NOTIFY_DELETED = 0x00000100
export const SERVICE_NOTIFY_DELETE_PENDING = 0x00000200
export const SC_EVENT_DATABASE_CHANGE = 0
export const SC_EVENT_PROPERTY_CHANGE = 1
export const SC_EVENT_STATUS_CHANGE = 2
export const SERVICE_START_REASON_DEMAND = 0x00000001
export const SERVICE_START_REASON_AUTO = 0x00000002
export const SERVICE_START_REASON_TRIGGER = 0x00000004
export const SERVICE_START_REASON_RESTART_ON_FAILURE = 0x00000008
export const SERVICE_START_REASON_DELAYEDAUTO = 0x00000010
export const SERVICE_DYNAMIC_INFORMATION_LEVEL_START_REASON = 1

export struct ENUM_SERVICE_STATUS {
    export service_name: &uint16 `json:"ServiceName" xml:"ServiceName,xdefault"`,
    export display_name: &uint16 `json:"DisplayName" xml:"DisplayName,xdefault"`,
    export service_status: SERVICE_STATUS `json:"ServiceStatus" xml:"ServiceStatus,xdefault"`,
}

export struct SERVICE_STATUS {
    export service_type: uint32 `json:"ServiceType" xml:"ServiceType,xdefault"`,
    export current_state: uint32 `json:"CurrentState" xml:"CurrentState,xdefault"`,
    export controls_accepted: uint32 `json:"ControlsAccepted" xml:"ControlsAccepted,xdefault"`,
    export win32_exit_code: uint32 `json:"Win32ExitCode" xml:"Win32ExitCode,xdefault"`,
    export service_specific_exit_code: uint32 `json:"ServiceSpecificExitCode" xml:"ServiceSpecificExitCode,xdefault"`,
    export check_point: uint32 `json:"CheckPoint" xml:"CheckPoint,xdefault"`,
    export wait_hint: uint32 `json:"WaitHint" xml:"WaitHint,xdefault"`,
}

export struct SERVICE_TABLE_ENTRY {
    export service_name: &uint16 `json:"ServiceName" xml:"ServiceName,xdefault"`,
    export service_proc: uintptr `json:"ServiceProc" xml:"ServiceProc,xdefault"`,
}

export struct QUERY_SERVICE_CONFIG {
    export service_type: uint32 `json:"ServiceType" xml:"ServiceType,xdefault"`,
    export start_type: uint32 `json:"StartType" xml:"StartType,xdefault"`,
    export error_control: uint32 `json:"ErrorControl" xml:"ErrorControl,xdefault"`,
    export binary_path_name: &uint16 `json:"BinaryPathName" xml:"BinaryPathName,xdefault"`,
    export load_order_group: &uint16 `json:"LoadOrderGroup" xml:"LoadOrderGroup,xdefault"`,
    export tag_id: uint32 `json:"TagId" xml:"TagId,xdefault"`,
    export dependencies: &uint16 `json:"Dependencies" xml:"Dependencies,xdefault"`,
    export service_start_name: &uint16 `json:"ServiceStartName" xml:"ServiceStartName,xdefault"`,
    export display_name: &uint16 `json:"DisplayName" xml:"DisplayName,xdefault"`,
}

export struct SERVICE_DESCRIPTION {
    export description: &uint16 `json:"Description" xml:"Description,xdefault"`,
}

export struct SERVICE_DELAYED_AUTO_START_INFO {
    export is_delayed_auto_start_up: uint32 `json:"IsDelayedAutoStartUp" xml:"IsDelayedAutoStartUp,xdefault"`,
}

export struct SERVICE_STATUS_PROCESS {
    export service_type: uint32 `json:"ServiceType" xml:"ServiceType,xdefault"`,
    export current_state: uint32 `json:"CurrentState" xml:"CurrentState,xdefault"`,
    export controls_accepted: uint32 `json:"ControlsAccepted" xml:"ControlsAccepted,xdefault"`,
    export win32_exit_code: uint32 `json:"Win32ExitCode" xml:"Win32ExitCode,xdefault"`,
    export service_specific_exit_code: uint32 `json:"ServiceSpecificExitCode" xml:"ServiceSpecificExitCode,xdefault"`,
    export check_point: uint32 `json:"CheckPoint" xml:"CheckPoint,xdefault"`,
    export wait_hint: uint32 `json:"WaitHint" xml:"WaitHint,xdefault"`,
    export process_id: uint32 `json:"ProcessId" xml:"ProcessId,xdefault"`,
    export service_flags: uint32 `json:"ServiceFlags" xml:"ServiceFlags,xdefault"`,
}

export struct ENUM_SERVICE_STATUS_PROCESS {
    export service_name: &uint16 `json:"ServiceName" xml:"ServiceName,xdefault"`,
    export display_name: &uint16 `json:"DisplayName" xml:"DisplayName,xdefault"`,
    export service_status_process: SERVICE_STATUS_PROCESS `json:"ServiceStatusProcess" xml:"ServiceStatusProcess,xdefault"`,
}

export struct SERVICE_NOTIFY {
    export version: uint32 `json:"Version" xml:"Version,xdefault"`,
    export notify_callback: uintptr `json:"NotifyCallback" xml:"NotifyCallback,xdefault"`,
    export context: uintptr `json:"Context" xml:"Context,xdefault"`,
    export notification_status: uint32 `json:"NotificationStatus" xml:"NotificationStatus,xdefault"`,
    export service_status: SERVICE_STATUS_PROCESS `json:"ServiceStatus" xml:"ServiceStatus,xdefault"`,
    export notification_triggered: uint32 `json:"NotificationTriggered" xml:"NotificationTriggered,xdefault"`,
    export service_names: &uint16 `json:"ServiceNames" xml:"ServiceNames,xdefault"`,
}

export struct SERVICE_FAILURE_ACTIONS {
    export reset_period: uint32 `json:"ResetPeriod" xml:"ResetPeriod,xdefault"`,
    export reboot_msg: &uint16 `json:"RebootMsg" xml:"RebootMsg,xdefault"`,
    export command: &uint16 `json:"Command" xml:"Command,xdefault"`,
    export actions_count: uint32 `json:"ActionsCount" xml:"ActionsCount,xdefault"`,
    export actions: &SC_ACTION `json:"Actions" xml:"Actions,xdefault"`,
}

export struct SERVICE_FAILURE_ACTIONS_FLAG {
    export failure_actions_on_non_crash_failures: int32 `json:"FailureActionsOnNonCrashFailures" xml:"FailureActionsOnNonCrashFailures,xdefault"`,
}

export struct SC_ACTION {
    export type: uint32 `json:"Type" xml:"Type,xdefault"`,
    export delay: uint32 `json:"Delay" xml:"Delay,xdefault"`,
}

export struct QUERY_SERVICE_LOCK_STATUS {
    export is_locked: uint32 `json:"IsLocked" xml:"IsLocked,xdefault"`,
    export lock_owner: &uint16 `json:"LockOwner" xml:"LockOwner,xdefault"`,
    export lock_duration: uint32 `json:"LockDuration" xml:"LockDuration,xdefault"`,
}
