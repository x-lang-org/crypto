// Copyright 2021 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module windows

import encoding.binary
import errors
import fmt
import runtime
import strings
import syscall
import unsafe

export const ERROR_EXPECTED_SECTION_NAME: Errno = 0x20000000 | 0xC0000000 | 0
export const ERROR_BAD_SECTION_NAME_LINE: Errno = 0x20000000 | 0xC0000000 | 1
export const ERROR_SECTION_NAME_TOO_LONG: Errno = 0x20000000 | 0xC0000000 | 2
export const ERROR_GENERAL_SYNTAX: Errno = 0x20000000 | 0xC0000000 | 3
export const ERROR_WRONG_INF_STYLE: Errno = 0x20000000 | 0xC0000000 | 0x100
export const ERROR_SECTION_NOT_FOUND: Errno = 0x20000000 | 0xC0000000 | 0x101
export const ERROR_LINE_NOT_FOUND: Errno = 0x20000000 | 0xC0000000 | 0x102
export const ERROR_NO_BACKUP: Errno = 0x20000000 | 0xC0000000 | 0x103
export const ERROR_NO_ASSOCIATED_CLASS: Errno = 0x20000000 | 0xC0000000 | 0x200
export const ERROR_CLASS_MISMATCH: Errno = 0x20000000 | 0xC0000000 | 0x201
export const ERROR_DUPLICATE_FOUND: Errno = 0x20000000 | 0xC0000000 | 0x202
export const ERROR_NO_DRIVER_SELECTED: Errno = 0x20000000 | 0xC0000000 | 0x203
export const ERROR_KEY_DOES_NOT_EXIST: Errno = 0x20000000 | 0xC0000000 | 0x204
export const ERROR_INVALID_DEVINST_NAME: Errno = 0x20000000 | 0xC0000000 | 0x205
export const ERROR_INVALID_CLASS: Errno = 0x20000000 | 0xC0000000 | 0x206
export const ERROR_DEVINST_ALREADY_EXISTS: Errno = 0x20000000 | 0xC0000000 | 0x207
export const ERROR_DEVINFO_NOT_REGISTERED: Errno = 0x20000000 | 0xC0000000 | 0x208
export const ERROR_INVALID_REG_PROPERTY: Errno = 0x20000000 | 0xC0000000 | 0x209
export const ERROR_NO_INF: Errno = 0x20000000 | 0xC0000000 | 0x20A
export const ERROR_NO_SUCH_DEVINST: Errno = 0x20000000 | 0xC0000000 | 0x20B
export const ERROR_CANT_LOAD_CLASS_ICON: Errno = 0x20000000 | 0xC0000000 | 0x20C
export const ERROR_INVALID_CLASS_INSTALLER: Errno = 0x20000000 | 0xC0000000 | 0x20D
export const ERROR_DI_DO_DEFAULT: Errno = 0x20000000 | 0xC0000000 | 0x20E
export const ERROR_DI_NOFILECOPY: Errno = 0x20000000 | 0xC0000000 | 0x20F
export const ERROR_INVALID_HWPROFILE: Errno = 0x20000000 | 0xC0000000 | 0x210
export const ERROR_NO_DEVICE_SELECTED: Errno = 0x20000000 | 0xC0000000 | 0x211
export const ERROR_DEVINFO_LIST_LOCKED: Errno = 0x20000000 | 0xC0000000 | 0x212
export const ERROR_DEVINFO_DATA_LOCKED: Errno = 0x20000000 | 0xC0000000 | 0x213
export const ERROR_DI_BAD_PATH: Errno = 0x20000000 | 0xC0000000 | 0x214
export const ERROR_NO_CLASSINSTALL_PARAMS: Errno = 0x20000000 | 0xC0000000 | 0x215
export const ERROR_FILEQUEUE_LOCKED: Errno = 0x20000000 | 0xC0000000 | 0x216
export const ERROR_BAD_SERVICE_INSTALLSECT: Errno = 0x20000000 | 0xC0000000 | 0x217
export const ERROR_NO_CLASS_DRIVER_LIST: Errno = 0x20000000 | 0xC0000000 | 0x218
export const ERROR_NO_ASSOCIATED_SERVICE: Errno = 0x20000000 | 0xC0000000 | 0x219
export const ERROR_NO_DEFAULT_DEVICE_INTERFACE: Errno = 0x20000000 | 0xC0000000 | 0x21A
export const ERROR_DEVICE_INTERFACE_ACTIVE: Errno = 0x20000000 | 0xC0000000 | 0x21B
export const ERROR_DEVICE_INTERFACE_REMOVED: Errno = 0x20000000 | 0xC0000000 | 0x21C
export const ERROR_BAD_INTERFACE_INSTALLSECT: Errno = 0x20000000 | 0xC0000000 | 0x21D
export const ERROR_NO_SUCH_INTERFACE_CLASS: Errno = 0x20000000 | 0xC0000000 | 0x21E
export const ERROR_INVALID_REFERENCE_STRING: Errno = 0x20000000 | 0xC0000000 | 0x21F
export const ERROR_INVALID_MACHINENAME: Errno = 0x20000000 | 0xC0000000 | 0x220
export const ERROR_REMOTE_COMM_FAILURE: Errno = 0x20000000 | 0xC0000000 | 0x221
export const ERROR_MACHINE_UNAVAILABLE: Errno = 0x20000000 | 0xC0000000 | 0x222
export const ERROR_NO_CONFIGMGR_SERVICES: Errno = 0x20000000 | 0xC0000000 | 0x223
export const ERROR_INVALID_PROPPAGE_PROVIDER: Errno = 0x20000000 | 0xC0000000 | 0x224
export const ERROR_NO_SUCH_DEVICE_INTERFACE: Errno = 0x20000000 | 0xC0000000 | 0x225
export const ERROR_DI_POSTPROCESSING_REQUIRED: Errno = 0x20000000 | 0xC0000000 | 0x226
export const ERROR_INVALID_COINSTALLER: Errno = 0x20000000 | 0xC0000000 | 0x227
export const ERROR_NO_COMPAT_DRIVERS: Errno = 0x20000000 | 0xC0000000 | 0x228
export const ERROR_NO_DEVICE_ICON: Errno = 0x20000000 | 0xC0000000 | 0x229
export const ERROR_INVALID_INF_LOGCONFIG: Errno = 0x20000000 | 0xC0000000 | 0x22A
export const ERROR_DI_DONT_INSTALL: Errno = 0x20000000 | 0xC0000000 | 0x22B
export const ERROR_INVALID_FILTER_DRIVER: Errno = 0x20000000 | 0xC0000000 | 0x22C
export const ERROR_NON_WINDOWS_NT_DRIVER: Errno = 0x20000000 | 0xC0000000 | 0x22D
export const ERROR_NON_WINDOWS_DRIVER: Errno = 0x20000000 | 0xC0000000 | 0x22E
export const ERROR_NO_CATALOG_FOR_OEM_INF: Errno = 0x20000000 | 0xC0000000 | 0x22F
export const ERROR_DEVINSTALL_QUEUE_NONNATIVE: Errno = 0x20000000 | 0xC0000000 | 0x230
export const ERROR_NOT_DISABLEABLE: Errno = 0x20000000 | 0xC0000000 | 0x231
export const ERROR_CANT_REMOVE_DEVINST: Errno = 0x20000000 | 0xC0000000 | 0x232
export const ERROR_INVALID_TARGET: Errno = 0x20000000 | 0xC0000000 | 0x233
export const ERROR_DRIVER_NONNATIVE: Errno = 0x20000000 | 0xC0000000 | 0x234
export const ERROR_IN_WOW64: Errno = 0x20000000 | 0xC0000000 | 0x235
export const ERROR_SET_SYSTEM_RESTORE_POINT: Errno = 0x20000000 | 0xC0000000 | 0x236
export const ERROR_SCE_DISABLED: Errno = 0x20000000 | 0xC0000000 | 0x238
export const ERROR_UNKNOWN_EXCEPTION: Errno = 0x20000000 | 0xC0000000 | 0x239
export const ERROR_PNP_REGISTRY_ERROR: Errno = 0x20000000 | 0xC0000000 | 0x23A
export const ERROR_REMOTE_REQUEST_UNSUPPORTED: Errno = 0x20000000 | 0xC0000000 | 0x23B
export const ERROR_NOT_AN_INSTALLED_OEM_INF: Errno = 0x20000000 | 0xC0000000 | 0x23C
export const ERROR_INF_IN_USE_BY_DEVICES: Errno = 0x20000000 | 0xC0000000 | 0x23D
export const ERROR_DI_FUNCTION_OBSOLETE: Errno = 0x20000000 | 0xC0000000 | 0x23E
export const ERROR_NO_AUTHENTICODE_CATALOG: Errno = 0x20000000 | 0xC0000000 | 0x23F
export const ERROR_AUTHENTICODE_DISALLOWED: Errno = 0x20000000 | 0xC0000000 | 0x240
export const ERROR_AUTHENTICODE_TRUSTED_PUBLISHER: Errno = 0x20000000 | 0xC0000000 | 0x241
export const ERROR_AUTHENTICODE_TRUST_NOT_ESTABLISHED: Errno = 0x20000000 | 0xC0000000 | 0x242
export const ERROR_AUTHENTICODE_PUBLISHER_NOT_TRUSTED: Errno = 0x20000000 | 0xC0000000 | 0x243
export const ERROR_SIGNATURE_OSATTRIBUTE_MISMATCH: Errno = 0x20000000 | 0xC0000000 | 0x244
export const ERROR_ONLY_VALIDATE_VIA_AUTHENTICODE: Errno = 0x20000000 | 0xC0000000 | 0x245
export const ERROR_DEVICE_INSTALLER_NOT_READY: Errno = 0x20000000 | 0xC0000000 | 0x246
export const ERROR_DRIVER_STORE_ADD_FAILED: Errno = 0x20000000 | 0xC0000000 | 0x247
export const ERROR_DEVICE_INSTALL_BLOCKED: Errno = 0x20000000 | 0xC0000000 | 0x248
export const ERROR_DRIVER_INSTALL_BLOCKED: Errno = 0x20000000 | 0xC0000000 | 0x249
export const ERROR_WRONG_INF_TYPE: Errno = 0x20000000 | 0xC0000000 | 0x24A
export const ERROR_FILE_HASH_NOT_IN_CATALOG: Errno = 0x20000000 | 0xC0000000 | 0x24B
export const ERROR_DRIVER_STORE_DELETE_FAILED: Errno = 0x20000000 | 0xC0000000 | 0x24C
export const ERROR_UNRECOVERABLE_STACK_OVERFLOW: Errno = 0x20000000 | 0xC0000000 | 0x300
export const EXCEPTION_SPAPI_UNRECOVERABLE_STACK_OVERFLOW: Errno = ERROR_UNRECOVERABLE_STACK_OVERFLOW
export const ERROR_NO_DEFAULT_INTERFACE_DEVICE: Errno = ERROR_NO_DEFAULT_DEVICE_INTERFACE
export const ERROR_INTERFACE_DEVICE_ACTIVE: Errno = ERROR_DEVICE_INTERFACE_ACTIVE
export const ERROR_INTERFACE_DEVICE_REMOVED: Errno = ERROR_DEVICE_INTERFACE_REMOVED
export const ERROR_NO_SUCH_INTERFACE_DEVICE: Errno = ERROR_NO_SUCH_DEVICE_INTERFACE

export const MAX_DEVICE_ID_LEN = 200
export const MAX_DEVNODE_ID_LEN = MAX_DEVICE_ID_LEN
export const MAX_GUID_STRING_LEN = 39
export const MAX_CLASS_NAME_LEN = 32
export const MAX_PROFILE_LEN = 80
export const MAX_CONFIG_VALUE = 9999
export const MAX_INSTANCE_VALUE = 9999
export const CONFIGMG_VERSION = 0x0400

// Maximum string length constants
export const LINE_LEN = 256
export const MAX_INF_STRING_LENGTH = 4096
export const MAX_INF_SECTION_NAME_LENGTH = 255
export const MAX_TITLE_LEN = 60
export const MAX_INSTRUCTION_LEN = 256
export const MAX_LABEL_LEN = 30
export const MAX_SERVICE_NAME_LEN = 256
export const MAX_SUBTITLE_LEN = 256

// SP_MAX_MACHINENAME_LENGTH defines maximum length of a machine name in the format expected by ConfigMgr32 CM_Connect_Machine (i.e., "\\\\MachineName\0").
export const SP_MAX_MACHINENAME_LENGTH = MAX_PATH + 3

// HSPFILEQ is type for setup file queue
export type HSPFILEQ = uintptr

// DevInfo holds reference to device information set
export type DevInfo = Handle

// DEVINST is a handle usually recognized by cfgmgr32 APIs
export type DEVINST = uint32

// DevInfoData is a device information structure (references a device instance that is a member of a device information set)
export struct DevInfoData {
    size: uint32,
    export class_guid: GUID `json:"ClassGUID" xml:"ClassGUID,xdefault"`,
    export dev_inst: DEVINST `json:"DevInst" xml:"DevInst,xdefault"`,
    _: uintptr,
}

// DevInfoListDetailData is a structure for detailed information on a device information set (used for SetupDiGetDeviceInfoListDetail which supersedes the functionality of SetupDiGetDeviceInfoListClass).
export struct DevInfoListDetailData {
    size: uint32,
    export class_guid: GUID `json:"ClassGUID" xml:"ClassGUID,xdefault"`,
    export remote_machine_handle: Handle `json:"RemoteMachineHandle" xml:"RemoteMachineHandle,xdefault"`,
    remote_machine_name_field: [uint16; SP_MAX_MACHINENAME_LENGTH],
}

function (self_recv: &DevInfoListDetailData).unsafe_size_of() -> uint32 {
    if unsafe::sizeof((0 as uintptr)) == 4 {
        return ((unsafe::offsetof(DevInfoListDetailData {}.remote_machine_name_field) + unsafe::sizeof(DevInfoListDetailData {}.remote_machine_name_field)) as uint32)
    }
    return (unsafe::sizeof(DevInfoListDetailData {}) as uint32)
}

export function (data: &DevInfoListDetailData).remote_machine_name() -> string {
    return utf16_to_string(data.remote_machine_name_field[..])
}

export function (data: &DevInfoListDetailData).set_remote_machine_name(remote_machine_name: string) -> Error {
    let (str, err) = utf16_from_string(remote_machine_name)
    if err != nil {
        return err
    }
    data.remote_machine_name_field[..].copy_from(str)
    return nil
}

// DI_FUNCTION is function type for device installer
export type DI_FUNCTION = uint32

export const DIF_SELECTDEVICE: DI_FUNCTION = 0x00000001
export const DIF_INSTALLDEVICE: DI_FUNCTION = 0x00000002
export const DIF_ASSIGNRESOURCES: DI_FUNCTION = 0x00000003
export const DIF_PROPERTIES: DI_FUNCTION = 0x00000004
export const DIF_REMOVE: DI_FUNCTION = 0x00000005
export const DIF_FIRSTTIMESETUP: DI_FUNCTION = 0x00000006
export const DIF_FOUNDDEVICE: DI_FUNCTION = 0x00000007
export const DIF_SELECTCLASSDRIVERS: DI_FUNCTION = 0x00000008
export const DIF_VALIDATECLASSDRIVERS: DI_FUNCTION = 0x00000009
export const DIF_INSTALLCLASSDRIVERS: DI_FUNCTION = 0x0000000A
export const DIF_CALCDISKSPACE: DI_FUNCTION = 0x0000000B
export const DIF_DESTROYPRIVATEDATA: DI_FUNCTION = 0x0000000C
export const DIF_VALIDATEDRIVER: DI_FUNCTION = 0x0000000D
export const DIF_DETECT: DI_FUNCTION = 0x0000000F
export const DIF_INSTALLWIZARD: DI_FUNCTION = 0x00000010
export const DIF_DESTROYWIZARDDATA: DI_FUNCTION = 0x00000011
export const DIF_PROPERTYCHANGE: DI_FUNCTION = 0x00000012
export const DIF_ENABLECLASS: DI_FUNCTION = 0x00000013
export const DIF_DETECTVERIFY: DI_FUNCTION = 0x00000014
export const DIF_INSTALLDEVICEFILES: DI_FUNCTION = 0x00000015
export const DIF_UNREMOVE: DI_FUNCTION = 0x00000016
export const DIF_SELECTBESTCOMPATDRV: DI_FUNCTION = 0x00000017
export const DIF_ALLOW_INSTALL: DI_FUNCTION = 0x00000018
export const DIF_REGISTERDEVICE: DI_FUNCTION = 0x00000019
export const DIF_NEWDEVICEWIZARD_PRESELECT: DI_FUNCTION = 0x0000001A
export const DIF_NEWDEVICEWIZARD_SELECT: DI_FUNCTION = 0x0000001B
export const DIF_NEWDEVICEWIZARD_PREANALYZE: DI_FUNCTION = 0x0000001C
export const DIF_NEWDEVICEWIZARD_POSTANALYZE: DI_FUNCTION = 0x0000001D
export const DIF_NEWDEVICEWIZARD_FINISHINSTALL: DI_FUNCTION = 0x0000001E
export const DIF_INSTALLINTERFACES: DI_FUNCTION = 0x00000020
export const DIF_DETECTCANCEL: DI_FUNCTION = 0x00000021
export const DIF_REGISTER_COINSTALLERS: DI_FUNCTION = 0x00000022
export const DIF_ADDPROPERTYPAGE_ADVANCED: DI_FUNCTION = 0x00000023
export const DIF_ADDPROPERTYPAGE_BASIC: DI_FUNCTION = 0x00000024
export const DIF_TROUBLESHOOTER: DI_FUNCTION = 0x00000026
export const DIF_POWERMESSAGEWAKE: DI_FUNCTION = 0x00000027
export const DIF_ADDREMOTEPROPERTYPAGE_ADVANCED: DI_FUNCTION = 0x00000028
export const DIF_UPDATEDRIVER_UI: DI_FUNCTION = 0x00000029
export const DIF_FINISHINSTALL_ACTION: DI_FUNCTION = 0x0000002A

// DevInstallParams is device installation parameters structure (associated with a particular device information element, or globally with a device information set)
export struct DevInstallParams {
    size: uint32,
    export flags: DI_FLAGS `json:"Flags" xml:"Flags,xdefault"`,
    export flags_ex: DI_FLAGSEX `json:"FlagsEx" xml:"FlagsEx,xdefault"`,
    hwnd_parent: uintptr,
    export install_msg_handler: uintptr `json:"InstallMsgHandler" xml:"InstallMsgHandler,xdefault"`,
    export install_msg_handler_context: uintptr `json:"InstallMsgHandlerContext" xml:"InstallMsgHandlerContext,xdefault"`,
    export file_queue: HSPFILEQ `json:"FileQueue" xml:"FileQueue,xdefault"`,
    _: uintptr,
    __1: uint32,
    driver_path_field: [uint16; MAX_PATH],
}

export function (params: &DevInstallParams).driver_path() -> string {
    return utf16_to_string(params.driver_path_field[..])
}

export function (params: &DevInstallParams).set_driver_path(driver_path: string) -> Error {
    let (str, err) = utf16_from_string(driver_path)
    if err != nil {
        return err
    }
    params.driver_path_field[..].copy_from(str)
    return nil
}

// DI_FLAGS is SP_DEVINSTALL_PARAMS.Flags values
export type DI_FLAGS = uint32

// Flags for choosing a device
export const DI_SHOWOEM: DI_FLAGS = 0x00000001
export const DI_SHOWCOMPAT: DI_FLAGS = 0x00000002
export const DI_SHOWCLASS: DI_FLAGS = 0x00000004
export const DI_SHOWALL: DI_FLAGS = 0x00000007
export const DI_NOVCP: DI_FLAGS = 0x00000008
export const DI_DIDCOMPAT: DI_FLAGS = 0x00000010
export const DI_DIDCLASS: DI_FLAGS = 0x00000020
export const DI_AUTOASSIGNRES: DI_FLAGS = 0x00000040
// Flags returned by DiInstallDevice to indicate need to reboot/restart
export const DI_NEEDRESTART: DI_FLAGS = 0x00000080
export const DI_NEEDREBOOT: DI_FLAGS = 0x00000100
// Flags for device installation
export const DI_NOBROWSE: DI_FLAGS = 0x00000200
// Flags set by DiBuildDriverInfoList
export const DI_MULTMFGS: DI_FLAGS = 0x00000400
// Flag indicates that device is disabled
export const DI_DISABLED: DI_FLAGS = 0x00000800
// Flags for Device/Class Properties
export const DI_GENERALPAGE_ADDED: DI_FLAGS = 0x00001000
export const DI_RESOURCEPAGE_ADDED: DI_FLAGS = 0x00002000
// Flag to indicate the setting properties for this Device (or class) caused a change so the Dev Mgr UI probably needs to be updated.
export const DI_PROPERTIES_CHANGE: DI_FLAGS = 0x00004000
// Flag to indicate that the sorting from the INF file should be used.
export const DI_INF_IS_SORTED: DI_FLAGS = 0x00008000
// Flag to indicate that only the INF specified by SP_DEVINSTALL_PARAMS.DriverPath should be searched.
export const DI_ENUMSINGLEINF: DI_FLAGS = 0x00010000
// Flag that prevents ConfigMgr from removing/re-enumerating devices during device
// registration, installation, and deletion.
export const DI_DONOTCALLCONFIGMG: DI_FLAGS = 0x00020000
// The following flag can be used to install a device disabled
export const DI_INSTALLDISABLED: DI_FLAGS = 0x00040000
// Flag that causes SetupDiBuildDriverInfoList to build a device's compatible driver
// list from its existing class driver list, instead of the normal INF search.
export const DI_COMPAT_FROM_CLASS: DI_FLAGS = 0x00080000
// This flag is set if the Class Install params should be used.
export const DI_CLASSINSTALLPARAMS: DI_FLAGS = 0x00100000
// This flag is set if the caller of DiCallClassInstaller does NOT want the internal default action performed if the Class installer returns ERROR_DI_DO_DEFAULT.
export const DI_NODI_DEFAULTACTION: DI_FLAGS = 0x00200000
// Flags for device installation
export const DI_QUIETINSTALL: DI_FLAGS = 0x00800000
export const DI_NOFILECOPY: DI_FLAGS = 0x01000000
export const DI_FORCECOPY: DI_FLAGS = 0x02000000
export const DI_DRIVERPAGE_ADDED: DI_FLAGS = 0x04000000
export const DI_USECI_SELECTSTRINGS: DI_FLAGS = 0x08000000
export const DI_OVERRIDE_INFFLAGS: DI_FLAGS = 0x10000000
export const DI_PROPS_NOCHANGEUSAGE: DI_FLAGS = 0x20000000
export const DI_NOSELECTICONS: DI_FLAGS = 0x40000000
export const DI_NOWRITE_IDS: DI_FLAGS = 0x80000000

// DI_FLAGSEX is SP_DEVINSTALL_PARAMS.FlagsEx values
export type DI_FLAGSEX = uint32

export const DI_FLAGSEX_CI_FAILED: DI_FLAGSEX = 0x00000004
export const DI_FLAGSEX_FINISHINSTALL_ACTION: DI_FLAGSEX = 0x00000008
export const DI_FLAGSEX_DIDINFOLIST: DI_FLAGSEX = 0x00000010
export const DI_FLAGSEX_DIDCOMPATINFO: DI_FLAGSEX = 0x00000020
export const DI_FLAGSEX_FILTERCLASSES: DI_FLAGSEX = 0x00000040
export const DI_FLAGSEX_SETFAILEDINSTALL: DI_FLAGSEX = 0x00000080
export const DI_FLAGSEX_DEVICECHANGE: DI_FLAGSEX = 0x00000100
export const DI_FLAGSEX_ALWAYSWRITEIDS: DI_FLAGSEX = 0x00000200
export const DI_FLAGSEX_PROPCHANGE_PENDING: DI_FLAGSEX = 0x00000400
export const DI_FLAGSEX_ALLOWEXCLUDEDDRVS: DI_FLAGSEX = 0x00000800
export const DI_FLAGSEX_NOUIONQUERYREMOVE: DI_FLAGSEX = 0x00001000
export const DI_FLAGSEX_USECLASSFORCOMPAT: DI_FLAGSEX = 0x00002000
export const DI_FLAGSEX_NO_DRVREG_MODIFY: DI_FLAGSEX = 0x00008000
export const DI_FLAGSEX_IN_SYSTEM_SETUP: DI_FLAGSEX = 0x00010000
export const DI_FLAGSEX_INET_DRIVER: DI_FLAGSEX = 0x00020000
export const DI_FLAGSEX_APPENDDRIVERLIST: DI_FLAGSEX = 0x00040000
export const DI_FLAGSEX_PREINSTALLBACKUP: DI_FLAGSEX = 0x00080000
export const DI_FLAGSEX_BACKUPONREPLACE: DI_FLAGSEX = 0x00100000
export const DI_FLAGSEX_DRIVERLIST_FROM_URL: DI_FLAGSEX = 0x00200000
export const DI_FLAGSEX_EXCLUDE_OLD_INET_DRIVERS: DI_FLAGSEX = 0x00800000
export const DI_FLAGSEX_POWERPAGE_ADDED: DI_FLAGSEX = 0x01000000
export const DI_FLAGSEX_FILTERSIMILARDRIVERS: DI_FLAGSEX = 0x02000000
export const DI_FLAGSEX_INSTALLEDDRIVER: DI_FLAGSEX = 0x04000000
export const DI_FLAGSEX_NO_CLASSLIST_NODE_MERGE: DI_FLAGSEX = 0x08000000
export const DI_FLAGSEX_ALTPLATFORM_DRVSEARCH: DI_FLAGSEX = 0x10000000
export const DI_FLAGSEX_RESTART_DEVICE_ONLY: DI_FLAGSEX = 0x20000000
export const DI_FLAGSEX_RECURSIVESEARCH: DI_FLAGSEX = 0x40000000
export const DI_FLAGSEX_SEARCH_PUBLISHED_INFS: DI_FLAGSEX = 0x80000000

// ClassInstallHeader is the first member of any class install parameters structure. It contains the device installation request code that defines the format of the rest of the install parameters structure.
export struct ClassInstallHeader {
    size: uint32,
    export install_function: DI_FUNCTION `json:"InstallFunction" xml:"InstallFunction,xdefault"`,
}

export function make_class_install_header(install_function: DI_FUNCTION) -> &ClassInstallHeader {
    let mutable hdr = &ClassInstallHeader { install_function: install_function }
    hdr.size = (unsafe::sizeof(*hdr) as uint32)
    return hdr
}

// DICS_STATE specifies values indicating a change in a device's state
export type DICS_STATE = uint32

export const DICS_ENABLE: DICS_STATE = 0x00000001
export const DICS_DISABLE: DICS_STATE = 0x00000002
export const DICS_PROPCHANGE: DICS_STATE = 0x00000003
export const DICS_START: DICS_STATE = 0x00000004
export const DICS_STOP: DICS_STATE = 0x00000005

// DICS_FLAG specifies the scope of a device property change
export type DICS_FLAG = uint32

export const DICS_FLAG_GLOBAL: DICS_FLAG = 0x00000001
export const DICS_FLAG_CONFIGSPECIFIC: DICS_FLAG = 0x00000002
export const DICS_FLAG_CONFIGGENERAL: DICS_FLAG = 0x00000004

// PropChangeParams is a structure corresponding to a DIF_PROPERTYCHANGE install function.
export struct PropChangeParams {
    export class_install_header: ClassInstallHeader `json:"ClassInstallHeader" xml:"ClassInstallHeader,xdefault"`,
    export state_change: DICS_STATE `json:"StateChange" xml:"StateChange,xdefault"`,
    export scope: DICS_FLAG `json:"Scope" xml:"Scope,xdefault"`,
    export hw_profile: uint32 `json:"HwProfile" xml:"HwProfile,xdefault"`,
}

// DI_REMOVEDEVICE specifies the scope of the device removal
export type DI_REMOVEDEVICE = uint32

export const DI_REMOVEDEVICE_GLOBAL: DI_REMOVEDEVICE = 0x00000001
export const DI_REMOVEDEVICE_CONFIGSPECIFIC: DI_REMOVEDEVICE = 0x00000002

// RemoveDeviceParams is a structure corresponding to a DIF_REMOVE install function.
export struct RemoveDeviceParams {
    export class_install_header: ClassInstallHeader `json:"ClassInstallHeader" xml:"ClassInstallHeader,xdefault"`,
    export scope: DI_REMOVEDEVICE `json:"Scope" xml:"Scope,xdefault"`,
    export hw_profile: uint32 `json:"HwProfile" xml:"HwProfile,xdefault"`,
}

// DrvInfoData is driver information structure (member of a driver info list that may be associated with a particular device instance, or (globally) with a device information set)
export struct DrvInfoData {
    size: uint32,
    export driver_type: uint32 `json:"DriverType" xml:"DriverType,xdefault"`,
    _: uintptr,
    description_field: [uint16; LINE_LEN],
    mfg_name_field: [uint16; LINE_LEN],
    provider_name_field: [uint16; LINE_LEN],
    export driver_date: Filetime `json:"DriverDate" xml:"DriverDate,xdefault"`,
    export driver_version: uint64 `json:"DriverVersion" xml:"DriverVersion,xdefault"`,
}

export function (data: &DrvInfoData).description() -> string {
    return utf16_to_string(data.description_field[..])
}

export function (data: &DrvInfoData).set_description(description: string) -> Error {
    let (str, err) = utf16_from_string(description)
    if err != nil {
        return err
    }
    data.description_field[..].copy_from(str)
    return nil
}

export function (data: &DrvInfoData).mfg_name() -> string {
    return utf16_to_string(data.mfg_name_field[..])
}

export function (data: &DrvInfoData).set_mfg_name(mfg_name: string) -> Error {
    let (str, err) = utf16_from_string(mfg_name)
    if err != nil {
        return err
    }
    data.mfg_name_field[..].copy_from(str)
    return nil
}

export function (data: &DrvInfoData).provider_name() -> string {
    return utf16_to_string(data.provider_name_field[..])
}

export function (data: &DrvInfoData).set_provider_name(provider_name: string) -> Error {
    let (str, err) = utf16_from_string(provider_name)
    if err != nil {
        return err
    }
    data.provider_name_field[..].copy_from(str)
    return nil
}

// IsNewer method returns true if DrvInfoData date and version is newer than supplied parameters.
export function (data: &DrvInfoData).is_newer(driver_date: Filetime, driver_version: uint64) -> boolean {
    if data.driver_date.high_date_time > driver_date.high_date_time {
        return true
    }
    if data.driver_date.high_date_time < driver_date.high_date_time {
        return false
    }
    if data.driver_date.low_date_time > driver_date.low_date_time {
        return true
    }
    if data.driver_date.low_date_time < driver_date.low_date_time {
        return false
    }
    if data.driver_version > driver_version {
        return true
    }
    if data.driver_version < driver_version {
        return false
    }
    return false
}

// DrvInfoDetailData is driver information details structure (provides detailed information about a particular driver information structure)
export struct DrvInfoDetailData {
    size: uint32,
    export inf_date: Filetime `json:"InfDate" xml:"InfDate,xdefault"`,
    compat_i_ds_offset: uint32,
    compat_i_ds_length: uint32,
    _: uintptr,
    section_name_field: [uint16; LINE_LEN],
    inf_file_name_field: [uint16; MAX_PATH],
    drv_description_field: [uint16; LINE_LEN],
    hardware_id_field: [uint16; 1],
}

function (self_recv: &DrvInfoDetailData).unsafe_size_of() -> uint32 {
    if unsafe::sizeof((0 as uintptr)) == 4 {
        return ((unsafe::offsetof(DrvInfoDetailData {}.hardware_id_field) + unsafe::sizeof(DrvInfoDetailData {}.hardware_id_field)) as uint32)
    }
    return (unsafe::sizeof(DrvInfoDetailData {}) as uint32)
}

export function (data: &DrvInfoDetailData).section_name() -> string {
    return utf16_to_string(data.section_name_field[..])
}

export function (data: &DrvInfoDetailData).inf_file_name() -> string {
    return utf16_to_string(data.inf_file_name_field[..])
}

export function (data: &DrvInfoDetailData).drv_description() -> string {
    return utf16_to_string(data.drv_description_field[..])
}

export function (data: &DrvInfoDetailData).hardware_id() -> string {
    if data.compat_i_ds_offset > 1 {
        let buf_w = data.get_buf()
        return utf16_to_string(buf_w[..<wcslen(buf_w)])
    }
    return ""
}

export function (data: &DrvInfoDetailData).compat_i_ds() -> [string] {
    let mutable a = ([string])::with_length(0)
    if data.compat_i_ds_length > 0 {
        let mutable buf_w = data.get_buf()
        buf_w = buf_w[data.compat_i_ds_offset..<data.compat_i_ds_offset + data.compat_i_ds_length]
        {
            let mutable i = 0
            while i < buf_w.length() {
                let j = i + wcslen(buf_w[i..])
                if i < j {
                    a = a.appending(utf16_to_string(buf_w[i..<j]))
                }
                i = j + 1
            }
        }
    }
    return a
}

function (data: &DrvInfoDetailData).get_buf() -> [uint16] {
    let len_1 = (data.size - (unsafe::offsetof(data.hardware_id_field) as uint32)) / 2
    let sl = struct { addr: &uint16, len: integer, cap: integer } { addr: &data.hardware_id_field[0], len: (len_1 as integer), cap: (len_1 as integer) }
    return *(((&sl) as unsafe::Pointer) as (&[uint16]))
}

// IsCompatible method tests if given hardware ID matches the driver or is listed on the compatible ID list.
export function (data: &DrvInfoDetailData).is_compatible(hwid: string) -> boolean {
    let hwid_lc = strings::to_lower(hwid)
    if strings::to_lower(data.hardware_id()) == hwid_lc {
        return true
    }
    let a = data.compat_i_ds()
    for i in 0..<a.length() {
        if strings::to_lower(a[i]) == hwid_lc {
            return true
        }
    }
    return false
}

// DICD flags control SetupDiCreateDeviceInfo
export type DICD = uint32

export const DICD_GENERATE_ID: DICD = 0x00000001
export const DICD_INHERIT_CLASSDRVS: DICD = 0x00000002

// SUOI flags control SetupUninstallOEMInf
export type SUOI = uint32

export const SUOI_FORCEDELETE: SUOI = 0x0001

// SPDIT flags to distinguish between class drivers and
// device drivers. (Passed in 'DriverType' parameter of
// driver information list APIs)
export type SPDIT = uint32

export const SPDIT_NODRIVER: SPDIT = 0x00000000
export const SPDIT_CLASSDRIVER: SPDIT = 0x00000001
export const SPDIT_COMPATDRIVER: SPDIT = 0x00000002

// DIGCF flags control what is included in the device information set built by SetupDiGetClassDevs
export type DIGCF = uint32

export const DIGCF_DEFAULT: DIGCF = 0x00000001
export const DIGCF_PRESENT: DIGCF = 0x00000002
export const DIGCF_ALLCLASSES: DIGCF = 0x00000004
export const DIGCF_PROFILE: DIGCF = 0x00000008
export const DIGCF_DEVICEINTERFACE: DIGCF = 0x00000010

// DIREG specifies values for SetupDiCreateDevRegKey, SetupDiOpenDevRegKey, and SetupDiDeleteDevRegKey.
export type DIREG = uint32

export const DIREG_DEV: DIREG = 0x00000001
export const DIREG_DRV: DIREG = 0x00000002
export const DIREG_BOTH: DIREG = 0x00000004

// SPDRP specifies device registry property codes
// (Codes marked as read-only (R) may only be used for
// SetupDiGetDeviceRegistryProperty)
//
// These values should cover the same set of registry properties
// as defined by the CM_DRP codes in cfgmgr32.h.
//
// Note that SPDRP codes are zero based while CM_DRP codes are one based!
export type SPDRP = uint32

export const SPDRP_DEVICEDESC: SPDRP = 0x00000000
export const SPDRP_HARDWAREID: SPDRP = 0x00000001
export const SPDRP_COMPATIBLEIDS: SPDRP = 0x00000002
export const SPDRP_SERVICE: SPDRP = 0x00000004
export const SPDRP_CLASS: SPDRP = 0x00000007
export const SPDRP_CLASSGUID: SPDRP = 0x00000008
export const SPDRP_DRIVER: SPDRP = 0x00000009
export const SPDRP_CONFIGFLAGS: SPDRP = 0x0000000A
export const SPDRP_MFG: SPDRP = 0x0000000B
export const SPDRP_FRIENDLYNAME: SPDRP = 0x0000000C
export const SPDRP_LOCATION_INFORMATION: SPDRP = 0x0000000D
export const SPDRP_PHYSICAL_DEVICE_OBJECT_NAME: SPDRP = 0x0000000E
export const SPDRP_CAPABILITIES: SPDRP = 0x0000000F
export const SPDRP_UI_NUMBER: SPDRP = 0x00000010
export const SPDRP_UPPERFILTERS: SPDRP = 0x00000011
export const SPDRP_LOWERFILTERS: SPDRP = 0x00000012
export const SPDRP_BUSTYPEGUID: SPDRP = 0x00000013
export const SPDRP_LEGACYBUSTYPE: SPDRP = 0x00000014
export const SPDRP_BUSNUMBER: SPDRP = 0x00000015
export const SPDRP_ENUMERATOR_NAME: SPDRP = 0x00000016
export const SPDRP_SECURITY: SPDRP = 0x00000017
export const SPDRP_SECURITY_SDS: SPDRP = 0x00000018
export const SPDRP_DEVTYPE: SPDRP = 0x00000019
export const SPDRP_EXCLUSIVE: SPDRP = 0x0000001A
export const SPDRP_CHARACTERISTICS: SPDRP = 0x0000001B
export const SPDRP_ADDRESS: SPDRP = 0x0000001C
export const SPDRP_UI_NUMBER_DESC_FORMAT: SPDRP = 0x0000001D
export const SPDRP_DEVICE_POWER_DATA: SPDRP = 0x0000001E
export const SPDRP_REMOVAL_POLICY: SPDRP = 0x0000001F
export const SPDRP_REMOVAL_POLICY_HW_DEFAULT: SPDRP = 0x00000020
export const SPDRP_REMOVAL_POLICY_OVERRIDE: SPDRP = 0x00000021
export const SPDRP_INSTALL_STATE: SPDRP = 0x00000022
export const SPDRP_LOCATION_PATHS: SPDRP = 0x00000023
export const SPDRP_BASE_CONTAINERID: SPDRP = 0x00000024
export const SPDRP_MAXIMUM_PROPERTY: SPDRP = 0x00000025

// DEVPROPTYPE represents the property-data-type identifier that specifies the
// data type of a device property value in the unified device property model.
export type DEVPROPTYPE = uint32

export const DEVPROP_TYPEMOD_ARRAY: DEVPROPTYPE = 0x00001000
export const DEVPROP_TYPEMOD_LIST: DEVPROPTYPE = 0x00002000
export const DEVPROP_TYPE_EMPTY: DEVPROPTYPE = 0x00000000
export const DEVPROP_TYPE_NULL: DEVPROPTYPE = 0x00000001
export const DEVPROP_TYPE_SBYTE: DEVPROPTYPE = 0x00000002
export const DEVPROP_TYPE_BYTE: DEVPROPTYPE = 0x00000003
export const DEVPROP_TYPE_INT16: DEVPROPTYPE = 0x00000004
export const DEVPROP_TYPE_UINT16: DEVPROPTYPE = 0x00000005
export const DEVPROP_TYPE_INT32: DEVPROPTYPE = 0x00000006
export const DEVPROP_TYPE_UINT32: DEVPROPTYPE = 0x00000007
export const DEVPROP_TYPE_INT64: DEVPROPTYPE = 0x00000008
export const DEVPROP_TYPE_UINT64: DEVPROPTYPE = 0x00000009
export const DEVPROP_TYPE_FLOAT: DEVPROPTYPE = 0x0000000A
export const DEVPROP_TYPE_DOUBLE: DEVPROPTYPE = 0x0000000B
export const DEVPROP_TYPE_DECIMAL: DEVPROPTYPE = 0x0000000C
export const DEVPROP_TYPE_GUID: DEVPROPTYPE = 0x0000000D
export const DEVPROP_TYPE_CURRENCY: DEVPROPTYPE = 0x0000000E
export const DEVPROP_TYPE_DATE: DEVPROPTYPE = 0x0000000F
export const DEVPROP_TYPE_FILETIME: DEVPROPTYPE = 0x00000010
export const DEVPROP_TYPE_BOOLEAN: DEVPROPTYPE = 0x00000011
export const DEVPROP_TYPE_STRING: DEVPROPTYPE = 0x00000012
export const DEVPROP_TYPE_STRING_LIST: DEVPROPTYPE = DEVPROP_TYPE_STRING | DEVPROP_TYPEMOD_LIST
export const DEVPROP_TYPE_SECURITY_DESCRIPTOR: DEVPROPTYPE = 0x00000013
export const DEVPROP_TYPE_SECURITY_DESCRIPTOR_STRING: DEVPROPTYPE = 0x00000014
export const DEVPROP_TYPE_DEVPROPKEY: DEVPROPTYPE = 0x00000015
export const DEVPROP_TYPE_DEVPROPTYPE: DEVPROPTYPE = 0x00000016
export const DEVPROP_TYPE_BINARY: DEVPROPTYPE = DEVPROP_TYPE_BYTE | DEVPROP_TYPEMOD_ARRAY
export const DEVPROP_TYPE_ERROR: DEVPROPTYPE = 0x00000017
export const DEVPROP_TYPE_NTSTATUS: DEVPROPTYPE = 0x00000018
export const DEVPROP_TYPE_STRING_INDIRECT: DEVPROPTYPE = 0x00000019
export const MAX_DEVPROP_TYPE: DEVPROPTYPE = 0x00000019
export const MAX_DEVPROP_TYPEMOD: DEVPROPTYPE = 0x00002000
export const DEVPROP_MASK_TYPE: DEVPROPTYPE = 0x00000FFF
export const DEVPROP_MASK_TYPEMOD: DEVPROPTYPE = 0x0000F000

// DEVPROPGUID specifies a property category.
export type DEVPROPGUID = GUID

// DEVPROPID uniquely identifies the property within the property category.
export type DEVPROPID = uint32

export const DEVPROPID_FIRST_USABLE: DEVPROPID = 2

// DEVPROPKEY represents a device property key for a device property in the
// unified device property model.
export struct DEVPROPKEY {
    export fmt_id: DEVPROPGUID `json:"FmtID" xml:"FmtID,xdefault"`,
    export pid: DEVPROPID `json:"PID" xml:"PID,xdefault"`,
}

// CONFIGRET is a return value or error code from cfgmgr32 APIs
export type CONFIGRET = uint32

export function (ret: CONFIGRET).error() -> string {
    {
        let (win32_error, ok) = try_as<Errno>(ret.unwrap())
        if ok {
            return fmt::sprintf("%s (CfgMgr error: 0x%08x)", win32_error.error(), (ret as uint32))
        }
    }
    return fmt::sprintf("CfgMgr error: 0x%08x", (ret as uint32))
}

export function (ret: CONFIGRET).win32_error(default_error: Errno) -> Errno {
    return cm_map_cr_to_win32_err(ret, default_error)
}

export function (ret: CONFIGRET).unwrap() -> Error {
    const NO_MATCH = ((~(0 as uintptr)) as Errno)
    let win32_error = ret.win32_error(NO_MATCH)
    if win32_error == NO_MATCH {
        return nil
    }
    return win32_error
}

export const CR_SUCCESS: CONFIGRET = 0x00000000
export const CR_DEFAULT: CONFIGRET = 0x00000001
export const CR_OUT_OF_MEMORY: CONFIGRET = 0x00000002
export const CR_INVALID_POINTER: CONFIGRET = 0x00000003
export const CR_INVALID_FLAG: CONFIGRET = 0x00000004
export const CR_INVALID_DEVNODE: CONFIGRET = 0x00000005
export const CR_INVALID_DEVINST = CR_INVALID_DEVNODE
export const CR_INVALID_RES_DES: CONFIGRET = 0x00000006
export const CR_INVALID_LOG_CONF: CONFIGRET = 0x00000007
export const CR_INVALID_ARBITRATOR: CONFIGRET = 0x00000008
export const CR_INVALID_NODELIST: CONFIGRET = 0x00000009
export const CR_DEVNODE_HAS_REQS: CONFIGRET = 0x0000000A
export const CR_DEVINST_HAS_REQS = CR_DEVNODE_HAS_REQS
export const CR_INVALID_RESOURCEID: CONFIGRET = 0x0000000B
export const CR_DLVXD_NOT_FOUND: CONFIGRET = 0x0000000C
export const CR_NO_SUCH_DEVNODE: CONFIGRET = 0x0000000D
export const CR_NO_SUCH_DEVINST = CR_NO_SUCH_DEVNODE
export const CR_NO_MORE_LOG_CONF: CONFIGRET = 0x0000000E
export const CR_NO_MORE_RES_DES: CONFIGRET = 0x0000000F
export const CR_ALREADY_SUCH_DEVNODE: CONFIGRET = 0x00000010
export const CR_ALREADY_SUCH_DEVINST = CR_ALREADY_SUCH_DEVNODE
export const CR_INVALID_RANGE_LIST: CONFIGRET = 0x00000011
export const CR_INVALID_RANGE: CONFIGRET = 0x00000012
export const CR_FAILURE: CONFIGRET = 0x00000013
export const CR_NO_SUCH_LOGICAL_DEV: CONFIGRET = 0x00000014
export const CR_CREATE_BLOCKED: CONFIGRET = 0x00000015
export const CR_NOT_SYSTEM_VM: CONFIGRET = 0x00000016
export const CR_REMOVE_VETOED: CONFIGRET = 0x00000017
export const CR_APM_VETOED: CONFIGRET = 0x00000018
export const CR_INVALID_LOAD_TYPE: CONFIGRET = 0x00000019
export const CR_BUFFER_SMALL: CONFIGRET = 0x0000001A
export const CR_NO_ARBITRATOR: CONFIGRET = 0x0000001B
export const CR_NO_REGISTRY_HANDLE: CONFIGRET = 0x0000001C
export const CR_REGISTRY_ERROR: CONFIGRET = 0x0000001D
export const CR_INVALID_DEVICE_ID: CONFIGRET = 0x0000001E
export const CR_INVALID_DATA: CONFIGRET = 0x0000001F
export const CR_INVALID_API: CONFIGRET = 0x00000020
export const CR_DEVLOADER_NOT_READY: CONFIGRET = 0x00000021
export const CR_NEED_RESTART: CONFIGRET = 0x00000022
export const CR_NO_MORE_HW_PROFILES: CONFIGRET = 0x00000023
export const CR_DEVICE_NOT_THERE: CONFIGRET = 0x00000024
export const CR_NO_SUCH_VALUE: CONFIGRET = 0x00000025
export const CR_WRONG_TYPE: CONFIGRET = 0x00000026
export const CR_INVALID_PRIORITY: CONFIGRET = 0x00000027
export const CR_NOT_DISABLEABLE: CONFIGRET = 0x00000028
export const CR_FREE_RESOURCES: CONFIGRET = 0x00000029
export const CR_QUERY_VETOED: CONFIGRET = 0x0000002A
export const CR_CANT_SHARE_IRQ: CONFIGRET = 0x0000002B
export const CR_NO_DEPENDENT: CONFIGRET = 0x0000002C
export const CR_SAME_RESOURCES: CONFIGRET = 0x0000002D
export const CR_NO_SUCH_REGISTRY_KEY: CONFIGRET = 0x0000002E
export const CR_INVALID_MACHINENAME: CONFIGRET = 0x0000002F
export const CR_REMOTE_COMM_FAILURE: CONFIGRET = 0x00000030
export const CR_MACHINE_UNAVAILABLE: CONFIGRET = 0x00000031
export const CR_NO_CM_SERVICES: CONFIGRET = 0x00000032
export const CR_ACCESS_DENIED: CONFIGRET = 0x00000033
export const CR_CALL_NOT_IMPLEMENTED: CONFIGRET = 0x00000034
export const CR_INVALID_PROPERTY: CONFIGRET = 0x00000035
export const CR_DEVICE_INTERFACE_ACTIVE: CONFIGRET = 0x00000036
export const CR_NO_SUCH_DEVICE_INTERFACE: CONFIGRET = 0x00000037
export const CR_INVALID_REFERENCE_STRING: CONFIGRET = 0x00000038
export const CR_INVALID_CONFLICT_LIST: CONFIGRET = 0x00000039
export const CR_INVALID_INDEX: CONFIGRET = 0x0000003A
export const CR_INVALID_STRUCTURE_SIZE: CONFIGRET = 0x0000003B
export const NUM_CR_RESULTS: CONFIGRET = 0x0000003C

export const CM_GET_DEVICE_INTERFACE_LIST_PRESENT = 0
export const CM_GET_DEVICE_INTERFACE_LIST_ALL_DEVICES = 1

export const DN_ROOT_ENUMERATED = 0x00000001
export const DN_DRIVER_LOADED = 0x00000002
export const DN_ENUM_LOADED = 0x00000004
export const DN_STARTED = 0x00000008
export const DN_MANUAL = 0x00000010
export const DN_NEED_TO_ENUM = 0x00000020
export const DN_NOT_FIRST_TIME = 0x00000040
export const DN_HARDWARE_ENUM = 0x00000080
export const DN_LIAR = 0x00000100
export const DN_HAS_MARK = 0x00000200
export const DN_HAS_PROBLEM = 0x00000400
export const DN_FILTERED = 0x00000800
export const DN_MOVED = 0x00001000
export const DN_DISABLEABLE = 0x00002000
export const DN_REMOVABLE = 0x00004000
export const DN_PRIVATE_PROBLEM = 0x00008000
export const DN_MF_PARENT = 0x00010000
export const DN_MF_CHILD = 0x00020000
export const DN_WILL_BE_REMOVED = 0x00040000
export const DN_NOT_FIRST_TIMEE = 0x00080000
export const DN_STOP_FREE_RES = 0x00100000
export const DN_REBAL_CANDIDATE = 0x00200000
export const DN_BAD_PARTIAL = 0x00400000
export const DN_NT_ENUMERATOR = 0x00800000
export const DN_NT_DRIVER = 0x01000000
export const DN_NEEDS_LOCKING = 0x02000000
export const DN_ARM_WAKEUP = 0x04000000
export const DN_APM_ENUMERATOR = 0x08000000
export const DN_APM_DRIVER = 0x10000000
export const DN_SILENT_INSTALL = 0x20000000
export const DN_NO_SHOW_IN_DM = 0x40000000
export const DN_BOOT_LOG_PROB = 0x80000000
export const DN_NEED_RESTART = DN_LIAR
export const DN_DRIVER_BLOCKED = DN_NOT_FIRST_TIME
export const DN_LEGACY_DRIVER = DN_MOVED
export const DN_CHILD_WITH_INVALID_ID = DN_HAS_MARK
export const DN_DEVICE_DISCONNECTED = DN_NEEDS_LOCKING
export const DN_QUERY_REMOVE_PENDING = DN_MF_PARENT
export const DN_QUERY_REMOVE_ACTIVE = DN_MF_CHILD
export const DN_CHANGEABLE_FLAGS = DN_NOT_FIRST_TIME | DN_HARDWARE_ENUM | DN_HAS_MARK | DN_DISABLEABLE | DN_REMOVABLE | DN_MF_CHILD | DN_MF_PARENT | DN_NOT_FIRST_TIMEE | DN_STOP_FREE_RES | DN_REBAL_CANDIDATE | DN_NT_ENUMERATOR | DN_NT_DRIVER | DN_SILENT_INSTALL | DN_NO_SHOW_IN_DM

// SetupDiCreateDeviceInfoListEx function creates an empty device information set on a remote or a local computer and optionally associates the set with a device setup class.
export function setup_di_create_device_info_list_ex(class_guid: &GUID, hwnd_parent: uintptr, machine_name: string) -> (DevInfo, Error) {
    let mutable err: Error = nil
    _ = err
    let mutable machine_name_utf16: &uint16 = nil
    if machine_name != "" {
        (machine_name_utf16, err) = utf16_ptr_from_string(machine_name)
        if err != nil {
            return (0, err)
        }
    }
    return setup_di_create_device_info_list_ex_1(class_guid, hwnd_parent, machine_name_utf16, 0)
}

// SetupDiGetDeviceInfoListDetail function retrieves information associated with a device information set including the class GUID, remote computer handle, and remote computer name.
export function setup_di_get_device_info_list_detail(device_info_set: DevInfo) -> (&DevInfoListDetailData, Error) {
    let mutable data = &DevInfoListDetailData {}
    data.size = data.unsafe_size_of()
    return (data, setup_di_get_device_info_list_detail_1(device_info_set, data))
}

// DeviceInfoListDetail method retrieves information associated with a device information set including the class GUID, remote computer handle, and remote computer name.
export function (device_info_set: DevInfo).device_info_list_detail() -> (&DevInfoListDetailData, Error) {
    return setup_di_get_device_info_list_detail(device_info_set)
}

// SetupDiCreateDeviceInfo function creates a new device information element and adds it as a new member to the specified device information set.
export function setup_di_create_device_info(device_info_set: DevInfo, device_name: string, class_guid: &GUID, device_description: string, hwnd_parent: uintptr, creation_flags: DICD) -> (&DevInfoData, Error) {
    let mutable err: Error = nil
    _ = err
    let (device_name_utf16, _tmp) = utf16_ptr_from_string(device_name)
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    let mutable device_description_utf16: &uint16 = nil
    if device_description != "" {
        (device_description_utf16, err) = utf16_ptr_from_string(device_description)
        if err != nil {
            return (nil, err)
        }
    }
    let mutable data = &DevInfoData {}
    data.size = (unsafe::sizeof(*data) as uint32)
    return (data, setup_di_create_device_info_1(device_info_set, device_name_utf16, class_guid, device_description_utf16, hwnd_parent, creation_flags, data))
}

// CreateDeviceInfo method creates a new device information element and adds it as a new member to the specified device information set.
export function (device_info_set: DevInfo).create_device_info(device_name: string, class_guid: &GUID, device_description: string, hwnd_parent: uintptr, creation_flags: DICD) -> (&DevInfoData, Error) {
    return setup_di_create_device_info(device_info_set, device_name, class_guid, device_description, hwnd_parent, creation_flags)
}

// SetupDiEnumDeviceInfo function returns a DevInfoData structure that specifies a device information element in a device information set.
export function setup_di_enum_device_info(device_info_set: DevInfo, member_index: integer) -> (&DevInfoData, Error) {
    let mutable data = &DevInfoData {}
    data.size = (unsafe::sizeof(*data) as uint32)
    return (data, setup_di_enum_device_info_1(device_info_set, (member_index as uint32), data))
}

// EnumDeviceInfo method returns a DevInfoData structure that specifies a device information element in a device information set.
export function (device_info_set: DevInfo).enum_device_info(member_index: integer) -> (&DevInfoData, Error) {
    return setup_di_enum_device_info(device_info_set, member_index)
}

// Close method deletes a device information set and frees all associated memory.
export function (device_info_set: DevInfo).close() -> Error {
    return setup_di_destroy_device_info_list(device_info_set)
}

// BuildDriverInfoList method builds a list of drivers that is associated with a specific device or with the global class driver list for a device information set.
export function (device_info_set: DevInfo).build_driver_info_list(device_info_data: &DevInfoData, driver_type: SPDIT) -> Error {
    return setup_di_build_driver_info_list(device_info_set, device_info_data, driver_type)
}

// CancelDriverInfoSearch method cancels a driver list search that is currently in progress in a different thread.
export function (device_info_set: DevInfo).cancel_driver_info_search() -> Error {
    return setup_di_cancel_driver_info_search(device_info_set)
}

// SetupDiEnumDriverInfo function enumerates the members of a driver list.
export function setup_di_enum_driver_info(device_info_set: DevInfo, device_info_data: &DevInfoData, driver_type: SPDIT, member_index: integer) -> (&DrvInfoData, Error) {
    let mutable data = &DrvInfoData {}
    data.size = (unsafe::sizeof(*data) as uint32)
    return (data, setup_di_enum_driver_info_1(device_info_set, device_info_data, driver_type, (member_index as uint32), data))
}

// EnumDriverInfo method enumerates the members of a driver list.
export function (device_info_set: DevInfo).enum_driver_info(device_info_data: &DevInfoData, driver_type: SPDIT, member_index: integer) -> (&DrvInfoData, Error) {
    return setup_di_enum_driver_info(device_info_set, device_info_data, driver_type, member_index)
}

// SetupDiGetSelectedDriver function retrieves the selected driver for a device information set or a particular device information element.
export function setup_di_get_selected_driver(device_info_set: DevInfo, device_info_data: &DevInfoData) -> (&DrvInfoData, Error) {
    let mutable data = &DrvInfoData {}
    data.size = (unsafe::sizeof(*data) as uint32)
    return (data, setup_di_get_selected_driver_1(device_info_set, device_info_data, data))
}

// SelectedDriver method retrieves the selected driver for a device information set or a particular device information element.
export function (device_info_set: DevInfo).selected_driver(device_info_data: &DevInfoData) -> (&DrvInfoData, Error) {
    return setup_di_get_selected_driver(device_info_set, device_info_data)
}

// SetSelectedDriver method sets, or resets, the selected driver for a device information element or the selected class driver for a device information set.
export function (device_info_set: DevInfo).set_selected_driver(device_info_data: &DevInfoData, driver_info_data: &DrvInfoData) -> Error {
    return setup_di_set_selected_driver(device_info_set, device_info_data, driver_info_data)
}

// SetupDiGetDriverInfoDetail function retrieves driver information detail for a device information set or a particular device information element in the device information set.
export function setup_di_get_driver_info_detail(device_info_set: DevInfo, device_info_data: &DevInfoData, driver_info_data: &DrvInfoData) -> (&DrvInfoDetailData, Error) {
    let req_size = (2048 as uint32)
    loop {
        let buf = ([byte])::with_length(req_size)
        let mutable data = (((&buf[0]) as unsafe::Pointer) as (&DrvInfoDetailData))
        data.size = data.unsafe_size_of()
        let err = setup_di_get_driver_info_detail_1(device_info_set, device_info_data, driver_info_data, data, (buf.length() as uint32), &req_size)
        if err == ERROR_INSUFFICIENT_BUFFER {
            continue
        }
        if err != nil {
            return (nil, err)
        }
        data.size = req_size
        return (data, nil)
    }
}

// DriverInfoDetail method retrieves driver information detail for a device information set or a particular device information element in the device information set.
export function (device_info_set: DevInfo).driver_info_detail(device_info_data: &DevInfoData, driver_info_data: &DrvInfoData) -> (&DrvInfoDetailData, Error) {
    return setup_di_get_driver_info_detail(device_info_set, device_info_data, driver_info_data)
}

// DestroyDriverInfoList method deletes a driver list.
export function (device_info_set: DevInfo).destroy_driver_info_list(device_info_data: &DevInfoData, driver_type: SPDIT) -> Error {
    return setup_di_destroy_driver_info_list(device_info_set, device_info_data, driver_type)
}

// SetupDiGetClassDevsEx function returns a handle to a device information set that contains requested device information elements for a local or a remote computer.
export function setup_di_get_class_devs_ex(class_guid: &GUID, enumerator: string, hwnd_parent: uintptr, flags: DIGCF, device_info_set: DevInfo, machine_name: string) -> (DevInfo, Error) {
    let mutable err: Error = nil
    _ = err
    let mutable enumerator_utf16: &uint16 = nil
    if enumerator != "" {
        (enumerator_utf16, err) = utf16_ptr_from_string(enumerator)
        if err != nil {
            return (0, err)
        }
    }
    let mutable machine_name_utf16: &uint16 = nil
    if machine_name != "" {
        (machine_name_utf16, err) = utf16_ptr_from_string(machine_name)
        if err != nil {
            return (0, err)
        }
    }
    return setup_di_get_class_devs_ex_1(class_guid, enumerator_utf16, hwnd_parent, flags, device_info_set, machine_name_utf16, 0)
}

// CallClassInstaller member calls the appropriate class installer, and any registered co-installers, with the specified installation request (DIF code).
export function (device_info_set: DevInfo).call_class_installer(install_function: DI_FUNCTION, device_info_data: &DevInfoData) -> Error {
    return setup_di_call_class_installer(install_function, device_info_set, device_info_data)
}

// OpenDevRegKey method opens a registry key for device-specific configuration information.
export function (device_info_set: DevInfo).open_dev_reg_key(device_info_data: &DevInfoData, scope: DICS_FLAG, hw_profile: uint32, key_type: DIREG, sam_desired: uint32) -> (Handle, Error) {
    return setup_di_open_dev_reg_key(device_info_set, device_info_data, scope, hw_profile, key_type, sam_desired)
}

// SetupDiGetDeviceProperty function retrieves a specified device instance property.
export function setup_di_get_device_property(device_info_set: DevInfo, device_info_data: &DevInfoData, property_key: &DEVPROPKEY) -> (any, Error) {
    let mutable err: Error = nil
    _ = err
    let req_size = (256 as uint32)
    loop {
        let data_type: DEVPROPTYPE = 0
        let buf = ([byte])::with_length(req_size)
        err = setup_di_get_device_property_1(device_info_set, device_info_data, property_key, &data_type, &buf[0], (buf.length() as uint32), &req_size, 0)
        if err == ERROR_INSUFFICIENT_BUFFER {
            continue
        }
        if err != nil {
            return (nil, err)
        }
        when data_type is {
            DEVPROP_TYPE_STRING => {
                let ret = utf16_to_string(buf_to_utf16(buf))
                runtime::keep_alive(buf)
                return (ret, nil)
            }
        }
        return (nil, errors::new("unimplemented property type"))
    }
}

// SetupDiGetDeviceRegistryProperty function retrieves a specified Plug and Play device property.
export function setup_di_get_device_registry_property(device_info_set: DevInfo, device_info_data: &DevInfoData, property: SPDRP) -> (any, Error) {
    let mutable err: Error = nil
    _ = err
    let req_size = (256 as uint32)
    loop {
        let data_type: uint32 = 0
        let buf = ([byte])::with_length(req_size)
        err = setup_di_get_device_registry_property_1(device_info_set, device_info_data, property, &data_type, &buf[0], (buf.length() as uint32), &req_size)
        if err == ERROR_INSUFFICIENT_BUFFER {
            continue
        }
        if err != nil {
            return (nil, err)
        }
        return get_registry_value(buf[..<req_size], data_type)
    }
}

function get_registry_value(buf: [byte], data_type: uint32) -> (any, Error) {
    when data_type is {
        REG_SZ => {
            let mutable ret = utf16_to_string(buf_to_utf16(buf))
            runtime::keep_alive(buf)
            return (ret, nil)
        }
        REG_EXPAND_SZ => {
            let value = utf16_to_string(buf_to_utf16(buf))
            if value == "" {
                return ("", nil)
            }
            let (p, err) = syscall::utf16_ptr_from_string(value)
            if err != nil {
                return ("", err)
            }
            let mutable ret_1 = ([uint16])::with_length(100)
            loop {
                let (n, err_1) = expand_environment_strings(p, &ret_1[0], (ret_1.length() as uint32))
                if err_1 != nil {
                    return ("", err_1)
                }
                if n <= (ret_1.length() as uint32) {
                    return (utf16_to_string(ret_1[..<n]), nil)
                }
                ret_1 = ([uint16])::with_length(n)
            }
        }
        REG_BINARY => {
            return (buf, nil)
        }
        REG_DWORD_LITTLE_ENDIAN => {
            return (binary::little_endian.uint32(buf), nil)
        }
        REG_DWORD_BIG_ENDIAN => {
            return (binary::big_endian.uint32(buf), nil)
        }
        REG_MULTI_SZ => {
            let buf_w = buf_to_utf16(buf)
            let mutable a = ([string])::with_length(0)
            {
                let mutable i = 0
                while i < buf_w.length() {
                    let j = i + wcslen(buf_w[i..])
                    if i < j {
                        a = a.appending(utf16_to_string(buf_w[i..<j]))
                    }
                    i = j + 1
                }
            }
            runtime::keep_alive(buf)
            return (a, nil)
        }
        REG_QWORD_LITTLE_ENDIAN => {
            return (binary::little_endian.uint64(buf), nil)
        }
        _ => {
            return (nil, fmt::errorf("Unsupported registry value type: %v", data_type))
        }
    }
}

// bufToUTF16 function reinterprets []byte buffer as []uint16
function buf_to_utf16(buf: [byte]) -> [uint16] {
    let sl = struct { addr: &uint16, len: integer, cap: integer } { addr: (((&buf[0]) as unsafe::Pointer) as (&uint16)), len: buf.length() / 2, cap: buf.capacity() / 2 }
    return *(((&sl) as unsafe::Pointer) as (&[uint16]))
}

// utf16ToBuf function reinterprets []uint16 as []byte
function utf16_to_buf(buf: [uint16]) -> [byte] {
    let sl = struct { addr: &byte, len: integer, cap: integer } { addr: (((&buf[0]) as unsafe::Pointer) as (&byte)), len: buf.length() * 2, cap: buf.capacity() * 2 }
    return *(((&sl) as unsafe::Pointer) as (&[byte]))
}

function wcslen(str: [uint16]) -> integer {
    {
        let mutable i = 0
        while i < str.length() {
            if str[i] == 0 {
                return i
            }
            i += 1
        }
    }
    return str.length()
}

// DeviceRegistryProperty method retrieves a specified Plug and Play device property.
export function (device_info_set: DevInfo).device_registry_property(device_info_data: &DevInfoData, property: SPDRP) -> (any, Error) {
    return setup_di_get_device_registry_property(device_info_set, device_info_data, property)
}

// SetupDiSetDeviceRegistryProperty function sets a Plug and Play device property for a device.
export function setup_di_set_device_registry_property(device_info_set: DevInfo, device_info_data: &DevInfoData, property: SPDRP, property_buffers: [byte]) -> Error {
    return setup_di_set_device_registry_property_1(device_info_set, device_info_data, property, &property_buffers[0], (property_buffers.length() as uint32))
}

// SetDeviceRegistryProperty function sets a Plug and Play device property for a device.
export function (device_info_set: DevInfo).set_device_registry_property(device_info_data: &DevInfoData, property: SPDRP, property_buffers: [byte]) -> Error {
    return setup_di_set_device_registry_property(device_info_set, device_info_data, property, property_buffers)
}

// SetDeviceRegistryPropertyString method sets a Plug and Play device property string for a device.
export function (device_info_set: DevInfo).set_device_registry_property_string(device_info_data: &DevInfoData, property: SPDRP, str: string) -> Error {
    let (str16, mutable err) = utf16_from_string(str)
    if err != nil {
        return err
    }
    err = setup_di_set_device_registry_property(device_info_set, device_info_data, property, utf16_to_buf(str16.appending(0)))
    runtime::keep_alive(str16)
    return err
}

// SetupDiGetDeviceInstallParams function retrieves device installation parameters for a device information set or a particular device information element.
export function setup_di_get_device_install_params(device_info_set: DevInfo, device_info_data: &DevInfoData) -> (&DevInstallParams, Error) {
    let mutable params = &DevInstallParams {}
    params.size = (unsafe::sizeof(*params) as uint32)
    return (params, setup_di_get_device_install_params_1(device_info_set, device_info_data, params))
}

// DeviceInstallParams method retrieves device installation parameters for a device information set or a particular device information element.
export function (device_info_set: DevInfo).device_install_params(device_info_data: &DevInfoData) -> (&DevInstallParams, Error) {
    return setup_di_get_device_install_params(device_info_set, device_info_data)
}

// SetupDiGetDeviceInstanceId function retrieves the instance ID of the device.
export function setup_di_get_device_instance_id(device_info_set: DevInfo, device_info_data: &DevInfoData) -> (string, Error) {
    let req_size = (1024 as uint32)
    loop {
        let buf = ([uint16])::with_length(req_size)
        let err = setup_di_get_device_instance_id_1(device_info_set, device_info_data, &buf[0], (buf.length() as uint32), &req_size)
        if err == ERROR_INSUFFICIENT_BUFFER {
            continue
        }
        if err != nil {
            return ("", err)
        }
        return (utf16_to_string(buf), nil)
    }
}

// DeviceInstanceID method retrieves the instance ID of the device.
export function (device_info_set: DevInfo).device_instance_id(device_info_data: &DevInfoData) -> (string, Error) {
    return setup_di_get_device_instance_id(device_info_set, device_info_data)
}

// ClassInstallParams method retrieves class installation parameters for a device information set or a particular device information element.
export function (device_info_set: DevInfo).class_install_params(device_info_data: &DevInfoData, class_install_params: &ClassInstallHeader, class_install_params_size: uint32, required_size: &uint32) -> Error {
    return setup_di_get_class_install_params(device_info_set, device_info_data, class_install_params, class_install_params_size, required_size)
}

// SetDeviceInstallParams member sets device installation parameters for a device information set or a particular device information element.
export function (device_info_set: DevInfo).set_device_install_params(device_info_data: &DevInfoData, device_install_params: &DevInstallParams) -> Error {
    return setup_di_set_device_install_params(device_info_set, device_info_data, device_install_params)
}

// SetClassInstallParams method sets or clears class install parameters for a device information set or a particular device information element.
export function (device_info_set: DevInfo).set_class_install_params(device_info_data: &DevInfoData, class_install_params: &ClassInstallHeader, class_install_params_size: uint32) -> Error {
    return setup_di_set_class_install_params(device_info_set, device_info_data, class_install_params, class_install_params_size)
}

// SetupDiClassNameFromGuidEx function retrieves the class name associated with a class GUID. The class can be installed on a local or remote computer.
export function setup_di_class_name_from_guid_ex(class_guid: &GUID, machine_name: string) -> (string, Error) {
    let mutable class_name: string = ""
    _ = class_name
    let mutable err: Error = nil
    _ = err
    let class_name_utf16: [uint16; MAX_CLASS_NAME_LEN] = ([uint16; MAX_CLASS_NAME_LEN])::zero()
    let mutable machine_name_utf16: &uint16 = nil
    if machine_name != "" {
        (machine_name_utf16, err) = utf16_ptr_from_string(machine_name)
        if err != nil {
            return (class_name, err)
        }
    }
    err = setup_di_class_name_from_guid_ex_1(class_guid, &class_name_utf16[0], MAX_CLASS_NAME_LEN, nil, machine_name_utf16, 0)
    if err != nil {
        return (class_name, err)
    }
    class_name = utf16_to_string(class_name_utf16[..])
    return (class_name, err)
}

// SetupDiClassGuidsFromNameEx function retrieves the GUIDs associated with the specified class name. This resulting list contains the classes currently installed on a local or remote computer.
export function setup_di_class_guids_from_name_ex(class_name: string, machine_name: string) -> ([GUID], Error) {
    let (class_name_utf16, mutable err) = utf16_ptr_from_string(class_name)
    if err != nil {
        return (nil, err)
    }
    let mutable machine_name_utf16: &uint16 = nil
    if machine_name != "" {
        (machine_name_utf16, err) = utf16_ptr_from_string(machine_name)
        if err != nil {
            return (nil, err)
        }
    }
    let req_size = (4 as uint32)
    loop {
        let buf = ([GUID])::with_length(req_size)
        err = setup_di_class_guids_from_name_ex_1(class_name_utf16, &buf[0], (buf.length() as uint32), &req_size, machine_name_utf16, 0)
        if err == ERROR_INSUFFICIENT_BUFFER {
            continue
        }
        if err != nil {
            return (nil, err)
        }
        return (buf[..<req_size], nil)
    }
}

// SetupDiGetSelectedDevice function retrieves the selected device information element in a device information set.
export function setup_di_get_selected_device(device_info_set: DevInfo) -> (&DevInfoData, Error) {
    let mutable data = &DevInfoData {}
    data.size = (unsafe::sizeof(*data) as uint32)
    return (data, setup_di_get_selected_device_1(device_info_set, data))
}

// SelectedDevice method retrieves the selected device information element in a device information set.
export function (device_info_set: DevInfo).selected_device() -> (&DevInfoData, Error) {
    return setup_di_get_selected_device(device_info_set)
}

// SetSelectedDevice method sets a device information element as the selected member of a device information set. This function is typically used by an installation wizard.
export function (device_info_set: DevInfo).set_selected_device(device_info_data: &DevInfoData) -> Error {
    return setup_di_set_selected_device(device_info_set, device_info_data)
}

// SetupUninstallOEMInf uninstalls the specified driver.
export function setup_uninstall_oem_inf(inf_file_name: string, flags: SUOI) -> Error {
    let (inf_file_name16, err) = utf16_ptr_from_string(inf_file_name)
    if err != nil {
        return err
    }
    return setup_uninstall_oem_inf_1(inf_file_name16, flags, 0)
}

export function cm_get_device_interface_list(device_id: string, interface_class: &GUID, flags: uint32) -> ([string], Error) {
    let (device_id16, err) = utf16_ptr_from_string(device_id)
    if err != nil {
        return (nil, err)
    }
    let mutable buf: [uint16] = nil
    let buflen: uint32 = 0
    loop {
        {
            let ret = cm_get_device_interface_list_size(&buflen, interface_class, device_id16, flags)
            if ret != CR_SUCCESS {
                return (nil, ret)
            }
        }
        buf = ([uint16])::with_length(buflen)
        {
            let ret_1 = cm_get_device_interface_list_1(interface_class, device_id16, &buf[0], buflen, flags)
            if ret_1 == CR_SUCCESS {
                break
            } else if ret_1 != CR_BUFFER_SMALL {
                return (nil, ret_1)
            }
        }
    }
    let mutable interfaces: [string] = nil
    {
        let mutable i = 0
        while i < buf.length() {
            let j = i + wcslen(buf[i..])
            if i < j {
                interfaces = interfaces.appending(utf16_to_string(buf[i..<j]))
            }
            i = j + 1
        }
    }
    if interfaces == nil {
        return (nil, ERROR_NO_SUCH_DEVICE_INTERFACE)
    }
    return (interfaces, nil)
}

export function cm_get_dev_node_status(status: &uint32, problem_number: &uint32, dev_inst: DEVINST, flags: uint32) -> Error {
    let ret = cm_get_dev_node_status_1(status, problem_number, dev_inst, flags)
    if ret == CR_SUCCESS {
        return nil
    }
    return ret
}
