// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module windows

import syscall
import unsafe

export const NAME_UNKNOWN = 0
export const NAME_FULLY_QUALIFIED_DN = 1
export const NAME_SAM_COMPATIBLE = 2
export const NAME_DISPLAY = 3
export const NAME_UNIQUE_ID = 6
export const NAME_CANONICAL = 7
export const NAME_USER_PRINCIPAL = 8
export const NAME_CANONICAL_EX = 9
export const NAME_SERVICE_PRINCIPAL = 10
export const NAME_DNS_DOMAIN = 12

// TranslateAccountName converts a directory service
// object name from one format to another.
export function translate_account_name(username: string, from: uint32, to: uint32, init_size: integer) -> (string, Error) {
    let (u, mutable e) = utf16_ptr_from_string(username)
    if e != nil {
        return ("", e)
    }
    let n = (50 as uint32)
    loop {
        let b = ([uint16])::with_length(n)
        e = translate_name(u, from, to, &b[0], &n)
        if e == nil {
            return (utf16_to_string(b[..<n]), nil)
        }
        if e != ERROR_INSUFFICIENT_BUFFER {
            return ("", e)
        }
        if n <= (b.length() as uint32) {
            return ("", e)
        }
    }
}

// do not reorder
export const NET_SETUP_UNKNOWN_STATUS = 0
export const NET_SETUP_UNJOINED = 1
export const NET_SETUP_WORKGROUP_NAME = 2
export const NET_SETUP_DOMAIN_NAME = 3

export struct UserInfo10 {
    export name: &uint16 `json:"Name" xml:"Name,xdefault"`,
    export comment: &uint16 `json:"Comment" xml:"Comment,xdefault"`,
    export usr_comment: &uint16 `json:"UsrComment" xml:"UsrComment,xdefault"`,
    export full_name: &uint16 `json:"FullName" xml:"FullName,xdefault"`,
}

// do not reorder
export const SID_TYPE_USER = 1 + 0
export const SID_TYPE_GROUP = 1 + 1
export const SID_TYPE_DOMAIN = 1 + 2
export const SID_TYPE_ALIAS = 1 + 3
export const SID_TYPE_WELL_KNOWN_GROUP = 1 + 4
export const SID_TYPE_DELETED_ACCOUNT = 1 + 5
export const SID_TYPE_INVALID = 1 + 6
export const SID_TYPE_UNKNOWN = 1 + 7
export const SID_TYPE_COMPUTER = 1 + 8
export const SID_TYPE_LABEL = 1 + 9

export struct SidIdentifierAuthority {
    export value: [byte; 6] `json:"Value" xml:"Value,xdefault"`,
}

export let security_null_sid_authority = SidIdentifierAuthority { value: ([byte; 6]) { 0, 0, 0, 0, 0, 0 } }
export let security_world_sid_authority = SidIdentifierAuthority { value: ([byte; 6]) { 0, 0, 0, 0, 0, 1 } }
export let security_local_sid_authority = SidIdentifierAuthority { value: ([byte; 6]) { 0, 0, 0, 0, 0, 2 } }
export let security_creator_sid_authority = SidIdentifierAuthority { value: ([byte; 6]) { 0, 0, 0, 0, 0, 3 } }
export let security_non_unique_authority = SidIdentifierAuthority { value: ([byte; 6]) { 0, 0, 0, 0, 0, 4 } }
export let security_nt_authority = SidIdentifierAuthority { value: ([byte; 6]) { 0, 0, 0, 0, 0, 5 } }
export let security_mandatory_label_authority = SidIdentifierAuthority { value: ([byte; 6]) { 0, 0, 0, 0, 0, 16 } }

export const SECURITY_NULL_RID = 0
export const SECURITY_WORLD_RID = 0
export const SECURITY_LOCAL_RID = 0
export const SECURITY_CREATOR_OWNER_RID = 0
export const SECURITY_CREATOR_GROUP_RID = 1
export const SECURITY_DIALUP_RID = 1
export const SECURITY_NETWORK_RID = 2
export const SECURITY_BATCH_RID = 3
export const SECURITY_INTERACTIVE_RID = 4
export const SECURITY_LOGON_IDS_RID = 5
export const SECURITY_SERVICE_RID = 6
export const SECURITY_LOCAL_SYSTEM_RID = 18
export const SECURITY_BUILTIN_DOMAIN_RID = 32
export const SECURITY_PRINCIPAL_SELF_RID = 10
export const SECURITY_CREATOR_OWNER_SERVER_RID = 0x2
export const SECURITY_CREATOR_GROUP_SERVER_RID = 0x3
export const SECURITY_LOGON_IDS_RID_COUNT = 0x3
export const SECURITY_ANONYMOUS_LOGON_RID = 0x7
export const SECURITY_PROXY_RID = 0x8
export const SECURITY_ENTERPRISE_CONTROLLERS_RID = 0x9
export const SECURITY_SERVER_LOGON_RID = SECURITY_ENTERPRISE_CONTROLLERS_RID
export const SECURITY_AUTHENTICATED_USER_RID = 0xb
export const SECURITY_RESTRICTED_CODE_RID = 0xc
export const SECURITY_NT_NON_UNIQUE_RID = 0x15

// Predefined domain-relative RIDs for local groups.
// See https://msdn.microsoft.com/en-us/library/windows/desktop/aa379649(v=vs.85).aspx
export const DOMAIN_ALIAS_RID_ADMINS = 0x220
export const DOMAIN_ALIAS_RID_USERS = 0x221
export const DOMAIN_ALIAS_RID_GUESTS = 0x222
export const DOMAIN_ALIAS_RID_POWER_USERS = 0x223
export const DOMAIN_ALIAS_RID_ACCOUNT_OPS = 0x224
export const DOMAIN_ALIAS_RID_SYSTEM_OPS = 0x225
export const DOMAIN_ALIAS_RID_PRINT_OPS = 0x226
export const DOMAIN_ALIAS_RID_BACKUP_OPS = 0x227
export const DOMAIN_ALIAS_RID_REPLICATOR = 0x228
export const DOMAIN_ALIAS_RID_RAS_SERVERS = 0x229
export const DOMAIN_ALIAS_RID_PREW2_KCOMPACCESS = 0x22a
export const DOMAIN_ALIAS_RID_REMOTE_DESKTOP_USERS = 0x22b
export const DOMAIN_ALIAS_RID_NETWORK_CONFIGURATION_OPS = 0x22c
export const DOMAIN_ALIAS_RID_INCOMING_FOREST_TRUST_BUILDERS = 0x22d
export const DOMAIN_ALIAS_RID_MONITORING_USERS = 0x22e
export const DOMAIN_ALIAS_RID_LOGGING_USERS = 0x22f
export const DOMAIN_ALIAS_RID_AUTHORIZATIONACCESS = 0x230
export const DOMAIN_ALIAS_RID_TS_LICENSE_SERVERS = 0x231
export const DOMAIN_ALIAS_RID_DCOM_USERS = 0x232
export const DOMAIN_ALIAS_RID_IUSERS = 0x238
export const DOMAIN_ALIAS_RID_CRYPTO_OPERATORS = 0x239
export const DOMAIN_ALIAS_RID_CACHEABLE_PRINCIPALS_GROUP = 0x23b
export const DOMAIN_ALIAS_RID_NON_CACHEABLE_PRINCIPALS_GROUP = 0x23c
export const DOMAIN_ALIAS_RID_EVENT_LOG_READERS_GROUP = 0x23d
export const DOMAIN_ALIAS_RID_CERTSVC_DCOM_ACCESS_GROUP = 0x23e

// The security identifier (SID) structure is a variable-length
// structure used to uniquely identify users or groups.
export struct SID {
}

// StringToSid converts a string-format security identifier
// SID into a valid, functional SID.
export function string_to_sid(s: string) -> (&SID, Error) {
    let sid: &SID = nil
    let (p, mutable e) = utf16_ptr_from_string(s)
    if e != nil {
        return (nil, e)
    }
    e = convert_string_sid_to_sid(p, &sid)
    if e != nil {
        return (nil, e)
    }
    defer local_free(((sid as unsafe::Pointer) as (Handle)))
    return sid.copy()
}

// LookupSID retrieves a security identifier SID for the account
// and the name of the domain on which the account was found.
// System specify target computer to search.
export function lookup_sid(system: string, account: string) -> (&SID, string, uint32, Error) {
    let mutable sid: &SID = nil
    _ = sid
    let mutable acc_type: uint32 = 0
    _ = acc_type
    if account.length() == 0 {
        return (nil, "", 0, syscall::EINVAL)
    }
    let (acc, mutable e) = utf16_ptr_from_string(account)
    if e != nil {
        return (nil, "", 0, e)
    }
    let mutable sys: &uint16 = nil
    if system.length() > 0 {
        (sys, e) = utf16_ptr_from_string(system)
        if e != nil {
            return (nil, "", 0, e)
        }
    }
    let n = (50 as uint32)
    let dn = (50 as uint32)
    loop {
        let b = ([byte])::with_length(n)
        let db = ([uint16])::with_length(dn)
        sid = (((&b[0]) as unsafe::Pointer) as (&SID))
        e = lookup_account_name(sys, acc, sid, &n, &db[0], &dn, &acc_type)
        if e == nil {
            return (sid, utf16_to_string(db), acc_type, nil)
        }
        if e != ERROR_INSUFFICIENT_BUFFER {
            return (nil, "", 0, e)
        }
        if n <= (b.length() as uint32) {
            return (nil, "", 0, e)
        }
    }
}

// String converts SID to a string format suitable for display, storage, or transmission.
export function (sid: &SID).string() -> string {
    let s: &uint16 = nil
    let e = convert_sid_to_string_sid(sid, &s)
    if e != nil {
        return ""
    }
    defer local_free(((s as unsafe::Pointer) as (Handle)))
    return utf16_to_string(((s as unsafe::Pointer) as (&[uint16; 256]))[..])
}

// Len returns the length, in bytes, of a valid security identifier SID.
export function (sid: &SID).len() -> integer {
    return (get_length_sid(sid) as integer)
}

// Copy creates a duplicate of security identifier SID.
export function (sid: &SID).copy() -> (&SID, Error) {
    let b = ([byte])::with_length(sid.len())
    let sid2 = (((&b[0]) as unsafe::Pointer) as (&SID))
    let e = copy_sid((b.length() as uint32), sid2, sid)
    if e != nil {
        return (nil, e)
    }
    return (sid2, nil)
}

// IdentifierAuthority returns the identifier authority of the SID.
export function (sid: &SID).identifier_authority() -> SidIdentifierAuthority {
    return *get_sid_identifier_authority(sid)
}

// SubAuthorityCount returns the number of sub-authorities in the SID.
export function (sid: &SID).sub_authority_count() -> uint8 {
    return *get_sid_sub_authority_count(sid)
}

// SubAuthority returns the sub-authority of the SID as specified by
// the index, which must be less than sid.SubAuthorityCount().
export function (sid: &SID).sub_authority(idx: uint32) -> uint32 {
    if idx >= (sid.sub_authority_count() as uint32) {
        panic("sub-authority index out of range")
    }
    return *get_sid_sub_authority(sid, idx)
}

// IsValid returns whether the SID has a valid revision and length.
export function (sid: &SID).is_valid() -> boolean {
    return is_valid_sid(sid)
}

// Equals compares two SIDs for equality.
export function (sid: &SID).equals(sid2: &SID) -> boolean {
    return equal_sid(sid, sid2)
}

// IsWellKnown determines whether the SID matches the well-known sidType.
export function (sid: &SID).is_well_known(sid_type: WELL_KNOWN_SID_TYPE) -> boolean {
    return is_well_known_sid(sid, sid_type)
}

// LookupAccount retrieves the name of the account for this SID
// and the name of the first domain on which this SID is found.
// System specify target computer to search for.
export function (sid: &SID).lookup_account(system: string) -> (string, string, uint32, Error) {
    let mutable acc_type: uint32 = 0
    _ = acc_type
    let mutable err: Error = nil
    _ = err
    let mutable sys: &uint16 = nil
    if system.length() > 0 {
        (sys, err) = utf16_ptr_from_string(system)
        if err != nil {
            return ("", "", 0, err)
        }
    }
    let n = (50 as uint32)
    let dn = (50 as uint32)
    loop {
        let b = ([uint16])::with_length(n)
        let db = ([uint16])::with_length(dn)
        let e = lookup_account_sid(sys, sid, &b[0], &n, &db[0], &dn, &acc_type)
        if e == nil {
            return (utf16_to_string(b), utf16_to_string(db), acc_type, nil)
        }
        if e != ERROR_INSUFFICIENT_BUFFER {
            return ("", "", 0, e)
        }
        if n <= (b.length() as uint32) {
            return ("", "", 0, e)
        }
    }
}

// Various types of pre-specified SIDs that can be synthesized and compared at runtime.
export type WELL_KNOWN_SID_TYPE = uint32

export const WIN_NULL_SID = 0
export const WIN_WORLD_SID = 1
export const WIN_LOCAL_SID = 2
export const WIN_CREATOR_OWNER_SID = 3
export const WIN_CREATOR_GROUP_SID = 4
export const WIN_CREATOR_OWNER_SERVER_SID = 5
export const WIN_CREATOR_GROUP_SERVER_SID = 6
export const WIN_NT_AUTHORITY_SID = 7
export const WIN_DIALUP_SID = 8
export const WIN_NETWORK_SID = 9
export const WIN_BATCH_SID = 10
export const WIN_INTERACTIVE_SID = 11
export const WIN_SERVICE_SID = 12
export const WIN_ANONYMOUS_SID = 13
export const WIN_PROXY_SID = 14
export const WIN_ENTERPRISE_CONTROLLERS_SID = 15
export const WIN_SELF_SID = 16
export const WIN_AUTHENTICATED_USER_SID = 17
export const WIN_RESTRICTED_CODE_SID = 18
export const WIN_TERMINAL_SERVER_SID = 19
export const WIN_REMOTE_LOGON_ID_SID = 20
export const WIN_LOGON_IDS_SID = 21
export const WIN_LOCAL_SYSTEM_SID = 22
export const WIN_LOCAL_SERVICE_SID = 23
export const WIN_NETWORK_SERVICE_SID = 24
export const WIN_BUILTIN_DOMAIN_SID = 25
export const WIN_BUILTIN_ADMINISTRATORS_SID = 26
export const WIN_BUILTIN_USERS_SID = 27
export const WIN_BUILTIN_GUESTS_SID = 28
export const WIN_BUILTIN_POWER_USERS_SID = 29
export const WIN_BUILTIN_ACCOUNT_OPERATORS_SID = 30
export const WIN_BUILTIN_SYSTEM_OPERATORS_SID = 31
export const WIN_BUILTIN_PRINT_OPERATORS_SID = 32
export const WIN_BUILTIN_BACKUP_OPERATORS_SID = 33
export const WIN_BUILTIN_REPLICATOR_SID = 34
export const WIN_BUILTIN_PRE_WINDOWS2000_COMPATIBLE_ACCESS_SID = 35
export const WIN_BUILTIN_REMOTE_DESKTOP_USERS_SID = 36
export const WIN_BUILTIN_NETWORK_CONFIGURATION_OPERATORS_SID = 37
export const WIN_ACCOUNT_ADMINISTRATOR_SID = 38
export const WIN_ACCOUNT_GUEST_SID = 39
export const WIN_ACCOUNT_KRBTGT_SID = 40
export const WIN_ACCOUNT_DOMAIN_ADMINS_SID = 41
export const WIN_ACCOUNT_DOMAIN_USERS_SID = 42
export const WIN_ACCOUNT_DOMAIN_GUESTS_SID = 43
export const WIN_ACCOUNT_COMPUTERS_SID = 44
export const WIN_ACCOUNT_CONTROLLERS_SID = 45
export const WIN_ACCOUNT_CERT_ADMINS_SID = 46
export const WIN_ACCOUNT_SCHEMA_ADMINS_SID = 47
export const WIN_ACCOUNT_ENTERPRISE_ADMINS_SID = 48
export const WIN_ACCOUNT_POLICY_ADMINS_SID = 49
export const WIN_ACCOUNT_RAS_AND_IAS_SERVERS_SID = 50
export const WIN_NTLM_AUTHENTICATION_SID = 51
export const WIN_DIGEST_AUTHENTICATION_SID = 52
export const WIN_S_CHANNEL_AUTHENTICATION_SID = 53
export const WIN_THIS_ORGANIZATION_SID = 54
export const WIN_OTHER_ORGANIZATION_SID = 55
export const WIN_BUILTIN_INCOMING_FOREST_TRUST_BUILDERS_SID = 56
export const WIN_BUILTIN_PERF_MONITORING_USERS_SID = 57
export const WIN_BUILTIN_PERF_LOGGING_USERS_SID = 58
export const WIN_BUILTIN_AUTHORIZATION_ACCESS_SID = 59
export const WIN_BUILTIN_TERMINAL_SERVER_LICENSE_SERVERS_SID = 60
export const WIN_BUILTIN_DCOM_USERS_SID = 61
export const WIN_BUILTIN_I_USERS_SID = 62
export const WIN_I_USER_SID = 63
export const WIN_BUILTIN_CRYPTO_OPERATORS_SID = 64
export const WIN_UNTRUSTED_LABEL_SID = 65
export const WIN_LOW_LABEL_SID = 66
export const WIN_MEDIUM_LABEL_SID = 67
export const WIN_HIGH_LABEL_SID = 68
export const WIN_SYSTEM_LABEL_SID = 69
export const WIN_WRITE_RESTRICTED_CODE_SID = 70
export const WIN_CREATOR_OWNER_RIGHTS_SID = 71
export const WIN_CACHEABLE_PRINCIPALS_GROUP_SID = 72
export const WIN_NON_CACHEABLE_PRINCIPALS_GROUP_SID = 73
export const WIN_ENTERPRISE_READONLY_CONTROLLERS_SID = 74
export const WIN_ACCOUNT_READONLY_CONTROLLERS_SID = 75
export const WIN_BUILTIN_EVENT_LOG_READERS_GROUP = 76
export const WIN_NEW_ENTERPRISE_READONLY_CONTROLLERS_SID = 77
export const WIN_BUILTIN_CERT_SVC_D_COM_ACCESS_GROUP = 78
export const WIN_MEDIUM_PLUS_LABEL_SID = 79
export const WIN_LOCAL_LOGON_SID = 80
export const WIN_CONSOLE_LOGON_SID = 81
export const WIN_THIS_ORGANIZATION_CERTIFICATE_SID = 82
export const WIN_APPLICATION_PACKAGE_AUTHORITY_SID = 83
export const WIN_BUILTIN_ANY_PACKAGE_SID = 84
export const WIN_CAPABILITY_INTERNET_CLIENT_SID = 85
export const WIN_CAPABILITY_INTERNET_CLIENT_SERVER_SID = 86
export const WIN_CAPABILITY_PRIVATE_NETWORK_CLIENT_SERVER_SID = 87
export const WIN_CAPABILITY_PICTURES_LIBRARY_SID = 88
export const WIN_CAPABILITY_VIDEOS_LIBRARY_SID = 89
export const WIN_CAPABILITY_MUSIC_LIBRARY_SID = 90
export const WIN_CAPABILITY_DOCUMENTS_LIBRARY_SID = 91
export const WIN_CAPABILITY_SHARED_USER_CERTIFICATES_SID = 92
export const WIN_CAPABILITY_ENTERPRISE_AUTHENTICATION_SID = 93
export const WIN_CAPABILITY_REMOVABLE_STORAGE_SID = 94
export const WIN_BUILTIN_RDS_REMOTE_ACCESS_SERVERS_SID = 95
export const WIN_BUILTIN_RDS_ENDPOINT_SERVERS_SID = 96
export const WIN_BUILTIN_RDS_MANAGEMENT_SERVERS_SID = 97
export const WIN_USER_MODE_DRIVERS_SID = 98
export const WIN_BUILTIN_HYPER_V_ADMINS_SID = 99
export const WIN_ACCOUNT_CLONEABLE_CONTROLLERS_SID = 100
export const WIN_BUILTIN_ACCESS_CONTROL_ASSISTANCE_OPERATORS_SID = 101
export const WIN_BUILTIN_REMOTE_MANAGEMENT_USERS_SID = 102
export const WIN_AUTHENTICATION_AUTHORITY_ASSERTED_SID = 103
export const WIN_AUTHENTICATION_SERVICE_ASSERTED_SID = 104
export const WIN_LOCAL_ACCOUNT_SID = 105
export const WIN_LOCAL_ACCOUNT_AND_ADMINISTRATOR_SID = 106
export const WIN_ACCOUNT_PROTECTED_USERS_SID = 107
export const WIN_CAPABILITY_APPOINTMENTS_SID = 108
export const WIN_CAPABILITY_CONTACTS_SID = 109
export const WIN_ACCOUNT_DEFAULT_SYSTEM_MANAGED_SID = 110
export const WIN_BUILTIN_DEFAULT_SYSTEM_MANAGED_GROUP_SID = 111
export const WIN_BUILTIN_STORAGE_REPLICA_ADMINS_SID = 112
export const WIN_ACCOUNT_KEY_ADMINS_SID = 113
export const WIN_ACCOUNT_ENTERPRISE_KEY_ADMINS_SID = 114
export const WIN_AUTHENTICATION_KEY_TRUST_SID = 115
export const WIN_AUTHENTICATION_KEY_PROPERTY_MFA_SID = 116
export const WIN_AUTHENTICATION_KEY_PROPERTY_ATTESTATION_SID = 117
export const WIN_AUTHENTICATION_FRESH_KEY_AUTH_SID = 118
export const WIN_BUILTIN_DEVICE_OWNERS_SID = 119

// Creates a SID for a well-known predefined alias, generally using the constants of the form
// Win*Sid, for the local machine.
export function create_well_known_sid(sid_type: WELL_KNOWN_SID_TYPE) -> (&SID, Error) {
    return create_well_known_domain_sid(sid_type, nil)
}

// Creates a SID for a well-known predefined alias, generally using the constants of the form
// Win*Sid, for the domain specified by the domainSid parameter.
export function create_well_known_domain_sid(sid_type: WELL_KNOWN_SID_TYPE, domain_sid: &SID) -> (&SID, Error) {
    let n = (50 as uint32)
    loop {
        let b = ([byte])::with_length(n)
        let sid = (((&b[0]) as unsafe::Pointer) as (&SID))
        let err = create_well_known_sid_1(sid_type, domain_sid, sid, &n)
        if err == nil {
            return (sid, nil)
        }
        if err != ERROR_INSUFFICIENT_BUFFER {
            return (nil, err)
        }
        if n <= (b.length() as uint32) {
            return (nil, err)
        }
    }
}

// do not reorder
export const TOKEN_ASSIGN_PRIMARY = 1 << 0
export const TOKEN_DUPLICATE = 1 << 1
export const TOKEN_IMPERSONATE = 1 << 2
export const TOKEN_QUERY = 1 << 3
export const TOKEN_QUERY_SOURCE = 1 << 4
export const TOKEN_ADJUST_PRIVILEGES = 1 << 5
export const TOKEN_ADJUST_GROUPS = 1 << 6
export const TOKEN_ADJUST_DEFAULT = 1 << 7
export const TOKEN_ADJUST_SESSIONID = 1 << 8
export const TOKEN_ALL_ACCESS = STANDARD_RIGHTS_REQUIRED | TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE | TOKEN_QUERY | TOKEN_QUERY_SOURCE | TOKEN_ADJUST_PRIVILEGES | TOKEN_ADJUST_GROUPS | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID
export const TOKEN_READ = STANDARD_RIGHTS_READ | TOKEN_QUERY
export const TOKEN_WRITE = STANDARD_RIGHTS_WRITE | TOKEN_ADJUST_PRIVILEGES | TOKEN_ADJUST_GROUPS | TOKEN_ADJUST_DEFAULT
export const TOKEN_EXECUTE = STANDARD_RIGHTS_EXECUTE

// do not reorder
export const TOKEN_USER = 1 + 0
export const TOKEN_GROUPS = 1 + 1
export const TOKEN_PRIVILEGES = 1 + 2
export const TOKEN_OWNER = 1 + 3
export const TOKEN_PRIMARY_GROUP = 1 + 4
export const TOKEN_DEFAULT_DACL = 1 + 5
export const TOKEN_SOURCE = 1 + 6
export const TOKEN_TYPE = 1 + 7
export const TOKEN_IMPERSONATION_LEVEL = 1 + 8
export const TOKEN_STATISTICS = 1 + 9
export const TOKEN_RESTRICTED_SIDS = 1 + 10
export const TOKEN_SESSION_ID = 1 + 11
export const TOKEN_GROUPS_AND_PRIVILEGES = 1 + 12
export const TOKEN_SESSION_REFERENCE = 1 + 13
export const TOKEN_SAND_BOX_INERT = 1 + 14
export const TOKEN_AUDIT_POLICY = 1 + 15
export const TOKEN_ORIGIN = 1 + 16
export const TOKEN_ELEVATION_TYPE = 1 + 17
export const TOKEN_LINKED_TOKEN = 1 + 18
export const TOKEN_ELEVATION = 1 + 19
export const TOKEN_HAS_RESTRICTIONS = 1 + 20
export const TOKEN_ACCESS_INFORMATION = 1 + 21
export const TOKEN_VIRTUALIZATION_ALLOWED = 1 + 22
export const TOKEN_VIRTUALIZATION_ENABLED = 1 + 23
export const TOKEN_INTEGRITY_LEVEL = 1 + 24
export const TOKEN_UI_ACCESS = 1 + 25
export const TOKEN_MANDATORY_POLICY = 1 + 26
export const TOKEN_LOGON_SID = 1 + 27
export const MAX_TOKEN_INFO_CLASS = 1 + 28

// Group attributes inside of Tokengroups.Groups[i].Attributes
export const SE_GROUP_MANDATORY = 0x00000001
export const SE_GROUP_ENABLED_BY_DEFAULT = 0x00000002
export const SE_GROUP_ENABLED = 0x00000004
export const SE_GROUP_OWNER = 0x00000008
export const SE_GROUP_USE_FOR_DENY_ONLY = 0x00000010
export const SE_GROUP_INTEGRITY = 0x00000020
export const SE_GROUP_INTEGRITY_ENABLED = 0x00000040
export const SE_GROUP_LOGON_ID = 0xC0000000
export const SE_GROUP_RESOURCE = 0x20000000
export const SE_GROUP_VALID_ATTRIBUTES = SE_GROUP_MANDATORY | SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_ENABLED | SE_GROUP_OWNER | SE_GROUP_USE_FOR_DENY_ONLY | SE_GROUP_LOGON_ID | SE_GROUP_RESOURCE | SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED

// Privilege attributes
export const SE_PRIVILEGE_ENABLED_BY_DEFAULT = 0x00000001
export const SE_PRIVILEGE_ENABLED = 0x00000002
export const SE_PRIVILEGE_REMOVED = 0x00000004
export const SE_PRIVILEGE_USED_FOR_ACCESS = 0x80000000
export const SE_PRIVILEGE_VALID_ATTRIBUTES = SE_PRIVILEGE_ENABLED_BY_DEFAULT | SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_REMOVED | SE_PRIVILEGE_USED_FOR_ACCESS

// Token types
export const TOKEN_PRIMARY = 1
export const TOKEN_IMPERSONATION = 2

// Impersonation levels
export const SECURITY_ANONYMOUS_1 = 0
export const SECURITY_IDENTIFICATION_1 = 1
export const SECURITY_IMPERSONATION_1 = 2
export const SECURITY_DELEGATION_1 = 3

export struct LUID {
    export low_part: uint32 `json:"LowPart" xml:"LowPart,xdefault"`,
    export high_part: int32 `json:"HighPart" xml:"HighPart,xdefault"`,
}

export struct LUIDAndAttributes {
    export luid: LUID `json:"Luid" xml:"Luid,xdefault"`,
    export attributes: uint32 `json:"Attributes" xml:"Attributes,xdefault"`,
}

export struct SIDAndAttributes {
    export sid: &SID `json:"Sid" xml:"Sid,xdefault"`,
    export attributes: uint32 `json:"Attributes" xml:"Attributes,xdefault"`,
}

export struct Tokenuser {
    export user: SIDAndAttributes `json:"User" xml:"User,xdefault"`,
}

export struct Tokenprimarygroup {
    export primary_group: &SID `json:"PrimaryGroup" xml:"PrimaryGroup,xdefault"`,
}

export struct Tokengroups {
    export group_count: uint32 `json:"GroupCount" xml:"GroupCount,xdefault"`,
    export groups: [SIDAndAttributes; 1] `json:"Groups" xml:"Groups,xdefault"`,
}

// AllGroups returns a slice that can be used to iterate over the groups in g.
export function (g: &Tokengroups).all_groups() -> [SIDAndAttributes] {
    return (((&g.groups[0]) as unsafe::Pointer) as (&[SIDAndAttributes; (1 << 28) - 1]))[..<g.group_count].with_max_capacity(g.group_count)
}

export struct Tokenprivileges {
    export privilege_count: uint32 `json:"PrivilegeCount" xml:"PrivilegeCount,xdefault"`,
    export privileges: [LUIDAndAttributes; 1] `json:"Privileges" xml:"Privileges,xdefault"`,
}

// AllPrivileges returns a slice that can be used to iterate over the privileges in p.
export function (p: &Tokenprivileges).all_privileges() -> [LUIDAndAttributes] {
    return (((&p.privileges[0]) as unsafe::Pointer) as (&[LUIDAndAttributes; (1 << 27) - 1]))[..<p.privilege_count].with_max_capacity(p.privilege_count)
}

export struct Tokenmandatorylabel {
    export label: SIDAndAttributes `json:"Label" xml:"Label,xdefault"`,
}

export function (tml: &Tokenmandatorylabel).size() -> uint32 {
    return (unsafe::sizeof(Tokenmandatorylabel {}) as uint32) + get_length_sid(tml.label.sid)
}

// An access token contains the security information for a logon session.
// The system creates an access token when a user logs on, and every
// process executed on behalf of the user has a copy of the token.
// The token identifies the user, the user's groups, and the user's
// privileges. The system uses the token to control access to securable
// objects and to control the ability of the user to perform various
// system-related operations on the local computer.
export type Token = Handle

// OpenCurrentProcessToken opens an access token associated with current
// process with TOKEN_QUERY access. It is a real token that needs to be closed.
//
// Deprecated: Explicitly call OpenProcessToken(CurrentProcess(), ...)
// with the desired access instead, or use GetCurrentProcessToken for a
// TOKEN_QUERY token.
export function open_current_process_token() -> (Token, Error) {
    let token: Token = 0
    let err = open_process_token(current_process(), TOKEN_QUERY, &token)
    return (token, err)
}

// GetCurrentProcessToken returns the access token associated with
// the current process. It is a pseudo token that does not need
// to be closed.
export function get_current_process_token() -> Token {
    return ((~((4 - 1) as uintptr)) as Token)
}

// GetCurrentThreadToken return the access token associated with
// the current thread. It is a pseudo token that does not need
// to be closed.
export function get_current_thread_token() -> Token {
    return ((~((5 - 1) as uintptr)) as Token)
}

// GetCurrentThreadEffectiveToken returns the effective access token
// associated with the current thread. It is a pseudo token that does
// not need to be closed.
export function get_current_thread_effective_token() -> Token {
    return ((~((6 - 1) as uintptr)) as Token)
}

// Close releases access to access token.
export function (t: Token).close() -> Error {
    return close_handle((t as Handle))
}

// getInfo retrieves a specified type of information about an access token.
function (t: Token).get_info(class: uint32, init_size: integer) -> (unsafe::Pointer, Error) {
    let n = (init_size as uint32)
    loop {
        let b = ([byte])::with_length(n)
        let e = get_token_information(t, class, &b[0], (b.length() as uint32), &n)
        if e == nil {
            return (((&b[0]) as unsafe::Pointer), nil)
        }
        if e != ERROR_INSUFFICIENT_BUFFER {
            return (nil, e)
        }
        if n <= (b.length() as uint32) {
            return (nil, e)
        }
    }
}

// GetTokenUser retrieves access token t user account information.
export function (t: Token).get_token_user() -> (&Tokenuser, Error) {
    let (i, e) = t.get_info(TOKEN_USER, 50)
    if e != nil {
        return (nil, e)
    }
    return ((i as (&Tokenuser)), nil)
}

// GetTokenGroups retrieves group accounts associated with access token t.
export function (t: Token).get_token_groups() -> (&Tokengroups, Error) {
    let (i, e) = t.get_info(TOKEN_GROUPS, 50)
    if e != nil {
        return (nil, e)
    }
    return ((i as (&Tokengroups)), nil)
}

// GetTokenPrimaryGroup retrieves access token t primary group information.
// A pointer to a SID structure representing a group that will become
// the primary group of any objects created by a process using this access token.
export function (t: Token).get_token_primary_group() -> (&Tokenprimarygroup, Error) {
    let (i, e) = t.get_info(TOKEN_PRIMARY_GROUP, 50)
    if e != nil {
        return (nil, e)
    }
    return ((i as (&Tokenprimarygroup)), nil)
}

// GetUserProfileDirectory retrieves path to the
// root directory of the access token t user's profile.
export function (t: Token).get_user_profile_directory() -> (string, Error) {
    let n = (100 as uint32)
    loop {
        let b = ([uint16])::with_length(n)
        let e = get_user_profile_directory(t, &b[0], &n)
        if e == nil {
            return (utf16_to_string(b), nil)
        }
        if e != ERROR_INSUFFICIENT_BUFFER {
            return ("", e)
        }
        if n <= (b.length() as uint32) {
            return ("", e)
        }
    }
}

// IsElevated returns whether the current token is elevated from a UAC perspective.
export function (token: Token).is_elevated() -> boolean {
    let is_elevated: uint32 = 0
    let out_len: uint32 = 0
    let err = get_token_information(token, TOKEN_ELEVATION, (((&is_elevated) as unsafe::Pointer) as (&byte)), (unsafe::sizeof(is_elevated) as uint32), &out_len)
    if err != nil {
        return false
    }
    return (out_len == (unsafe::sizeof(is_elevated) as uint32)) and (is_elevated != 0)
}

// GetLinkedToken returns the linked token, which may be an elevated UAC token.
export function (token: Token).get_linked_token() -> (Token, Error) {
    let linked_token: Token = 0
    let out_len: uint32 = 0
    let err = get_token_information(token, TOKEN_LINKED_TOKEN, (((&linked_token) as unsafe::Pointer) as (&byte)), (unsafe::sizeof(linked_token) as uint32), &out_len)
    if err != nil {
        return ((0 as Token), err)
    }
    return (linked_token, nil)
}

// GetSystemDirectory retrieves the path to current location of the system
// directory, which is typically, though not always, `C:\Windows\System32`.
export function get_system_directory() -> (string, Error) {
    let mutable n = (MAX_PATH as uint32)
    loop {
        let b = ([uint16])::with_length(n)
        let (l, e) = get_system_directory_1(&b[0], n)
        if e != nil {
            return ("", e)
        }
        if l <= n {
            return (utf16_to_string(b[..<l]), nil)
        }
        n = l
    }
}

// GetWindowsDirectory retrieves the path to current location of the Windows
// directory, which is typically, though not always, `C:\Windows`. This may
// be a private user directory in the case that the application is running
// under a terminal server.
export function get_windows_directory() -> (string, Error) {
    let mutable n = (MAX_PATH as uint32)
    loop {
        let b = ([uint16])::with_length(n)
        let (l, e) = get_windows_directory_1(&b[0], n)
        if e != nil {
            return ("", e)
        }
        if l <= n {
            return (utf16_to_string(b[..<l]), nil)
        }
        n = l
    }
}

// GetSystemWindowsDirectory retrieves the path to current location of the
// Windows directory, which is typically, though not always, `C:\Windows`.
export function get_system_windows_directory() -> (string, Error) {
    let mutable n = (MAX_PATH as uint32)
    loop {
        let b = ([uint16])::with_length(n)
        let (l, e) = get_system_windows_directory_1(&b[0], n)
        if e != nil {
            return ("", e)
        }
        if l <= n {
            return (utf16_to_string(b[..<l]), nil)
        }
        n = l
    }
}

// IsMember reports whether the access token t is a member of the provided SID.
export function (t: Token).is_member(sid: &SID) -> (boolean, Error) {
    let b: int32 = 0
    {
        let e = check_token_membership(t, sid, &b)
        if e != nil {
            return (false, e)
        }
    }
    return (b != 0, nil)
}

// IsRestricted reports whether the access token t is a restricted token.
export function (t: Token).is_restricted() -> (boolean, Error) {
    let mutable is_restricted: boolean = false
    _ = is_restricted
    let mutable err: Error = nil
    _ = err
    (is_restricted, err) = is_token_restricted(t)
    if not is_restricted and (err == syscall::EINVAL) {
        err = nil
    }
    return (is_restricted, err)
}

export const WTS_CONSOLE_CONNECT = 0x1
export const WTS_CONSOLE_DISCONNECT = 0x2
export const WTS_REMOTE_CONNECT = 0x3
export const WTS_REMOTE_DISCONNECT = 0x4
export const WTS_SESSION_LOGON = 0x5
export const WTS_SESSION_LOGOFF = 0x6
export const WTS_SESSION_LOCK = 0x7
export const WTS_SESSION_UNLOCK = 0x8
export const WTS_SESSION_REMOTE_CONTROL = 0x9
export const WTS_SESSION_CREATE = 0xa
export const WTS_SESSION_TERMINATE = 0xb

export const WTS_ACTIVE = 0
export const WTS_CONNECTED = 1
export const WTS_CONNECT_QUERY = 2
export const WTS_SHADOW = 3
export const WTS_DISCONNECTED = 4
export const WTS_IDLE = 5
export const WTS_LISTEN = 6
export const WTS_RESET = 7
export const WTS_DOWN = 8
export const WTS_INIT = 9

export struct WTSSESSION_NOTIFICATION {
    export size: uint32 `json:"Size" xml:"Size,xdefault"`,
    export session_id: uint32 `json:"SessionID" xml:"SessionID,xdefault"`,
}

export struct WTS_SESSION_INFO {
    export session_id: uint32 `json:"SessionID" xml:"SessionID,xdefault"`,
    export window_station_name: &uint16 `json:"WindowStationName" xml:"WindowStationName,xdefault"`,
    export state: uint32 `json:"State" xml:"State,xdefault"`,
}

export struct ACL {
    acl_revision: byte,
    sbz1: byte,
    acl_size: uint16,
    export ace_count: uint16 `json:"AceCount" xml:"AceCount,xdefault"`,
    sbz2: uint16,
}

export struct SECURITY_DESCRIPTOR {
    revision: byte,
    sbz1: byte,
    control_field: SECURITY_DESCRIPTOR_CONTROL,
    owner_field: &SID,
    group_field: &SID,
    sacl_field: &ACL,
    dacl_field: &ACL,
}

export struct SECURITY_QUALITY_OF_SERVICE {
    export length: uint32 `json:"Length" xml:"Length,xdefault"`,
    export impersonation_level: uint32 `json:"ImpersonationLevel" xml:"ImpersonationLevel,xdefault"`,
    export context_tracking_mode: byte `json:"ContextTrackingMode" xml:"ContextTrackingMode,xdefault"`,
    export effective_only: byte `json:"EffectiveOnly" xml:"EffectiveOnly,xdefault"`,
}

// Constants for the ContextTrackingMode field of SECURITY_QUALITY_OF_SERVICE.
export const SECURITY_STATIC_TRACKING = 0
export const SECURITY_DYNAMIC_TRACKING = 1

export struct SecurityAttributes {
    export length: uint32 `json:"Length" xml:"Length,xdefault"`,
    export security_descriptor: &SECURITY_DESCRIPTOR `json:"SecurityDescriptor" xml:"SecurityDescriptor,xdefault"`,
    export inherit_handle: uint32 `json:"InheritHandle" xml:"InheritHandle,xdefault"`,
}

export type SE_OBJECT_TYPE = uint32

// Constants for type SE_OBJECT_TYPE
export const SE_UNKNOWN_OBJECT_TYPE = 0
export const SE_FILE_OBJECT = 1
export const SE_SERVICE = 2
export const SE_PRINTER = 3
export const SE_REGISTRY_KEY = 4
export const SE_LMSHARE = 5
export const SE_KERNEL_OBJECT = 6
export const SE_WINDOW_OBJECT = 7
export const SE_DS_OBJECT = 8
export const SE_DS_OBJECT_ALL = 9
export const SE_PROVIDER_DEFINED_OBJECT = 10
export const SE_WMIGUID_OBJECT = 11
export const SE_REGISTRY_WOW64_32_KEY = 12
export const SE_REGISTRY_WOW64_64_KEY = 13

export type SECURITY_INFORMATION = uint32

// Constants for type SECURITY_INFORMATION
export const OWNER_SECURITY_INFORMATION = 0x00000001
export const GROUP_SECURITY_INFORMATION = 0x00000002
export const DACL_SECURITY_INFORMATION = 0x00000004
export const SACL_SECURITY_INFORMATION = 0x00000008
export const LABEL_SECURITY_INFORMATION = 0x00000010
export const ATTRIBUTE_SECURITY_INFORMATION = 0x00000020
export const SCOPE_SECURITY_INFORMATION = 0x00000040
export const BACKUP_SECURITY_INFORMATION = 0x00010000
export const PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
export const PROTECTED_SACL_SECURITY_INFORMATION = 0x40000000
export const UNPROTECTED_DACL_SECURITY_INFORMATION = 0x20000000
export const UNPROTECTED_SACL_SECURITY_INFORMATION = 0x10000000

export type SECURITY_DESCRIPTOR_CONTROL = uint16

// Constants for type SECURITY_DESCRIPTOR_CONTROL
export const SE_OWNER_DEFAULTED = 0x0001
export const SE_GROUP_DEFAULTED = 0x0002
export const SE_DACL_PRESENT = 0x0004
export const SE_DACL_DEFAULTED = 0x0008
export const SE_SACL_PRESENT = 0x0010
export const SE_SACL_DEFAULTED = 0x0020
export const SE_DACL_AUTO_INHERIT_REQ = 0x0100
export const SE_SACL_AUTO_INHERIT_REQ = 0x0200
export const SE_DACL_AUTO_INHERITED = 0x0400
export const SE_SACL_AUTO_INHERITED = 0x0800
export const SE_DACL_PROTECTED = 0x1000
export const SE_SACL_PROTECTED = 0x2000
export const SE_RM_CONTROL_VALID = 0x4000
export const SE_SELF_RELATIVE = 0x8000

export type ACCESS_MASK = uint32

// Constants for type ACCESS_MASK
export const DELETE = 0x00010000
export const READ_CONTROL = 0x00020000
export const WRITE_DAC = 0x00040000
export const WRITE_OWNER = 0x00080000
export const SYNCHRONIZE = 0x00100000
export const STANDARD_RIGHTS_REQUIRED = 0x000F0000
export const STANDARD_RIGHTS_READ = READ_CONTROL
export const STANDARD_RIGHTS_WRITE = READ_CONTROL
export const STANDARD_RIGHTS_EXECUTE = READ_CONTROL
export const STANDARD_RIGHTS_ALL = 0x001F0000
export const SPECIFIC_RIGHTS_ALL = 0x0000FFFF
export const ACCESS_SYSTEM_SECURITY = 0x01000000
export const MAXIMUM_ALLOWED = 0x02000000
export const GENERIC_READ = 0x80000000
export const GENERIC_WRITE = 0x40000000
export const GENERIC_EXECUTE = 0x20000000
export const GENERIC_ALL = 0x10000000

export type ACCESS_MODE = uint32

// Constants for type ACCESS_MODE
export const NOT_USED_ACCESS = 0
export const GRANT_ACCESS = 1
export const SET_ACCESS = 2
export const DENY_ACCESS = 3
export const REVOKE_ACCESS = 4
export const SET_AUDIT_SUCCESS = 5
export const SET_AUDIT_FAILURE = 6

// Constants for AceFlags and Inheritance fields
export const NO_INHERITANCE = 0x0
export const SUB_OBJECTS_ONLY_INHERIT = 0x1
export const SUB_CONTAINERS_ONLY_INHERIT = 0x2
export const SUB_CONTAINERS_AND_OBJECTS_INHERIT = 0x3
export const INHERIT_NO_PROPAGATE = 0x4
export const INHERIT_ONLY = 0x8
export const INHERITED_ACCESS_ENTRY = 0x10
export const INHERITED_PARENT = 0x10000000
export const INHERITED_GRANDPARENT = 0x20000000
export const OBJECT_INHERIT_ACE = 0x1
export const CONTAINER_INHERIT_ACE = 0x2
export const NO_PROPAGATE_INHERIT_ACE = 0x4
export const INHERIT_ONLY_ACE = 0x8
export const INHERITED_ACE = 0x10
export const VALID_INHERIT_FLAGS = 0x1F

export type MULTIPLE_TRUSTEE_OPERATION = uint32

// Constants for MULTIPLE_TRUSTEE_OPERATION
export const NO_MULTIPLE_TRUSTEE = 0
export const TRUSTEE_IS_IMPERSONATE = 1

export type TRUSTEE_FORM = uint32

// Constants for TRUSTEE_FORM
export const TRUSTEE_IS_SID = 0
export const TRUSTEE_IS_NAME = 1
export const TRUSTEE_BAD_FORM = 2
export const TRUSTEE_IS_OBJECTS_AND_SID = 3
export const TRUSTEE_IS_OBJECTS_AND_NAME = 4

export type TRUSTEE_TYPE = uint32

// Constants for TRUSTEE_TYPE
export const TRUSTEE_IS_UNKNOWN = 0
export const TRUSTEE_IS_USER = 1
export const TRUSTEE_IS_GROUP = 2
export const TRUSTEE_IS_DOMAIN = 3
export const TRUSTEE_IS_ALIAS = 4
export const TRUSTEE_IS_WELL_KNOWN_GROUP = 5
export const TRUSTEE_IS_DELETED = 6
export const TRUSTEE_IS_INVALID = 7
export const TRUSTEE_IS_COMPUTER = 8

// Constants for ObjectsPresent field
export const ACE_OBJECT_TYPE_PRESENT = 0x1
export const ACE_INHERITED_OBJECT_TYPE_PRESENT = 0x2

export struct EXPLICIT_ACCESS {
    export access_permissions: ACCESS_MASK `json:"AccessPermissions" xml:"AccessPermissions,xdefault"`,
    export access_mode: ACCESS_MODE `json:"AccessMode" xml:"AccessMode,xdefault"`,
    export inheritance: uint32 `json:"Inheritance" xml:"Inheritance,xdefault"`,
    export trustee: TRUSTEE `json:"Trustee" xml:"Trustee,xdefault"`,
}

// https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-ace_header
export struct ACE_HEADER {
    export ace_type: uint8 `json:"AceType" xml:"AceType,xdefault"`,
    export ace_flags: uint8 `json:"AceFlags" xml:"AceFlags,xdefault"`,
    export ace_size: uint16 `json:"AceSize" xml:"AceSize,xdefault"`,
}

// https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-access_allowed_ace
export struct ACCESS_ALLOWED_ACE {
    export header: ACE_HEADER `json:"Header" xml:"Header,xdefault"`,
    export mask: ACCESS_MASK `json:"Mask" xml:"Mask,xdefault"`,
    export sid_start: uint32 `json:"SidStart" xml:"SidStart,xdefault"`,
}

// Constants for AceType
// https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-ace_header
export const ACCESS_ALLOWED_ACE_TYPE = 0
export const ACCESS_DENIED_ACE_TYPE = 1

// This type is the union inside of TRUSTEE and must be created using one of the TrusteeValueFrom* functions.
//
// Go pointers stored in a TrusteeValue must be pinned using [runtime.Pinner]
// for the lifetime of the TrusteeValue.
export type TrusteeValue = uintptr

// TrusteeValueFromString is unsafe and should not be used.
//
// It returns a uintptr containing a reference to newly-allocated memory
// which will be freed by the garbage collector.
// There is no way for the caller to safely reference this memory.
//
// To create a [TrusteeValue] from a string, use:
//
//	p, err := windows.UTF16PtrFromString(s)
//	if err != nil {
//		// handle error
//	}
//
//	// Pin the string for as long as it is used.
//	var pinner runtime.Pinner
//	pinner.Pin(p)
//	defer pinner.Unpin()
//
//	tv := TrusteeValue(unsafe.Pointer(p))
//
// Deprecated: TrusteeValueFromString is unsafe and should not be used.
export function trustee_value_from_string(str: string) -> TrusteeValue {
    return ((string_to_utf16_ptr(str) as unsafe::Pointer) as TrusteeValue)
}

// TrusteeValueFromSID returns a [TrusteeValue] referencing sid.
//
// The caller must pin sid using a [runtime.Pinner] for the lifetime of the TrusteeValue.
export function trustee_value_from_sid(sid: &SID) -> TrusteeValue {
    return ((sid as unsafe::Pointer) as TrusteeValue)
}

// TrusteeValueFromObjectsAndSid returns a [TrusteeValue] referencing objectsAndSid.
//
// The caller must pin objectsAndSid using a [runtime.Pinner] for the lifetime of the TrusteeValue.
export function trustee_value_from_objects_and_sid(objects_and_sid: &OBJECTS_AND_SID) -> TrusteeValue {
    return ((objects_and_sid as unsafe::Pointer) as TrusteeValue)
}

// TrusteeValueFromObjectsAndName returns a [TrusteeValue] referencing objectsAndName.
//
// The caller must pin objectsAndName using a [runtime.Pinner] for the lifetime of the TrusteeValue.
export function trustee_value_from_objects_and_name(objects_and_name: &OBJECTS_AND_NAME) -> TrusteeValue {
    return ((objects_and_name as unsafe::Pointer) as TrusteeValue)
}

export struct TRUSTEE {
    export multiple_trustee: &TRUSTEE `json:"MultipleTrustee" xml:"MultipleTrustee,xdefault"`,
    export multiple_trustee_operation: MULTIPLE_TRUSTEE_OPERATION `json:"MultipleTrusteeOperation" xml:"MultipleTrusteeOperation,xdefault"`,
    export trustee_form: TRUSTEE_FORM `json:"TrusteeForm" xml:"TrusteeForm,xdefault"`,
    export trustee_type: TRUSTEE_TYPE `json:"TrusteeType" xml:"TrusteeType,xdefault"`,
    export trustee_value: TrusteeValue `json:"TrusteeValue" xml:"TrusteeValue,xdefault"`,
}

export struct OBJECTS_AND_SID {
    export objects_present: uint32 `json:"ObjectsPresent" xml:"ObjectsPresent,xdefault"`,
    export object_type_guid: GUID `json:"ObjectTypeGuid" xml:"ObjectTypeGuid,xdefault"`,
    export inherited_object_type_guid: GUID `json:"InheritedObjectTypeGuid" xml:"InheritedObjectTypeGuid,xdefault"`,
    export sid: &SID `json:"Sid" xml:"Sid,xdefault"`,
}

export struct OBJECTS_AND_NAME {
    export objects_present: uint32 `json:"ObjectsPresent" xml:"ObjectsPresent,xdefault"`,
    export object_type: SE_OBJECT_TYPE `json:"ObjectType" xml:"ObjectType,xdefault"`,
    export object_type_name: &uint16 `json:"ObjectTypeName" xml:"ObjectTypeName,xdefault"`,
    export inherited_object_type_name: &uint16 `json:"InheritedObjectTypeName" xml:"InheritedObjectTypeName,xdefault"`,
    export name: &uint16 `json:"Name" xml:"Name,xdefault"`,
}

// Control returns the security descriptor control bits.
export function (sd: &SECURITY_DESCRIPTOR).control() -> (SECURITY_DESCRIPTOR_CONTROL, uint32, Error) {
    let mutable control: SECURITY_DESCRIPTOR_CONTROL = 0
    _ = control
    let mutable revision: uint32 = 0
    _ = revision
    let mutable err: Error = nil
    _ = err
    err = get_security_descriptor_control(sd, &control, &revision)
    return (control, revision, err)
}

// SetControl sets the security descriptor control bits.
export function (sd: &SECURITY_DESCRIPTOR).set_control(control_bits_of_interest: SECURITY_DESCRIPTOR_CONTROL, control_bits_to_set: SECURITY_DESCRIPTOR_CONTROL) -> Error {
    return set_security_descriptor_control(sd, control_bits_of_interest, control_bits_to_set)
}

// RMControl returns the security descriptor resource manager control bits.
export function (sd: &SECURITY_DESCRIPTOR).rm_control() -> (uint8, Error) {
    let mutable control: uint8 = 0
    _ = control
    let mutable err: Error = nil
    _ = err
    err = get_security_descriptor_rm_control(sd, &control)
    return (control, err)
}

// SetRMControl sets the security descriptor resource manager control bits.
export function (sd: &SECURITY_DESCRIPTOR).set_rm_control(rm_control: uint8) {
    set_security_descriptor_rm_control(sd, &rm_control)
}

// DACL returns the security descriptor DACL and whether it was defaulted. The dacl return value may be nil
// if a DACL exists but is an "empty DACL", meaning fully permissive. If the DACL does not exist, err returns
// ERROR_OBJECT_NOT_FOUND.
export function (sd: &SECURITY_DESCRIPTOR).dacl() -> (&ACL, boolean, Error) {
    let mutable dacl: &ACL = nil
    _ = dacl
    let mutable defaulted: boolean = false
    _ = defaulted
    let mutable err: Error = nil
    _ = err
    let present: boolean = false
    err = get_security_descriptor_dacl(sd, &present, &dacl, &defaulted)
    if not present {
        err = ERROR_OBJECT_NOT_FOUND
    }
    return (dacl, defaulted, err)
}

// SetDACL sets the absolute security descriptor DACL.
export function (absolute_sd: &SECURITY_DESCRIPTOR).set_dacl(dacl: &ACL, present: boolean, defaulted: boolean) -> Error {
    return set_security_descriptor_dacl(absolute_sd, present, dacl, defaulted)
}

// SACL returns the security descriptor SACL and whether it was defaulted. The sacl return value may be nil
// if a SACL exists but is an "empty SACL", meaning fully permissive. If the SACL does not exist, err returns
// ERROR_OBJECT_NOT_FOUND.
export function (sd: &SECURITY_DESCRIPTOR).sacl() -> (&ACL, boolean, Error) {
    let mutable sacl: &ACL = nil
    _ = sacl
    let mutable defaulted: boolean = false
    _ = defaulted
    let mutable err: Error = nil
    _ = err
    let present: boolean = false
    err = get_security_descriptor_sacl(sd, &present, &sacl, &defaulted)
    if not present {
        err = ERROR_OBJECT_NOT_FOUND
    }
    return (sacl, defaulted, err)
}

// SetSACL sets the absolute security descriptor SACL.
export function (absolute_sd: &SECURITY_DESCRIPTOR).set_sacl(sacl: &ACL, present: boolean, defaulted: boolean) -> Error {
    return set_security_descriptor_sacl(absolute_sd, present, sacl, defaulted)
}

// Owner returns the security descriptor owner and whether it was defaulted.
export function (sd: &SECURITY_DESCRIPTOR).owner() -> (&SID, boolean, Error) {
    let mutable owner: &SID = nil
    _ = owner
    let mutable defaulted: boolean = false
    _ = defaulted
    let mutable err: Error = nil
    _ = err
    err = get_security_descriptor_owner(sd, &owner, &defaulted)
    return (owner, defaulted, err)
}

// SetOwner sets the absolute security descriptor owner.
export function (absolute_sd: &SECURITY_DESCRIPTOR).set_owner(owner: &SID, defaulted: boolean) -> Error {
    return set_security_descriptor_owner(absolute_sd, owner, defaulted)
}

// Group returns the security descriptor group and whether it was defaulted.
export function (sd: &SECURITY_DESCRIPTOR).group() -> (&SID, boolean, Error) {
    let mutable group: &SID = nil
    _ = group
    let mutable defaulted: boolean = false
    _ = defaulted
    let mutable err: Error = nil
    _ = err
    err = get_security_descriptor_group(sd, &group, &defaulted)
    return (group, defaulted, err)
}

// SetGroup sets the absolute security descriptor owner.
export function (absolute_sd: &SECURITY_DESCRIPTOR).set_group(group: &SID, defaulted: boolean) -> Error {
    return set_security_descriptor_group(absolute_sd, group, defaulted)
}

// Length returns the length of the security descriptor.
export function (sd: &SECURITY_DESCRIPTOR).length() -> uint32 {
    return get_security_descriptor_length(sd)
}

// IsValid returns whether the security descriptor is valid.
export function (sd: &SECURITY_DESCRIPTOR).is_valid() -> boolean {
    return is_valid_security_descriptor(sd)
}

// String returns the SDDL form of the security descriptor, with a function signature that can be
// used with %v formatting directives.
export function (sd: &SECURITY_DESCRIPTOR).string() -> string {
    let sddl: &uint16 = nil
    let err = convert_security_descriptor_to_string_security_descriptor(sd, 1, 0xff, &sddl, nil)
    if err != nil {
        return ""
    }
    defer local_free(((sddl as unsafe::Pointer) as Handle))
    return utf16_ptr_to_string(sddl)
}

// ToAbsolute converts a self-relative security descriptor into an absolute one.
export function (self_relative_sd: &SECURITY_DESCRIPTOR).to_absolute() -> (&SECURITY_DESCRIPTOR, Error) {
    let mutable absolute_sd: &SECURITY_DESCRIPTOR = nil
    _ = absolute_sd
    let mutable err: Error = nil
    _ = err
    let (control, _, _tmp) = self_relative_sd.control()
    err = _tmp
    if err != nil {
        return (absolute_sd, err)
    }
    if (control & SE_SELF_RELATIVE) == 0 {
        err = ERROR_INVALID_PARAMETER
        return (absolute_sd, err)
    }
    let absolute_sd_size: uint32 = 0
    let dacl_size: uint32 = 0
    let sacl_size: uint32 = 0
    let owner_size: uint32 = 0
    let group_size: uint32 = 0
    err = make_absolute_sd(self_relative_sd, nil, &absolute_sd_size, nil, &dacl_size, nil, &sacl_size, nil, &owner_size, nil, &group_size)
    when err is {
        ERROR_INSUFFICIENT_BUFFER => {
        }
        nil => {
            return (nil, ERROR_INTERNAL_ERROR)
        }
        _ => {
            return (nil, err)
        }
    }
    if absolute_sd_size > 0 {
        absolute_sd = &SECURITY_DESCRIPTOR {}
        if unsafe::sizeof(*absolute_sd) < (absolute_sd_size as uintptr) {
            panic("sizeof(SECURITY_DESCRIPTOR) too small")
        }
    }
    let mutable dacl: &ACL = nil
    let mutable sacl: &ACL = nil
    let mutable owner: &SID = nil
    let mutable group: &SID = nil
    if dacl_size > 0 {
        dacl = ((unsafe::slice_data(([byte])::with_length(dacl_size)) as unsafe::Pointer) as (&ACL))
    }
    if sacl_size > 0 {
        sacl = ((unsafe::slice_data(([byte])::with_length(sacl_size)) as unsafe::Pointer) as (&ACL))
    }
    if owner_size > 0 {
        owner = ((unsafe::slice_data(([byte])::with_length(owner_size)) as unsafe::Pointer) as (&SID))
    }
    if group_size > 0 {
        group = ((unsafe::slice_data(([byte])::with_length(group_size)) as unsafe::Pointer) as (&SID))
    }
    err = make_absolute_sd(self_relative_sd, absolute_sd, &absolute_sd_size, dacl, &dacl_size, sacl, &sacl_size, owner, &owner_size, group, &group_size)
    if err != nil {
        return (nil, err)
    }
    let (abs_control, _, _tmp_1) = absolute_sd.control()
    err = _tmp_1
    if err != nil {
        panic("absoluteSD: " + err.error())
    }
    if (abs_control & SE_SELF_RELATIVE) != 0 {
        panic("absoluteSD not in absolute format")
    }
    if absolute_sd.dacl_field != dacl {
        panic("dacl pointer mismatch")
    }
    if absolute_sd.sacl_field != sacl {
        panic("sacl pointer mismatch")
    }
    if absolute_sd.owner_field != owner {
        panic("owner pointer mismatch")
    }
    if absolute_sd.group_field != group {
        panic("group pointer mismatch")
    }
    absolute_sd.dacl_field = dacl
    absolute_sd.sacl_field = sacl
    absolute_sd.owner_field = owner
    absolute_sd.group_field = group
    return (absolute_sd, err)
}

// ToSelfRelative converts an absolute security descriptor into a self-relative one.
export function (absolute_sd: &SECURITY_DESCRIPTOR).to_self_relative() -> (&SECURITY_DESCRIPTOR, Error) {
    let mutable self_relative_sd: &SECURITY_DESCRIPTOR = nil
    _ = self_relative_sd
    let mutable err: Error = nil
    _ = err
    let (control, _, _tmp) = absolute_sd.control()
    err = _tmp
    if err != nil {
        return (self_relative_sd, err)
    }
    if (control & SE_SELF_RELATIVE) != 0 {
        err = ERROR_INVALID_PARAMETER
        return (self_relative_sd, err)
    }
    let self_relative_sd_size: uint32 = 0
    err = make_self_relative_sd(absolute_sd, nil, &self_relative_sd_size)
    when err is {
        ERROR_INSUFFICIENT_BUFFER => {
        }
        nil => {
            return (nil, ERROR_INTERNAL_ERROR)
        }
        _ => {
            return (nil, err)
        }
    }
    if self_relative_sd_size > 0 {
        self_relative_sd = (((&([byte])::with_length(self_relative_sd_size)[0]) as unsafe::Pointer) as (&SECURITY_DESCRIPTOR))
    }
    err = make_self_relative_sd(absolute_sd, self_relative_sd, &self_relative_sd_size)
    return (self_relative_sd, err)
}

function (self_relative_sd: &SECURITY_DESCRIPTOR).copy_self_relative_security_descriptor() -> &SECURITY_DESCRIPTOR {
    let mutable sd_len = (self_relative_sd.length() as integer)
    const MIN = (unsafe::sizeof(SECURITY_DESCRIPTOR {}) as integer)
    if sd_len < MIN {
        sd_len = MIN
    }
    let src = unsafe::slice(((self_relative_sd as unsafe::Pointer) as (&byte)), sd_len)
    const PSIZE = (unsafe::sizeof((0 as uintptr)) as integer)
    let alloc = ([uintptr])::with_length(((sd_len + PSIZE) - 1) / PSIZE)
    let dst = unsafe::slice((((&alloc[0]) as unsafe::Pointer) as (&byte)), sd_len)
    dst.copy_from(src)
    return (((&dst[0]) as unsafe::Pointer) as (&SECURITY_DESCRIPTOR))
}

// SecurityDescriptorFromString converts an SDDL string describing a security descriptor into a
// self-relative security descriptor object allocated on the Go heap.
export function security_descriptor_from_string(sddl: string) -> (&SECURITY_DESCRIPTOR, Error) {
    let mutable sd: &SECURITY_DESCRIPTOR = nil
    let mutable err: Error = nil
    function() {
        let win_heap_sd: &SECURITY_DESCRIPTOR = nil
        err = convert_string_security_descriptor_to_security_descriptor_1(sddl, 1, &win_heap_sd, nil)
        if err != nil {
            return
        }
        defer local_free(((win_heap_sd as unsafe::Pointer) as Handle))
        (sd, err) = (win_heap_sd.copy_self_relative_security_descriptor(), nil)
        return
    }()
    return (sd, err)
}

// GetSecurityInfo queries the security information for a given handle and returns the self-relative security
// descriptor result on the Go heap.
export function get_security_info(handle: Handle, object_type: SE_OBJECT_TYPE, security_information: SECURITY_INFORMATION) -> (&SECURITY_DESCRIPTOR, Error) {
    let mutable sd: &SECURITY_DESCRIPTOR = nil
    let mutable err: Error = nil
    function() {
        let win_heap_sd: &SECURITY_DESCRIPTOR = nil
        err = get_security_info_1(handle, object_type, security_information, nil, nil, nil, nil, &win_heap_sd)
        if err != nil {
            return
        }
        defer local_free(((win_heap_sd as unsafe::Pointer) as Handle))
        (sd, err) = (win_heap_sd.copy_self_relative_security_descriptor(), nil)
        return
    }()
    return (sd, err)
}

// GetNamedSecurityInfo queries the security information for a given named object and returns the self-relative security
// descriptor result on the Go heap. The security descriptor might be nil, even when err is nil, if the object exists
// but has no security descriptor.
export function get_named_security_info(object_name: string, object_type: SE_OBJECT_TYPE, security_information: SECURITY_INFORMATION) -> (&SECURITY_DESCRIPTOR, Error) {
    let mutable sd: &SECURITY_DESCRIPTOR = nil
    let mutable err: Error = nil
    function() {
        let win_heap_sd: &SECURITY_DESCRIPTOR = nil
        err = get_named_security_info_2(object_name, object_type, security_information, nil, nil, nil, nil, &win_heap_sd)
        if err != nil {
            return
        }
        if win_heap_sd == nil {
            (sd, err) = (nil, nil)
            return
        }
        defer local_free(((win_heap_sd as unsafe::Pointer) as Handle))
        (sd, err) = (win_heap_sd.copy_self_relative_security_descriptor(), nil)
        return
    }()
    return (sd, err)
}

// BuildSecurityDescriptor makes a new security descriptor using the input trustees, explicit access lists, and
// prior security descriptor to be merged, any of which can be nil, returning the self-relative security descriptor
// result on the Go heap.
export function build_security_descriptor(owner: &TRUSTEE, group: &TRUSTEE, access_entries: [EXPLICIT_ACCESS], audit_entries: [EXPLICIT_ACCESS], merged_security_descriptor: &SECURITY_DESCRIPTOR) -> (&SECURITY_DESCRIPTOR, Error) {
    let mutable sd: &SECURITY_DESCRIPTOR = nil
    let mutable err: Error = nil
    function() {
        let win_heap_sd: &SECURITY_DESCRIPTOR = nil
        let win_heap_sd_size: uint32 = 0
        let mutable first_access_entry: &EXPLICIT_ACCESS = nil
        if access_entries.length() > 0 {
            first_access_entry = &access_entries[0]
        }
        let mutable first_audit_entry: &EXPLICIT_ACCESS = nil
        if audit_entries.length() > 0 {
            first_audit_entry = &audit_entries[0]
        }
        err = build_security_descriptor_1(owner, group, (access_entries.length() as uint32), first_access_entry, (audit_entries.length() as uint32), first_audit_entry, merged_security_descriptor, &win_heap_sd_size, &win_heap_sd)
        if err != nil {
            return
        }
        defer local_free(((win_heap_sd as unsafe::Pointer) as Handle))
        (sd, err) = (win_heap_sd.copy_self_relative_security_descriptor(), nil)
        return
    }()
    return (sd, err)
}

// NewSecurityDescriptor creates and initializes a new absolute security descriptor.
export function new_security_descriptor() -> (&SECURITY_DESCRIPTOR, Error) {
    let mutable absolute_sd: &SECURITY_DESCRIPTOR = nil
    _ = absolute_sd
    let mutable err: Error = nil
    _ = err
    absolute_sd = &SECURITY_DESCRIPTOR {}
    err = initialize_security_descriptor(absolute_sd, 1)
    return (absolute_sd, err)
}

// ACLFromEntries returns a new ACL on the Go heap containing a list of explicit entries as well as those of another ACL.
// Both explicitEntries and mergedACL are optional and can be nil.
export function acl_from_entries(explicit_entries: [EXPLICIT_ACCESS], merged_acl: &ACL) -> (&ACL, Error) {
    let mutable acl: &ACL = nil
    let mutable err: Error = nil
    function() {
        let mutable first_explicit_entry: &EXPLICIT_ACCESS = nil
        if explicit_entries.length() > 0 {
            first_explicit_entry = &explicit_entries[0]
        }
        let win_heap_acl: &ACL = nil
        err = set_entries_in_acl((explicit_entries.length() as uint32), first_explicit_entry, merged_acl, &win_heap_acl)
        if err != nil {
            return
        }
        defer local_free(((win_heap_acl as unsafe::Pointer) as Handle))
        let acl_bytes = ([byte])::with_length(win_heap_acl.acl_size)
        acl_bytes.copy_from(((win_heap_acl as unsafe::Pointer) as (&[byte; (1 << 31) - 1]))[..<acl_bytes.length()].with_max_capacity(acl_bytes.length()))
        (acl, err) = ((((&acl_bytes[0]) as unsafe::Pointer) as (&ACL)), nil)
        return
    }()
    return (acl, err)
}
