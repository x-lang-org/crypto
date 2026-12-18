// Copyright 2021 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module unix

import unsafe

// IoctlRetInt performs an ioctl operation specified by req on a device
// associated with opened file descriptor fd, and returns a non-negative
// integer that is returned by the ioctl syscall.
export function ioctl_ret_int(fd: integer, req: uint) -> (integer, Error) {
    let (ret, _, err) = syscall(SYS_IOCTL, (fd as uintptr), (req as uintptr), 0)
    if err != 0 {
        return (0, err)
    }
    return ((ret as integer), nil)
}

export function ioctl_get_uint32(fd: integer, req: uint) -> (uint32, Error) {
    let value: uint32 = 0
    let err = ioctl_ptr(fd, req, ((&value) as unsafe::Pointer))
    return (value, err)
}

export function ioctl_get_uint64(fd: integer, req: uint) -> (uint64, Error) {
    let value: uint64 = 0
    let err = ioctl_ptr(fd, req, ((&value) as unsafe::Pointer))
    return (value, err)
}

export function ioctl_get_rtc_time(fd: integer) -> (&RTCTime, Error) {
    let value: RTCTime = RTCTime {}
    let err = ioctl_ptr(fd, RTC_RD_TIME, ((&value) as unsafe::Pointer))
    return (&value, err)
}

export function ioctl_set_rtc_time(fd: integer, value: &RTCTime) -> Error {
    return ioctl_ptr(fd, RTC_SET_TIME, (value as unsafe::Pointer))
}

export function ioctl_get_rtc_wk_alrm(fd: integer) -> (&RTCWkAlrm, Error) {
    let value: RTCWkAlrm = RTCWkAlrm {}
    let err = ioctl_ptr(fd, RTC_WKALM_RD, ((&value) as unsafe::Pointer))
    return (&value, err)
}

export function ioctl_set_rtc_wk_alrm(fd: integer, value: &RTCWkAlrm) -> Error {
    return ioctl_ptr(fd, RTC_WKALM_SET, (value as unsafe::Pointer))
}

// IoctlGetEthtoolDrvinfo fetches ethtool driver information for the network
// device specified by ifname.
export function ioctl_get_ethtool_drvinfo(fd: integer, ifname: string) -> (&EthtoolDrvinfo, Error) {
    let (ifr, mutable err) = new_ifreq(ifname)
    if err != nil {
        return (nil, err)
    }
    let value = EthtoolDrvinfo { cmd: ETHTOOL_GDRVINFO }
    let ifrd = ifr.with_data(((&value) as unsafe::Pointer))
    err = ioctl_ifreq_data(fd, SIOCETHTOOL, &ifrd)
    return (&value, err)
}

// IoctlGetEthtoolTsInfo fetches ethtool timestamping and PHC
// association for the network device specified by ifname.
export function ioctl_get_ethtool_ts_info(fd: integer, ifname: string) -> (&EthtoolTsInfo, Error) {
    let (ifr, mutable err) = new_ifreq(ifname)
    if err != nil {
        return (nil, err)
    }
    let value = EthtoolTsInfo { cmd: ETHTOOL_GET_TS_INFO }
    let ifrd = ifr.with_data(((&value) as unsafe::Pointer))
    err = ioctl_ifreq_data(fd, SIOCETHTOOL, &ifrd)
    return (&value, err)
}

// IoctlGetHwTstamp retrieves the hardware timestamping configuration
// for the network device specified by ifname.
export function ioctl_get_hw_tstamp(fd: integer, ifname: string) -> (&HwTstampConfig, Error) {
    let (ifr, mutable err) = new_ifreq(ifname)
    if err != nil {
        return (nil, err)
    }
    let value = HwTstampConfig {}
    let ifrd = ifr.with_data(((&value) as unsafe::Pointer))
    err = ioctl_ifreq_data(fd, SIOCGHWTSTAMP, &ifrd)
    return (&value, err)
}

// IoctlSetHwTstamp updates the hardware timestamping configuration for
// the network device specified by ifname.
export function ioctl_set_hw_tstamp(fd: integer, ifname: string, cfg: &HwTstampConfig) -> Error {
    let (ifr, err) = new_ifreq(ifname)
    if err != nil {
        return err
    }
    let ifrd = ifr.with_data((cfg as unsafe::Pointer))
    return ioctl_ifreq_data(fd, SIOCSHWTSTAMP, &ifrd)
}

// FdToClockID derives the clock ID from the file descriptor number
// - see clock_gettime(3), FD_TO_CLOCKID macros. The resulting ID is
// suitable for system calls like ClockGettime.
export function fd_to_clock_id(fd: integer) -> int32 {
    return (((((~fd) as integer) << 3) | 3) as int32)
}

// IoctlPtpClockGetcaps returns the description of a given PTP device.
export function ioctl_ptp_clock_getcaps(fd: integer) -> (&PtpClockCaps, Error) {
    let value: PtpClockCaps = PtpClockCaps {}
    let err = ioctl_ptr(fd, PTP_CLOCK_GETCAPS2, ((&value) as unsafe::Pointer))
    return (&value, err)
}

// IoctlPtpSysOffsetPrecise returns a description of the clock
// offset compared to the system clock.
export function ioctl_ptp_sys_offset_precise(fd: integer) -> (&PtpSysOffsetPrecise, Error) {
    let value: PtpSysOffsetPrecise = PtpSysOffsetPrecise {}
    let err = ioctl_ptr(fd, PTP_SYS_OFFSET_PRECISE2, ((&value) as unsafe::Pointer))
    return (&value, err)
}

// IoctlPtpSysOffsetExtended returns an extended description of the
// clock offset compared to the system clock. The samples parameter
// specifies the desired number of measurements.
export function ioctl_ptp_sys_offset_extended(fd: integer, samples: uint) -> (&PtpSysOffsetExtended, Error) {
    let value = PtpSysOffsetExtended { samples: (samples as uint32) }
    let err = ioctl_ptr(fd, PTP_SYS_OFFSET_EXTENDED2, ((&value) as unsafe::Pointer))
    return (&value, err)
}

// IoctlPtpPinGetfunc returns the configuration of the specified
// I/O pin on given PTP device.
export function ioctl_ptp_pin_getfunc(fd: integer, index: uint) -> (&PtpPinDesc, Error) {
    let value = PtpPinDesc { index: (index as uint32) }
    let err = ioctl_ptr(fd, PTP_PIN_GETFUNC2, ((&value) as unsafe::Pointer))
    return (&value, err)
}

// IoctlPtpPinSetfunc updates configuration of the specified PTP
// I/O pin.
export function ioctl_ptp_pin_setfunc(fd: integer, pd: &PtpPinDesc) -> Error {
    return ioctl_ptr(fd, PTP_PIN_SETFUNC2, (pd as unsafe::Pointer))
}

// IoctlPtpPeroutRequest configures the periodic output mode of the
// PTP I/O pins.
export function ioctl_ptp_perout_request(fd: integer, r: &PtpPeroutRequest) -> Error {
    return ioctl_ptr(fd, PTP_PEROUT_REQUEST2, (r as unsafe::Pointer))
}

// IoctlPtpExttsRequest configures the external timestamping mode
// of the PTP I/O pins.
export function ioctl_ptp_extts_request(fd: integer, r: &PtpExttsRequest) -> Error {
    return ioctl_ptr(fd, PTP_EXTTS_REQUEST2, (r as unsafe::Pointer))
}

// IoctlGetWatchdogInfo fetches information about a watchdog device from the
// Linux watchdog API. For more information, see:
// https://www.kernel.org/doc/html/latest/watchdog/watchdog-api.html.
export function ioctl_get_watchdog_info(fd: integer) -> (&WatchdogInfo, Error) {
    let value: WatchdogInfo = WatchdogInfo {}
    let err = ioctl_ptr(fd, WDIOC_GETSUPPORT, ((&value) as unsafe::Pointer))
    return (&value, err)
}

// IoctlWatchdogKeepalive issues a keepalive ioctl to a watchdog device. For
// more information, see:
// https://www.kernel.org/doc/html/latest/watchdog/watchdog-api.html.
export function ioctl_watchdog_keepalive(fd: integer) -> Error {
    return ioctl(fd, WDIOC_KEEPALIVE, 0)
}

// IoctlFileCloneRange performs an FICLONERANGE ioctl operation to clone the
// range of data conveyed in value to the file associated with the file
// descriptor destFd. See the ioctl_ficlonerange(2) man page for details.
export function ioctl_file_clone_range(dest_fd: integer, value: &FileCloneRange) -> Error {
    return ioctl_ptr(dest_fd, FICLONERANGE, (value as unsafe::Pointer))
}

// IoctlFileClone performs an FICLONE ioctl operation to clone the entire file
// associated with the file description srcFd to the file associated with the
// file descriptor destFd. See the ioctl_ficlone(2) man page for details.
export function ioctl_file_clone(dest_fd: integer, src_fd: integer) -> Error {
    return ioctl(dest_fd, FICLONE, (src_fd as uintptr))
}

export struct FileDedupeRange {
    export src_offset: uint64 `json:"Src_offset" xml:"Src_offset,xdefault"`,
    export src_length: uint64 `json:"Src_length" xml:"Src_length,xdefault"`,
    export reserved1: uint16 `json:"Reserved1" xml:"Reserved1,xdefault"`,
    export reserved2: uint32 `json:"Reserved2" xml:"Reserved2,xdefault"`,
    export info: [FileDedupeRangeInfo] `json:"Info" xml:"Info,xdefault"`,
}

export struct FileDedupeRangeInfo {
    export dest_fd: int64 `json:"Dest_fd" xml:"Dest_fd,xdefault"`,
    export dest_offset: uint64 `json:"Dest_offset" xml:"Dest_offset,xdefault"`,
    export bytes_deduped: uint64 `json:"Bytes_deduped" xml:"Bytes_deduped,xdefault"`,
    export status: int32 `json:"Status" xml:"Status,xdefault"`,
    export reserved: uint32 `json:"Reserved" xml:"Reserved,xdefault"`,
}

// IoctlFileDedupeRange performs an FIDEDUPERANGE ioctl operation to share the
// range of data conveyed in value from the file associated with the file
// descriptor srcFd to the value.Info destinations. See the
// ioctl_fideduperange(2) man page for details.
export function ioctl_file_dedupe_range(src_fd: integer, mutable value: &FileDedupeRange) -> Error {
    let buf = ([byte])::with_length(SIZEOF_RAW_FILE_DEDUPE_RANGE + (value.info.length() * SIZEOF_RAW_FILE_DEDUPE_RANGE_INFO))
    let mutable rawrange = (((&buf[0]) as unsafe::Pointer) as (&RawFileDedupeRange))
    rawrange.src_offset = value.src_offset
    rawrange.src_length = value.src_length
    rawrange.dest_count = (value.info.length() as uint16)
    rawrange.reserved1 = value.reserved1
    rawrange.reserved2 = value.reserved2
    for i in 0..<value.info.length() {
        let mutable rawinfo = ((((((&buf[0]) as unsafe::Pointer) as uintptr) + (SIZEOF_RAW_FILE_DEDUPE_RANGE as uintptr) + ((i * SIZEOF_RAW_FILE_DEDUPE_RANGE_INFO) as uintptr)) as unsafe::Pointer) as (&RawFileDedupeRangeInfo))
        rawinfo.dest_fd = value.info[i].dest_fd
        rawinfo.dest_offset = value.info[i].dest_offset
        rawinfo.bytes_deduped = value.info[i].bytes_deduped
        rawinfo.status = value.info[i].status
        rawinfo.reserved = value.info[i].reserved
    }
    let err = ioctl_ptr(src_fd, FIDEDUPERANGE, ((&buf[0]) as unsafe::Pointer))
    for i_1 in 0..<value.info.length() {
        let mutable rawinfo_1 = ((((((&buf[0]) as unsafe::Pointer) as uintptr) + (SIZEOF_RAW_FILE_DEDUPE_RANGE as uintptr) + ((i_1 * SIZEOF_RAW_FILE_DEDUPE_RANGE_INFO) as uintptr)) as unsafe::Pointer) as (&RawFileDedupeRangeInfo))
        value.info[i_1].dest_fd = rawinfo_1.dest_fd
        value.info[i_1].dest_offset = rawinfo_1.dest_offset
        value.info[i_1].bytes_deduped = rawinfo_1.bytes_deduped
        value.info[i_1].status = rawinfo_1.status
        value.info[i_1].reserved = rawinfo_1.reserved
    }
    return err
}

export function ioctl_hid_get_desc(fd: integer, value: &HIDRawReportDescriptor) -> Error {
    return ioctl_ptr(fd, HIDIOCGRDESC, (value as unsafe::Pointer))
}

export function ioctl_hid_get_raw_info(fd: integer) -> (&HIDRawDevInfo, Error) {
    let value: HIDRawDevInfo = HIDRawDevInfo {}
    let err = ioctl_ptr(fd, HIDIOCGRAWINFO, ((&value) as unsafe::Pointer))
    return (&value, err)
}

export function ioctl_hid_get_raw_name(fd: integer) -> (string, Error) {
    let value: [byte; HIDIOCGRAWNAME_LEN] = ([byte; HIDIOCGRAWNAME_LEN])::zero()
    let err = ioctl_ptr(fd, HIDIOCGRAWNAME, ((&value[0]) as unsafe::Pointer))
    return (byte_slice_to_string(value[..]), err)
}

export function ioctl_hid_get_raw_phys(fd: integer) -> (string, Error) {
    let value: [byte; HIDIOCGRAWPHYS_LEN] = ([byte; HIDIOCGRAWPHYS_LEN])::zero()
    let err = ioctl_ptr(fd, HIDIOCGRAWPHYS, ((&value[0]) as unsafe::Pointer))
    return (byte_slice_to_string(value[..]), err)
}

export function ioctl_hid_get_raw_uniq(fd: integer) -> (string, Error) {
    let value: [byte; HIDIOCGRAWUNIQ_LEN] = ([byte; HIDIOCGRAWUNIQ_LEN])::zero()
    let err = ioctl_ptr(fd, HIDIOCGRAWUNIQ, ((&value[0]) as unsafe::Pointer))
    return (byte_slice_to_string(value[..]), err)
}

// IoctlIfreq performs an ioctl using an Ifreq structure for input and/or
// output. See the netdevice(7) man page for details.
export function ioctl_ifreq(fd: integer, req: uint, value: &Ifreq) -> Error {
    return ioctl_ptr(fd, req, ((&value.raw) as unsafe::Pointer))
}

// ioctlIfreqData performs an ioctl using an ifreqData structure for input
// and/or output. See the netdevice(7) man page for details.
function ioctl_ifreq_data(fd: integer, req: uint, value: &IfreqData) -> Error {
    return ioctl_ptr(fd, req, (value as unsafe::Pointer))
}

// IoctlKCMClone attaches a new file descriptor to a multiplexor by cloning an
// existing KCM socket, returning a structure containing the file descriptor of
// the new socket.
export function ioctl_kcm_clone(fd: integer) -> (&KCMClone, Error) {
    let info: KCMClone = KCMClone {}
    {
        let err = ioctl_ptr(fd, SIOCKCMCLONE, ((&info) as unsafe::Pointer))
        if err != nil {
            return (nil, err)
        }
    }
    return (&info, nil)
}

// IoctlKCMAttach attaches a TCP socket and associated BPF program file
// descriptor to a multiplexor.
export function ioctl_kcm_attach(fd: integer, info: KCMAttach) -> Error {
    return ioctl_ptr(fd, SIOCKCMATTACH, ((&info) as unsafe::Pointer))
}

// IoctlKCMUnattach unattaches a TCP socket file descriptor from a multiplexor.
export function ioctl_kcm_unattach(fd: integer, info: KCMUnattach) -> Error {
    return ioctl_ptr(fd, SIOCKCMUNATTACH, ((&info) as unsafe::Pointer))
}

// IoctlLoopGetStatus64 gets the status of the loop device associated with the
// file descriptor fd using the LOOP_GET_STATUS64 operation.
export function ioctl_loop_get_status64(fd: integer) -> (&LoopInfo64, Error) {
    let value: LoopInfo64 = LoopInfo64 {}
    {
        let err = ioctl_ptr(fd, LOOP_GET_STATUS64, ((&value) as unsafe::Pointer))
        if err != nil {
            return (nil, err)
        }
    }
    return (&value, nil)
}

// IoctlLoopSetStatus64 sets the status of the loop device associated with the
// file descriptor fd using the LOOP_SET_STATUS64 operation.
export function ioctl_loop_set_status64(fd: integer, value: &LoopInfo64) -> Error {
    return ioctl_ptr(fd, LOOP_SET_STATUS64, (value as unsafe::Pointer))
}

// IoctlLoopConfigure configures all loop device parameters in a single step
export function ioctl_loop_configure(fd: integer, value: &LoopConfig) -> Error {
    return ioctl_ptr(fd, LOOP_CONFIGURE, (value as unsafe::Pointer))
}

// IoctlPidfdInfo fetches information about a pidfd.
// The Mask field of the info argument indicates which
// values to fetch.
export function ioctl_pidfd_info(fd: integer, info: &PidfdInfo) -> Error {
    return ioctl_ptr(fd, PIDFD_GET_INFO, (info as unsafe::Pointer))
}
