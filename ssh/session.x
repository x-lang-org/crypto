// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import bytes
import encoding.binary
import errors
import fmt
import io
import sync

export type Signal = string

// POSIX signals as listed in RFC 4254 Section 6.10.
export const SIGABRT: Signal = "ABRT"
export const SIGALRM: Signal = "ALRM"
export const SIGFPE: Signal = "FPE"
export const SIGHUP: Signal = "HUP"
export const SIGILL: Signal = "ILL"
export const SIGINT: Signal = "INT"
export const SIGKILL: Signal = "KILL"
export const SIGPIPE: Signal = "PIPE"
export const SIGQUIT: Signal = "QUIT"
export const SIGSEGV: Signal = "SEGV"
export const SIGTERM: Signal = "TERM"
export const SIGUSR1: Signal = "USR1"
export const SIGUSR2: Signal = "USR2"

let signals = ({Signal: integer}) { SIGABRT: 6, SIGALRM: 14, SIGFPE: 8, SIGHUP: 1, SIGILL: 4, SIGINT: 2, SIGKILL: 9, SIGPIPE: 13, SIGQUIT: 3, SIGSEGV: 11, SIGTERM: 15 }

export type TerminalModes = {uint8: uint32}

// POSIX terminal mode flags as listed in RFC 4254 Section 8.
const TTY_OP_END = 0
export const VINTR = 1
export const VQUIT = 2
export const VERASE = 3
export const VKILL = 4
export const VEOF = 5
export const VEOL = 6
export const VEOL2 = 7
export const VSTART = 8
export const VSTOP = 9
export const VSUSP = 10
export const VDSUSP = 11
export const VREPRINT = 12
export const VWERASE = 13
export const VLNEXT = 14
export const VFLUSH = 15
export const VSWTCH = 16
export const VSTATUS = 17
export const VDISCARD = 18
export const IGNPAR = 30
export const PARMRK = 31
export const INPCK = 32
export const ISTRIP = 33
export const INLCR = 34
export const IGNCR = 35
export const ICRNL = 36
export const IUCLC = 37
export const IXON = 38
export const IXANY = 39
export const IXOFF = 40
export const IMAXBEL = 41
export const IUTF8 = 42
export const ISIG = 50
export const ICANON = 51
export const XCASE = 52
export const ECHO = 53
export const ECHOE = 54
export const ECHOK = 55
export const ECHONL = 56
export const NOFLSH = 57
export const TOSTOP = 58
export const IEXTEN = 59
export const ECHOCTL = 60
export const ECHOKE = 61
export const PENDIN = 62
export const OPOST = 70
export const OLCUC = 71
export const ONLCR = 72
export const OCRNL = 73
export const ONOCR = 74
export const ONLRET = 75
export const CS7 = 90
export const CS8 = 91
export const PARENB = 92
export const PARODD = 93
export const TTY_OP_ISPEED = 128
export const TTY_OP_OSPEED = 129

// A Session represents a connection to a remote command or shell.
export struct Session {
    export stdin_field: io::Reader `json:"Stdin" xml:"Stdin,xdefault"`,
    export stdout_field: io::Writer `json:"Stdout" xml:"Stdout,xdefault"`,
    export stderr: io::Writer `json:"Stderr" xml:"Stderr,xdefault"`,
    ch: Channel,
    started: boolean,
    copy_funcs: [() -> Error],
    errors: Channel<Error>,
    stdinpipe: boolean,
    stdoutpipe: boolean,
    stderrpipe: boolean,
    stdin_pipe_writer: io::WriteCloser,
    exit_status: Channel<Error>,
}

// SendRequest sends an out-of-band channel request on the SSH channel
// underlying the session.
export function (s: &Session).send_request(name: string, want_reply: boolean, payload: [byte]) -> (boolean, Error) {
    return s.ch.send_request(name, want_reply, payload)
}

export function (s: &Session).close() -> Error {
    return s.ch.close()
}

// RFC 4254 Section 6.4.
struct SetenvRequest {
    export name: string `json:"Name" xml:"Name,xdefault"`,
    export value: string `json:"Value" xml:"Value,xdefault"`,
}

// Setenv sets an environment variable that will be applied to any
// command executed by Shell or Run.
export function (s: &Session).setenv(name: string, value: string) -> Error {
    let msg = SetenvRequest { name: name, value: value }
    let (ok, mutable err) = s.ch.send_request("env", true, marshal(&msg))
    if (err == nil) and not ok {
        err = errors::new("ssh: setenv failed")
    }
    return err
}

// RFC 4254 Section 6.2.
struct PtyRequestMsg {
    export term: string `json:"Term" xml:"Term,xdefault"`,
    export columns: uint32 `json:"Columns" xml:"Columns,xdefault"`,
    export rows: uint32 `json:"Rows" xml:"Rows,xdefault"`,
    export width: uint32 `json:"Width" xml:"Width,xdefault"`,
    export height: uint32 `json:"Height" xml:"Height,xdefault"`,
    export modelist: string `json:"Modelist" xml:"Modelist,xdefault"`,
}

// RequestPty requests the association of a pty with the session on the remote host.
export function (s: &Session).request_pty(term: string, h: integer, w: integer, termmodes: TerminalModes) -> Error {
    let mutable tm: [byte] = nil
    for (k, v) in termmodes {
        let kv = struct { export key: byte `json:"Key" xml:"Key,xdefault"`, export val: uint32 `json:"Val" xml:"Val,xdefault"` } { key: k, val: v }
        tm = tm.extend(marshal(&kv))
    }
    tm = tm.appending(TTY_OP_END)
    let req = PtyRequestMsg { term: term, columns: (w as uint32), rows: (h as uint32), width: ((w * 8) as uint32), height: ((h * 8) as uint32), modelist: (tm as string) }
    let (ok, mutable err) = s.ch.send_request("pty-req", true, marshal(&req))
    if (err == nil) and not ok {
        err = errors::new("ssh: pty-req failed")
    }
    return err
}

// RFC 4254 Section 6.5.
struct SubsystemRequestMsg {
    export subsystem: string `json:"Subsystem" xml:"Subsystem,xdefault"`,
}

// RequestSubsystem requests the association of a subsystem with the session on the remote host.
// A subsystem is a predefined command that runs in the background when the ssh session is initiated
export function (s: &Session).request_subsystem(subsystem: string) -> Error {
    let msg = SubsystemRequestMsg { subsystem: subsystem }
    let (ok, mutable err) = s.ch.send_request("subsystem", true, marshal(&msg))
    if (err == nil) and not ok {
        err = errors::new("ssh: subsystem request failed")
    }
    return err
}

// RFC 4254 Section 6.7.
struct PtyWindowChangeMsg {
    export columns: uint32 `json:"Columns" xml:"Columns,xdefault"`,
    export rows: uint32 `json:"Rows" xml:"Rows,xdefault"`,
    export width: uint32 `json:"Width" xml:"Width,xdefault"`,
    export height: uint32 `json:"Height" xml:"Height,xdefault"`,
}

// WindowChange informs the remote host about a terminal window dimension change to h rows and w columns.
export function (s: &Session).window_change(h: integer, w: integer) -> Error {
    let req = PtyWindowChangeMsg { columns: (w as uint32), rows: (h as uint32), width: ((w * 8) as uint32), height: ((h * 8) as uint32) }
    let (_, err) = s.ch.send_request("window-change", false, marshal(&req))
    return err
}

// RFC 4254 Section 6.9.
struct SignalMsg {
    export signal: string `json:"Signal" xml:"Signal,xdefault"`,
}

// Signal sends the given signal to the remote process.
// sig is one of the SIG* constants.
export function (s: &Session).signal(sig: Signal) -> Error {
    let msg = SignalMsg { signal: (sig as string) }
    let (_, err) = s.ch.send_request("signal", false, marshal(&msg))
    return err
}

// RFC 4254 Section 6.5.
struct ExecMsg {
    export command: string `json:"Command" xml:"Command,xdefault"`,
}

// Start runs cmd on the remote host. Typically, the remote
// server passes cmd to the shell for interpretation.
// A Session only accepts one call to Run, Start or Shell.
export function (s: &Session).start(cmd: string) -> Error {
    if s.started {
        return errors::new("ssh: session already started")
    }
    let req = ExecMsg { command: cmd }
    let (ok, mutable err) = s.ch.send_request("exec", true, marshal(&req))
    if (err == nil) and not ok {
        err = fmt::errorf("ssh: command %v failed", cmd)
    }
    if err != nil {
        return err
    }
    return s.start_1()
}

// Run runs cmd on the remote host. Typically, the remote
// server passes cmd to the shell for interpretation.
// A Session only accepts one call to Run, Start, Shell, Output,
// or CombinedOutput.
//
// The returned error is nil if the command runs, has no problems
// copying stdin, stdout, and stderr, and exits with a zero exit
// status.
//
// If the remote server does not send an exit status, an error of type
// *ExitMissingError is returned. If the command completes
// unsuccessfully or is interrupted by a signal, the error is of type
// *ExitError. Other error types may be returned for I/O problems.
export function (s: &Session).run(cmd: string) -> Error {
    let err = s.start(cmd)
    if err != nil {
        return err
    }
    return s.wait()
}

// Output runs cmd on the remote host and returns its standard output.
export function (mutable s: &Session).output(cmd: string) -> ([byte], Error) {
    if s.stdout_field != nil {
        return (nil, errors::new("ssh: Stdout already set"))
    }
    let b: bytes::Buffer = bytes::Buffer {}
    s.stdout_field = &b
    let err = s.run(cmd)
    return (b.bytes(), err)
}

struct SingleWriter {
    b: bytes::Buffer,
    mu: sync::Mutex,
}

export function (w: &SingleWriter).write(p: [byte]) -> (integer, Error) {
    w.mu.lock()
    defer w.mu.unlock()
    return w.b.write(p)
}

// CombinedOutput runs cmd on the remote host and returns its combined
// standard output and standard error.
export function (mutable s: &Session).combined_output(cmd: string) -> ([byte], Error) {
    if s.stdout_field != nil {
        return (nil, errors::new("ssh: Stdout already set"))
    }
    if s.stderr != nil {
        return (nil, errors::new("ssh: Stderr already set"))
    }
    let b: SingleWriter = SingleWriter {}
    s.stdout_field = &b
    s.stderr = &b
    let err = s.run(cmd)
    return (b.b.bytes(), err)
}

// Shell starts a login shell on the remote host. A Session only
// accepts one call to Run, Start, Shell, Output, or CombinedOutput.
export function (s: &Session).shell() -> Error {
    if s.started {
        return errors::new("ssh: session already started")
    }
    let (ok, err) = s.ch.send_request("shell", true, nil)
    if (err == nil) and not ok {
        return errors::new("ssh: could not start shell")
    }
    if err != nil {
        return err
    }
    return s.start_1()
}

function (mutable s: &Session).start_1() -> Error {
    s.started = true
    type F = (&Session) -> unit
    for setup_fd in ([F]) { (*Session).stdin, (*Session).stdout, (*Session).stderr_1 } {
        setup_fd(s)
    }
    s.errors = Channel<Error>::new(s.copy_funcs.length())
    for fn in s.copy_funcs {
        concurrently { function(fn_1: () -> Error) {
                s.errors.send(fn_1())
            }(fn) }
    }
    return nil
}

// Wait waits for the remote command to exit.
//
// The returned error is nil if the command runs, has no problems
// copying stdin, stdout, and stderr, and exits with a zero exit
// status.
//
// If the remote server does not send an exit status, an error of type
// *ExitMissingError is returned. If the command completes
// unsuccessfully or is interrupted by a signal, the error is of type
// *ExitError. Other error types may be returned for I/O problems.
export function (s: &Session).wait() -> Error {
    if not s.started {
        return errors::new("ssh: session not started")
    }
    let wait_err = s.exit_status.receive()
    if s.stdin_pipe_writer != nil {
        s.stdin_pipe_writer.close()
    }
    let mutable copy_error: Error = nil
    for _ in s.copy_funcs {
        {
            let err = s.errors.receive()
            if (err != nil) and (copy_error == nil) {
                copy_error = err
            }
        }
    }
    if wait_err != nil {
        return wait_err
    }
    return copy_error
}

function (s: &Session).wait_1(reqs: Channel<&Request>) -> Error {
    let mutable wm = Waitmsg { status: -1 }
    for msg in reqs {
        when msg.type is {
            "exit-status" => {
                if msg.payload.length() < 4 {
                    return errors::new("ssh: malformed exit-status request")
                }
                wm.status = (binary::big_endian.uint32(msg.payload) as integer)
            }
            "exit-signal" => {
                let sigval: struct { export signal: string `json:"Signal" xml:"Signal,xdefault"`, export core_dumped: boolean `json:"CoreDumped" xml:"CoreDumped,xdefault"`, export error: string `json:"Error" xml:"Error,xdefault"`, export lang: string `json:"Lang" xml:"Lang,xdefault"` } = struct { export signal: string `json:"Signal" xml:"Signal,xdefault"`, export core_dumped: boolean `json:"CoreDumped" xml:"CoreDumped,xdefault"`, export error: string `json:"Error" xml:"Error,xdefault"`, export lang: string `json:"Lang" xml:"Lang,xdefault"` } {}
                {
                    let err = unmarshal(msg.payload, &sigval)
                    if err != nil {
                        return err
                    }
                }
                wm.signal_field = sigval.signal
                wm.msg_field = sigval.error
                wm.lang_field = sigval.lang
            }
            _ => {
                if msg.want_reply {
                    msg.reply(false, nil)
                }
            }
        }
    }
    if wm.status == 0 {
        return nil
    }
    if wm.status == -1 {
        if wm.signal_field == "" {
            return &ExitMissingError {}
        }
        wm.status = 128
        {
            let (_, ok) = signals[(wm.signal_field as Signal)]
            if ok {
                wm.status += signals[(wm.signal_field as Signal)]
            }
        }
    }
    return &ExitError { Waitmsg: wm }
}

// ExitMissingError is returned if a session is torn down cleanly, but
// the server sends no confirmation of the exit status.
export struct ExitMissingError {
}

export function (e: &ExitMissingError).error() -> string {
    return "wait: remote command exited without exit status or exit signal"
}

function (mutable s: &Session).stdin() {
    if s.stdinpipe {
        return
    }
    let mutable stdin: io::Reader = nil
    if s.stdin_field == nil {
        stdin = &bytes::Buffer {}
    } else {
        let (r, w) = io::pipe()
        concurrently { function() {
            let (_, err) = io::copy(w, s.stdin_field)
            w.close_with_error(err)
        }() }
        (stdin, s.stdin_pipe_writer) = (r, w)
    }
    s.copy_funcs = s.copy_funcs.appending(function() -> Error {
        let (_, mutable err_1) = io::copy(s.ch, stdin)
        {
            let err1 = s.ch.close_write()
            if (err_1 == nil) and (err1 != io::eof) {
                err_1 = err1
            }
        }
        return err_1
    })
}

function (mutable s: &Session).stdout() {
    if s.stdoutpipe {
        return
    }
    if s.stdout_field == nil {
        s.stdout_field = io::discard
    }
    s.copy_funcs = s.copy_funcs.appending(function() -> Error {
        let (_, err) = io::copy(s.stdout_field, s.ch)
        return err
    })
}

function (mutable s: &Session).stderr_1() {
    if s.stderrpipe {
        return
    }
    if s.stderr == nil {
        s.stderr = io::discard
    }
    s.copy_funcs = s.copy_funcs.appending(function() -> Error {
        let (_, err) = io::copy(s.stderr, s.ch.stderr())
        return err
    })
}

// sessionStdin reroutes Close to CloseWrite.
struct SessionStdin {
    export io::Writer,
    ch: Channel,
}

export function (s: &SessionStdin).close() -> Error {
    return s.ch.close_write()
}

// StdinPipe returns a pipe that will be connected to the
// remote command's standard input when the command starts.
export function (mutable s: &Session).stdin_pipe() -> (io::WriteCloser, Error) {
    if s.stdin_field != nil {
        return (nil, errors::new("ssh: Stdin already set"))
    }
    if s.started {
        return (nil, errors::new("ssh: StdinPipe after process started"))
    }
    s.stdinpipe = true
    return (&SessionStdin { Writer: s.ch, ch: s.ch }, nil)
}

// StdoutPipe returns a pipe that will be connected to the
// remote command's standard output when the command starts.
// There is a fixed amount of buffering that is shared between
// stdout and stderr streams. If the StdoutPipe reader is
// not serviced fast enough it may eventually cause the
// remote command to block.
export function (mutable s: &Session).stdout_pipe() -> (io::Reader, Error) {
    if s.stdout_field != nil {
        return (nil, errors::new("ssh: Stdout already set"))
    }
    if s.started {
        return (nil, errors::new("ssh: StdoutPipe after process started"))
    }
    s.stdoutpipe = true
    return (s.ch, nil)
}

// StderrPipe returns a pipe that will be connected to the
// remote command's standard error when the command starts.
// There is a fixed amount of buffering that is shared between
// stdout and stderr streams. If the StderrPipe reader is
// not serviced fast enough it may eventually cause the
// remote command to block.
export function (mutable s: &Session).stderr_pipe() -> (io::Reader, Error) {
    if s.stderr != nil {
        return (nil, errors::new("ssh: Stderr already set"))
    }
    if s.started {
        return (nil, errors::new("ssh: StderrPipe after process started"))
    }
    s.stderrpipe = true
    return (s.ch.stderr(), nil)
}

// newSession returns a new interactive session on the remote host.
function new_session(ch: Channel, reqs: Channel<&Request>) -> (&Session, Error) {
    let mutable s = &Session { ch: ch }
    s.exit_status = Channel<Error>::new(1)
    concurrently { function() {
        s.exit_status.send(s.wait_1(reqs))
    }() }
    return (s, nil)
}

// An ExitError reports unsuccessful completion of a remote command.
export struct ExitError {
    export Waitmsg,
}

export function (e: &ExitError).error() -> string {
    return e.Waitmsg.string()
}

// Waitmsg stores the information about an exited remote command
// as reported by Wait.
export struct Waitmsg {
    status: integer,
    signal_field: string,
    msg_field: string,
    lang_field: string,
}

// ExitStatus returns the exit status of the remote command.
export function (w: Waitmsg).exit_status() -> integer {
    return w.status
}

// Signal returns the exit signal of the remote command if
// it was terminated violently.
export function (w: Waitmsg).signal() -> string {
    return w.signal_field
}

// Msg returns the exit message given by the remote command
export function (w: Waitmsg).msg() -> string {
    return w.msg_field
}

// Lang returns the language tag. See RFC 3066
export function (w: Waitmsg).lang() -> string {
    return w.lang_field
}

export function (w: Waitmsg).string() -> string {
    let mutable str = fmt::sprintf("Process exited with status %v", w.status)
    if w.signal_field != "" {
        str += fmt::sprintf(" from signal %q", w.signal_field)
    }
    if w.msg_field != "" {
        str += fmt::sprintf(". Reason was: %q", w.msg_field)
    }
    return str
}
