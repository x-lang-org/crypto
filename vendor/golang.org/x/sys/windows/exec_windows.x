// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Fork, exec, wait, etc.

module windows

import errors as errorspkg
import unsafe

// EscapeArg rewrites command line argument s as prescribed
// in http://msdn.microsoft.com/en-us/library/ms880421.
// This function returns "" (2 double quotes) if s is empty.
// Alternatively, these transformations are done:
//   - every back slash (\) is doubled, but only if immediately
//     followed by double quote (");
//   - every double quote (") is escaped by back slash (\);
//   - finally, s is wrapped with double quotes (arg -> "arg"),
//     but only if there is space or tab inside s.
export function escape_arg(s: string) -> string {
    if s.length() == 0 {
        return "\"\""
    }
    let mutable n = s.length()
    let mutable has_space = false
    {
        let mutable i = 0
        while i < s.length() {
            when s[i] is {
                '"' | '\\' => {
                    n += 1
                }
                ' ' | '\t' => {
                    has_space = true
                }
            }
            i += 1
        }
    }
    if has_space {
        n += 2
    }
    if n == s.length() {
        return s
    }
    let mutable qs = ([byte])::with_length(n)
    let mutable j = 0
    if has_space {
        qs[j] = '"'
        j += 1
    }
    let mutable slashes = 0
    {
        let mutable i_1 = 0
        while i_1 < s.length() {
            when s[i_1] is {
                _ => {
                    slashes = 0
                    qs[j] = s[i_1]
                }
                '\\' => {
                    slashes += 1
                    qs[j] = s[i_1]
                }
                '"' => {
                    while slashes > 0 {
                        qs[j] = '\\'
                        j += 1
                        slashes -= 1
                    }
                    qs[j] = '\\'
                    j += 1
                    qs[j] = s[i_1]
                }
            }
            j += 1
            i_1 += 1
        }
    }
    if has_space {
        while slashes > 0 {
            qs[j] = '\\'
            j += 1
            slashes -= 1
        }
        qs[j] = '"'
        j += 1
    }
    return (qs[..<j] as string)
}

// ComposeCommandLine escapes and joins the given arguments suitable for use as a Windows command line,
// in CreateProcess's CommandLine argument, CreateService/ChangeServiceConfig's BinaryPathName argument,
// or any program that uses CommandLineToArgv.
export function compose_command_line(args: [string]) -> string {
    if args.length() == 0 {
        return ""
    }
    let prog = args[0]
    let mutable must_quote = prog.length() == 0
    {
        let mutable i = 0
        while i < prog.length() {
            let c = prog[i]
            if (c <= ' ') or ((c == '"') and (i == 0)) {
                must_quote = true
                break
            }
            i += 1
        }
    }
    let mutable command_line: [byte] = nil
    if must_quote {
        command_line = ([byte])::with_capacity(prog.length() + 2)
        command_line = command_line.appending('"')
        {
            let mutable i_1 = 0
            while i_1 < prog.length() {
                let c_1 = prog[i_1]
                if c_1 == '"' {
                    i_1 += 1
                    continue
                }
                command_line = command_line.appending(c_1)
                i_1 += 1
            }
        }
        command_line = command_line.appending('"')
    } else {
        if args.length() == 1 {
            return prog
        }
        command_line = (prog as [byte])
    }
    for arg in args[1..] {
        command_line = command_line.appending(' ')
        command_line = command_line.extend(escape_arg(arg))
    }
    return (command_line as string)
}

// DecomposeCommandLine breaks apart its argument command line into unescaped parts using CommandLineToArgv,
// as gathered from GetCommandLine, QUERY_SERVICE_CONFIG's BinaryPathName argument, or elsewhere that
// command lines are passed around.
// DecomposeCommandLine returns an error if commandLine contains NUL.
export function decompose_command_line(command_line: string) -> ([string], Error) {
    if command_line.length() == 0 {
        return (([string])::with_length(0), nil)
    }
    let (utf16_command_line, mutable err) = utf16_from_string(command_line)
    if err != nil {
        return (nil, errorspkg::new("string with NUL passed to DecomposeCommandLine"))
    }
    let argc: int32 = 0
    let (argv, _tmp) = command_line_to_argv_1(&utf16_command_line[0], &argc)
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    defer local_free(((argv as unsafe::Pointer) as Handle))
    let mutable args: [string] = nil
    for p in unsafe::slice(argv, argc) {
        args = args.appending(utf16_ptr_to_string(p))
    }
    return (args, nil)
}

// CommandLineToArgv parses a Unicode command line string and sets
// argc to the number of parsed arguments.
//
// The returned memory should be freed using a single call to LocalFree.
//
// Note that although the return type of CommandLineToArgv indicates 8192
// entries of up to 8192 characters each, the actual count of parsed arguments
// may exceed 8192, and the documentation for CommandLineToArgvW does not mention
// any bound on the lengths of the individual argument strings.
// (See https://go.dev/issue/63236.)
export function command_line_to_argv(cmd: &uint16, argc: &int32) -> (&[&[uint16; 8192]; 8192], Error) {
    let mutable argv: &[&[uint16; 8192]; 8192] = nil
    _ = argv
    let mutable err: Error = nil
    _ = err
    let (argp, _tmp) = command_line_to_argv_1(cmd, argc)
    err = _tmp
    argv = ((argp as unsafe::Pointer) as (&[&[uint16; 8192]; 8192]))
    return (argv, err)
}

export function close_on_exec(fd: Handle) {
    set_handle_information((fd as Handle), HANDLE_FLAG_INHERIT, 0)
}

// FullPath retrieves the full path of the specified file.
export function full_path(name: string) -> (string, Error) {
    let mutable err: Error = nil
    _ = err
    let (p, _tmp) = utf16_ptr_from_string(name)
    err = _tmp
    if err != nil {
        return ("", err)
    }
    let mutable n = (100 as uint32)
    loop {
        let buf = ([uint16])::with_length(n)
        (n, err) = get_full_path_name(p, (buf.length() as uint32), &buf[0], nil)
        if err != nil {
            return ("", err)
        }
        if n <= (buf.length() as uint32) {
            return (utf16_to_string(buf[..<n]), nil)
        }
    }
}

// NewProcThreadAttributeList allocates a new ProcThreadAttributeListContainer, with the requested maximum number of attributes.
export function new_proc_thread_attribute_list(max_attr_count: uint32) -> (&ProcThreadAttributeListContainer, Error) {
    let size: uintptr = 0
    let mutable err = initialize_proc_thread_attribute_list(nil, max_attr_count, 0, &size)
    if err != ERROR_INSUFFICIENT_BUFFER {
        if err == nil {
            return (nil, errorspkg::new("unable to query buffer size from InitializeProcThreadAttributeList"))
        }
        return (nil, err)
    }
    let (alloc, _tmp) = local_alloc(LMEM_FIXED, (size as uint32))
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    let al = &ProcThreadAttributeListContainer { data: ((alloc as unsafe::Pointer) as (&ProcThreadAttributeList)) }
    err = initialize_proc_thread_attribute_list(al.data, max_attr_count, 0, &size)
    if err != nil {
        return (nil, err)
    }
    return (al, err)
}

// Update modifies the ProcThreadAttributeList using UpdateProcThreadAttribute.
export function (mutable al: &ProcThreadAttributeListContainer).update(attribute: uintptr, value: unsafe::Pointer, size: uintptr) -> Error {
    al.pointers = al.pointers.appending(value)
    return update_proc_thread_attribute(al.data, 0, attribute, value, size, nil, nil)
}

// Delete frees ProcThreadAttributeList's resources.
export function (mutable al: &ProcThreadAttributeListContainer).delete() {
    delete_proc_thread_attribute_list(al.data)
    local_free(((al.data as unsafe::Pointer) as Handle))
    al.data = nil
    al.pointers = nil
}

// List returns the actual ProcThreadAttributeList to be passed to StartupInfoEx.
export function (al: &ProcThreadAttributeListContainer).list() -> &ProcThreadAttributeList {
    return al.data
}
