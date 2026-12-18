// Copyright 2023 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module testenv

import context
import os
import os.exec
import reflect
import strconv
import testing
import time

// CommandContext is like exec.CommandContext, but:
//   - skips t if the platform does not support os/exec,
//   - sends SIGQUIT (if supported by the platform) instead of SIGKILL
//     in its Cancel function
//   - if the test has a deadline, adds a Context timeout and WaitDelay
//     for an arbitrary grace period before the test's deadline expires,
//   - fails the test if the command does not complete before the test's deadline, and
//   - sets a Cleanup function that verifies that the test did not leak a subprocess.
export function command_context(t: testing::TB, mutable ctx: context::Context, name: string, args: [string]...) -> &exec::Cmd {
    t.helper()
    let mutable cancel_ctx: context::CancelFunc = nil
    let mutable grace_period: time::Duration = 0
    {
        let (t_1, ok) = try_as<interface { testing::TB; function deadline() -> (time::Time, boolean) }>(t)
        if ok {
            {
                let (td, ok_1) = t_1.deadline()
                if ok_1 {
                    grace_period = 100 * time::MILLISECOND
                    {
                        let s = os::getenv("GO_TEST_TIMEOUT_SCALE")
                        if s != "" {
                            let (scale, err) = strconv::atoi(s)
                            if err != nil {
                                t_1.fatalf("invalid GO_TEST_TIMEOUT_SCALE: %v", err)
                            }
                            grace_period *= (scale as time::Duration)
                        }
                    }
                    let test_timeout = time::until(td)
                    {
                        let gp = test_timeout / 20
                        if gp > grace_period {
                            grace_period = gp
                        }
                    }
                    let cmd_timeout = test_timeout - (2 * grace_period)
                    {
                        let (cd, ok_2) = ctx.deadline()
                        if not ok_2 or (time::until(cd) > cmd_timeout) {
                            (ctx, cancel_ctx) = context::with_timeout(ctx, cmd_timeout)
                        }
                    }
                }
            }
        }
    }
    let cmd = exec::command_context(ctx, name, args...)
    {
        let cmd_cancel = reflect::value_of(cmd).elem().field_by_name("cancel")
        if cmd_cancel.is_valid() {
            cmd_cancel.set(reflect::value_of(function() -> Error {
                if (cancel_ctx != nil) and (ctx.err() == context::deadline_exceeded) {
                    t.errorf("test timed out while running command: %v", cmd)
                } else {
                    t.logf("%v: terminating command: %v", ctx.err(), cmd)
                }
                return cmd.process.signal(sigquit)
            }))
        }
    }
    {
        let cmd_wait_delay = reflect::value_of(cmd).elem().field_by_name("wait_delay")
        if cmd_wait_delay.is_valid() {
            cmd_wait_delay.set(reflect::value_of(grace_period))
        }
    }
    t.cleanup(function() {
        if cancel_ctx != nil {
            cancel_ctx()
        }
        if (cmd.process != nil) and (cmd.process_state == nil) {
            t.errorf("command was started, but test did not wait for it to complete: %v", cmd)
        }
    })
    return cmd
}

// Command is like exec.Command, but applies the same changes as
// testenv.CommandContext (with a default Context).
export function command(t: testing::TB, name: string, args: [string]...) -> &exec::Cmd {
    t.helper()
    return command_context(t, context::background(), name, args...)
}
