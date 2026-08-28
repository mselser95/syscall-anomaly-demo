#!/usr/bin/env python3
"""Run a command with a REAL controlling terminal, and exit with its status.

This exists for one measured reason. The stock Falco rule this demo's first
event depends on is:

    - rule: Terminal shell in container
      condition: spawned_process and container and shell_procs
                 and proc.tty != 0 and container_entrypoint

`proc.tty != 0` is the whole rule. `kubectl exec -it` asks the API server for a
TTY, but kubectl silently DOWNGRADES that request when its own stdin is not a
terminal -- which is always true when it runs from a script:

    Unable to use a TTY - input is not a terminal or the right kind of file

The exec still succeeds, the shell still runs, the syscalls are identical, and
proc.tty is 0, so the rule does not match. Measured on 2026-08-28: the first
attempt at event 1 in this demo produced exactly that message and exactly zero
alerts, and it would have been read as "the modern eBPF probe is not seeing
execve" if the run had not also had a working event 2 to compare against.

So the harness allocates the pty itself. pty.spawn gives the child a real
controlling terminal regardless of what the harness's own stdin is.

Note that the failure it works around is *also the demonstration*: the same
shell, the same container, the same execve, and the rule fires or does not
fire depending on a flag that changes nothing an attacker cares about. That is
what SCA_CONTROL=uncovered-variants runs deliberately.
"""
import os
import pty
import sys


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: with-pty.py <command> [args...]", file=sys.stderr)
        return 2
    status = pty.spawn(sys.argv[1:])
    # pty.spawn returns a wait(2) status, not an exit code. Returning it
    # directly would report 256 for a clean exit on some platforms and 0 for a
    # process killed by signal 0 on others.
    if os.WIFSIGNALED(status):
        return 128 + os.WTERMSIG(status)
    return os.WEXITSTATUS(status)


if __name__ == "__main__":
    sys.exit(main())
