package memguard

import (
	"errors"

	"github.com/fixhq/memcall"
	"github.com/fixhq/memguard/core"
)

/* Enhancement: check for low memory locking limit and print warning?*/

// ErrTracingUnsupported is returned by DisableTracing on a platform that offers no way to do what it asks.
var ErrTracingUnsupported = errors.New("<memguard::ErrTracingUnsupported> this platform has no way to stop other processes of the same user attaching to this one")

/*
DisableTracing asks the operating system to stop other processes of the same user from attaching to this one, and where possible to stop every kind of core dump. It is opt-in: nothing in memguard calls it, because it also stops a developer attaching a debugger.

memguard already disables the ordinary per-process core file when it is loaded. That is not always enough. Many Linux distributions hand core dumps to a program such as systemd-coredump or apport, and the kernel ignores the per-process limit for those. A LockedBuffer still stays out of such a dump, but anything the program copied out of one does not. Call DisableTracing early in main if the process holds secrets outside LockedBuffers, or does not trust other processes running as the same user.

What it does depends on the platform:

  - Linux and Android: marks the process as not dumpable. No core dump is produced at all, a process without CAP_SYS_PTRACE cannot attach with ptrace, and the files under /proc/<pid>, including the one that exposes its memory, belong to root.
  - FreeBSD on 64-bit processors: disables tracing of the process, which covers ptrace, ktrace and core dumps.
  - macOS and iOS: refuses debugger attachment. This cannot be undone, and it ends a process that is already being debugged. Core dumps are not affected; the per-process limit covers them there.
  - Everything else: returns ErrTracingUnsupported and changes nothing.

On Linux and FreeBSD the setting is reset when the process executes a new program. An error other than ErrTracingUnsupported wraps the operating system's own error.
*/
func DisableTracing() error {
	err := memcall.DisableTracing()
	if err != nil && err.Error() == memcall.ErrUnsupported {
		return ErrTracingUnsupported
	}
	return err
}

/*
ScrambleBytes overwrites an arbitrary buffer with cryptographically-secure random bytes.
*/
func ScrambleBytes(buf []byte) {
	if err := core.Scramble(buf); err != nil {
		core.Panic(err)
	}
}

/*
WipeBytes overwrites an arbitrary buffer with zeroes.
*/
func WipeBytes(buf []byte) {
	core.Wipe(buf)
}

/*
Purge resets the session key to a fresh value, destroys all existing LockedBuffers, and wipes all existing Enclaves. An Enclave sealed before the call can no longer be opened: Open returns core.ErrEnclaveExpired.

Do not call Purge while other goroutines are still creating or using LockedBuffers and Enclaves. It frees their memory underneath them.
*/
func Purge() {
	core.Purge()
}

/*
SafePanic wipes all it can before calling panic(v).
*/
func SafePanic(v interface{}) {
	core.Panic(v)
}

/*
SafeExit destroys everything sensitive before exiting with a specified status code.
*/
func SafeExit(c int) {
	core.Exit(c)
}
