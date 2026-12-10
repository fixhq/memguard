<p align="center">
  <img src="logo.svg" height="140" />
  <h3 align="center">MemGuard</h3>
  <p align="center">Software enclave for storage of sensitive information in memory.</p>
  <p align="center">
    <a href="https://github.com/fixhq/memguard/actions/workflows/ci.yml"><img src="https://github.com/fixhq/memguard/actions/workflows/ci.yml/badge.svg?branch=master"></a>
    <a href="https://pkg.go.dev/github.com/fixhq/memguard"><img src="https://pkg.go.dev/badge/github.com/fixhq/memguard.svg"></a>
  </p>
</p>

---

This package attempts to reduce the likelihood of sensitive data being exposed when in memory. It aims to support all major operating systems and is written in pure Go.

It is a fork of [awnumar/memguard](https://github.com/awnumar/memguard), built on [fixhq/memcall](https://github.com/fixhq/memcall). See [Differences from upstream](#differences-from-upstream).

## Features

- Sensitive data is encrypted and authenticated in memory with XSalsa20Poly1305. The [scheme](https://spacetime.dev/encrypting-secrets-in-memory) used also [defends against cold-boot attacks](https://spacetime.dev/memory-retention-attacks).
- Memory allocation bypasses the language runtime by [using system calls](https://github.com/fixhq/memcall) to query the kernel for resources directly. This avoids interference from the garbage-collector.
- Buffers that store plaintext data are fortified with guard pages and canary values to detect spurious accesses and overflows.
- Effort is taken to prevent sensitive data from touching the disk. Memory is locked to prevent swapping, and the per-process core file is disabled. See [Limits](#limits) for what that does not cover.
- Kernel-level immutability is implemented so that a write to a frozen buffer through a pointer results in an access violation. The library's own write functions refuse a frozen buffer before touching it.
- Multiple endpoints provide session purging and safe termination capabilities as well as signal handling to prevent remnant data being left behind.
- Side-channel attacks are mitigated against by making sure that the copying and comparison of data is done in constant-time.

Some features were inspired by [libsodium](https://github.com/jedisct1/libsodium), so credits to them.

Full documentation and a complete overview of the API can be found [here](https://pkg.go.dev/github.com/fixhq/memguard). Interesting and useful code samples can be found in the [examples](examples) directory, which is a separate Go module so that its dependencies do not become yours.

## Installation

```
$ go get github.com/fixhq/memguard
```

API is experimental and may have unstable changes. You should pin a version. [[modules](https://github.com/golang/go/wiki/Modules)]

## Limits

- **Core dumps.** Loading the package disables the per-process core file. That does not cover everything:
  - On Linux, a `core_pattern` that pipes dumps to a program, which is how systemd-coredump and apport are set up, ignores the per-process limit. A `LockedBuffer` stays out of such a dump. Anything the program copied out of one does not. Call `memguard.DisableTracing()` to stop these dumps.
  - On illumos, a global core file enabled with `coreadm` is not documented as covered.
  - On Windows, crash dumps configured by system policy are not stopped.
- **Debuggers and other processes of the same user** can read the process's memory unless `memguard.DisableTracing()` is called. It is opt-in because it also stops a developer attaching a debugger, and it is not available on every platform; see its documentation.
- **Enclaves.** An `Enclave` holds ciphertext on the ordinary Go heap. That memory is not locked, so the ciphertext can be written to swap, and `Wipe` overwrites only the copy in memory. The key that decrypts it lives in locked memory. `Purge` destroys that key and wipes every enclave sealed before it.
- **Strings.** `LockedBuffer.String()` copies the data into a Go string, which cannot be wiped.
- **No finalizers.** A `LockedBuffer` that is dropped without `Destroy` stays locked and mapped for the life of the process.
- **Locked-memory allowance.** Every `LockedBuffer` uses part of the amount of memory the kernel lets the process lock. When that runs out, memguard purges the session and panics.

The platform details (which systems keep buffers out of core dumps, what a forked child sees, which have been run and which are only compiled) are in [memcall's README](https://github.com/fixhq/memcall#platforms).

## Background goroutines

memguard runs two kinds of goroutine in the background. A program that checks for leaked goroutines in its tests needs to tell its checker to expect them, by these names:

- `github.com/fixhq/memguard/core.(*Coffer).rekeyLoop`: one for the session key, from the first `Enclave` operation until `Purge` or `SafeExit`. A new one starts with the next session key.
- `github.com/fixhq/memguard.(*catcher).wait`: one per `CatchSignal` or `CatchInterrupt` call, until a later call replaces it.

These are named methods so that the names stay the same when the code around them changes. They were function literals before, with names such as `core.NewCoffer.func1`; a checker configured with that name needs the new one.

## Differences from upstream

Code written for awnumar/memguard may see these changes in behavior:

- `CatchSignal` panics when given no signals or a nil handler. An empty list used to mean every signal, and that ended the process on the signals the Go runtime sends itself.
- A later `CatchSignal` call replaces the signals of the earlier one as well as its function. They used to accumulate. It also no longer removes signal registrations the program made on its own channels.
- `EqualTo` is false for a destroyed or empty `LockedBuffer`, even when compared with an empty argument.
- `Copy`, `Move` and `Wipe` on a frozen `LockedBuffer` purge the session and panic with `core.ErrBufferImmutable`. They used to end the process with a fault.
- When memory cannot be locked during an `Enclave` operation, the session is purged and the call panics. It used to hang.
- memcall is stricter underneath: it refuses empty buffers, memory it did not allocate, and unlocking pages that are not locked. memguard's own calls satisfy all three.

And these additions:

- `Enclave.Wipe` overwrites an enclave's ciphertext so it can no longer be opened, and `Enclave.IsWiped` reports whether that has happened. `Purge` and `SafeExit` wipe every enclave as well; opening one after a purge returns `core.ErrEnclaveExpired` where it used to return `core.ErrDecryptionFailed`.
- `DisableTracing` is the opt-in call described under Limits.
- `core.Buffer.Modify` writes to a buffer under its lock, after checking that it is alive and mutable.

## Contributing

- Submitting program samples to [`./examples`](examples).
- Reporting bugs, vulnerabilities, and any difficulties in using the API.
- Writing useful security and crypto libraries that use memguard.
- Implementing kernel-specific/cpu-specific protections.
- Submitting performance improvements.

Issues are for reporting bugs and for discussion on proposals. Pull requests should be made against master.
