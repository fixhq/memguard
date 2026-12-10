/*
Package memguard implements a secure software enclave for the storage of sensitive information in memory.

	package main

	import (
		"fmt"
		"os"

		"github.com/fixhq/memguard"
	)

	func main() {
		// Safely terminate in case of an interrupt signal
		memguard.CatchInterrupt()

		// Purge the session when we return
		defer memguard.Purge()

		// Generate a key sealed inside an encrypted container
		key := memguard.NewEnclaveRandom(32)

		// Passing the key off to another function
		key = invert(key)

		// Decrypt the result returned from invert
		keyBuf, err := key.Open()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return
		}
		defer keyBuf.Destroy()

		// Use the key here. This example only reports its size:
		// printing a key would copy it out of protected memory.
		fmt.Println("key size:", keyBuf.Size())
	}

	func invert(key *memguard.Enclave) *memguard.Enclave {
		// Decrypt the key into a local copy
		b, err := key.Open()
		if err != nil {
			memguard.SafePanic(err)
		}
		defer b.Destroy() // Destroy the copy when we return

		// Open returns the data in an immutable buffer, so make it mutable
		b.Melt()

		// Set every element to its complement
		for i := range b.Bytes() {
			b.Bytes()[i] = ^b.Bytes()[i]
		}

		// Return the new data in encrypted form
		return b.Seal() // <- sealing also destroys b
	}

There are two main container objects exposed in this API. Enclave objects encrypt data and store the ciphertext whereas LockedBuffers are more like guarded memory allocations. There is a limit on the maximum number of LockedBuffer objects that can exist at any one time, imposed by the system's mlock limits. There is no limit on Enclaves.

The general workflow is to store sensitive information in Enclaves when it is not immediately needed and decrypt it when and where it is. After use, the LockedBuffer should be destroyed.

If you need access to the data inside a LockedBuffer in a type not covered by any methods provided by this API, you can type-cast the allocation's memory to whatever type you want.

	key := memguard.NewBuffer(32)
	keyArrayPtr := (*[32]byte)(unsafe.Pointer(&key.Bytes()[0])) // do not dereference

This is of course an unsafe operation and so care must be taken to ensure that the cast is valid and does not result in memory unsafety. Further examples of code and interesting use-cases can be found in the examples subpackage.

Several functions exist to make the mass purging of data very easy. It is recommended to make use of them when appropriate.

	// Start an interrupt handler that will clean up memory before exiting
	memguard.CatchInterrupt()

	// Purge the session when returning from the main function of your program
	defer memguard.Purge()

	// Use the safe variants of exit functions provided in the stdlib
	memguard.SafeExit(1)
	memguard.SafePanic(err)

	// Destroy LockedBuffers as soon as possible after using them
	b, err := enclave.Open()
	if err != nil {
		memguard.SafePanic(err)
	}
	defer b.Destroy()

The per-process core file is disabled when the package is loaded, by setting both the soft and the hard RLIMIT_CORE to zero. An unprivileged process cannot raise the hard limit again, so a program that needs core files cannot use this package as it is.

That limit does not stop every kind of dump. On Linux, a core_pattern that pipes dumps to a program (the way systemd-coredump and apport work) ignores it. A LockedBuffer still stays out of such a dump, but anything copied out of one does not. On illumos a global core file, and on Windows a crash dump configured by system policy, are not covered either. DisableTracing closes the Linux gap and also stops other processes of the same user attaching to this one. It is opt-in, because it stops a developer attaching a debugger as well:

	if err := memguard.DisableTracing(); err != nil && !errors.Is(err, memguard.ErrTracingUnsupported) {
		memguard.SafePanic(err)
	}

Three more things this package does not do for you. An Enclave keeps its ciphertext on the ordinary Go heap, which is not locked; Wipe overwrites it in memory. LockedBuffer.String copies the data into a Go string, which cannot be wiped. And there are no finalizers: a LockedBuffer that is dropped without Destroy stays locked and mapped for the life of the process.
*/
package memguard
