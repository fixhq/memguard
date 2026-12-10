package core

import (
	"errors"
	"fmt"
	"os"
)

/*
Purge wipes all sensitive data and keys before reinitializing the session with a fresh encryption key and secure values. Subsequent library operations will use these fresh values and the old data is assumed to be practically unrecoverable.

Every Buffer is destroyed, the session key is destroyed, and every Enclave sealed before the call is wiped: opening one afterwards returns ErrEnclaveExpired. An Enclave that another goroutine is in the middle of sealing while Purge runs may escape the wipe. It still cannot be opened, because the key it was sealed with is gone.

The creation of new Enclave objects should wait for this function to return since subsequent Enclave objects will use the newly created key.

This function should be called before the program terminates, or else the provided Exit or Panic functions should be used to terminate.
*/
func Purge() {
	var opErr error
	var sealed []*Enclave

	func() {
		// Halt the re-key cycle and prevent new enclaves or keys being created.
		keyMtx.Lock()
		defer keyMtx.Unlock()
		if !key.Destroyed() {
			// Stop the re-key goroutine before acquiring the coffer lock
			// to prevent deadlock if re-key is mid-execution holding the lock.
			if key.done != nil {
				select {
				case <-key.done:
					// Already closed.
				default:
					close(key.done)
				}
			}
			key.Lock()
			defer key.Unlock()
		}

		// Take the Enclaves sealed so far. This happens while the key mutex is
		// held, so an Enclave sealed with the next session key cannot be among
		// them. They are wiped below, after the mutex is released: wiping takes
		// each Enclave's lock, and Open holds that lock while it waits for the
		// key mutex.
		sealed = takeEnclaves()

		// Get a snapshot of existing Buffers.
		snapshot := buffers.flush()

		// Destroy them, performing the usual sanity checks. Every failure is
		// kept, so the panic below reports all of them and errors.Is can find
		// each one.
		keep := func(err error) {
			if opErr == nil {
				opErr = err
			} else {
				opErr = errors.Join(opErr, err)
			}
		}
		for _, b := range snapshot {
			err := b.destroy()
			if err == nil {
				continue
			}
			keep(err)

			// The Buffer could not be destroyed, so its memory stays mapped.
			// Wipe the data where it is.
			if err := b.wipeInPlace(); err != nil {
				// The memory could not be made writable, so the data is still
				// there and nothing more can be done from here. Say so where an
				// operator will see it, as well as in the panic.
				keep(err)
				fmt.Fprintln(os.Stderr, "!WARNING: failed to wipe immutable buffer data")
			}
		}
	}()

	// Wipe the ciphertext of every Enclave sealed before the purge. The key
	// that could decrypt them is already gone; this removes what it protected.
	for _, e := range sealed {
		WipeEnclave(e)
	}

	// If we encountered an error, panic.
	if opErr != nil {
		panic(opErr)
	}
}

/*
Exit terminates the process with a specified exit code but securely wipes and cleans up sensitive data before doing so.
*/
func Exit(c int) {
	// Wipe the encryption key used to encrypt data inside Enclaves.
	if err := getKey().Destroy(); err != nil {
		fmt.Fprintf(os.Stderr, "!WARNING: failed to destroy key: %v\n", err)
	}

	// Get a snapshot of existing Buffers.
	snapshot := buffers.copy() // copy ensures the buffers stay in the list until they are destroyed.

	// Destroy them, performing the usual sanity checks.
	for _, b := range snapshot {
		b.Destroy()
	}

	// Wipe the ciphertext of every Enclave as well.
	for _, e := range takeEnclaves() {
		WipeEnclave(e)
	}

	// Exit with the specified exit code.
	os.Exit(c)
}

/*
Panic is identical to the builtin panic except it purges the session before calling panic.
*/
func Panic(v interface{}) {
	Purge() // creates a new key so it is safe to recover from this panic
	panic(v)
}
