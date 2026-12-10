package core

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/fixhq/memcall"
)

func TestPurge(t *testing.T) {
	// Create a bunch of things to simulate a working environment.
	enclave, err := NewEnclave([]byte("yellow submarine"))
	if err != nil {
		t.Fatal(err)
	}
	buffer, err := NewBuffer(32)
	if err != nil {
		t.Fatal(err)
	}

	// Keep hold of the ciphertext so the wipe can be observed afterwards.
	ciphertext := enclave.ciphertext
	if bytes.Equal(ciphertext, make([]byte, len(ciphertext))) {
		t.Fatal("ciphertext is zero before the purge")
	}

	oldKey, err := getOrCreateKey()
	if err != nil {
		t.Fatal(err)
	}
	Purge()
	key, err := getOrCreateKey()
	if err != nil {
		t.Fatal(err)
	}

	// Verify that the buffers list contains only the important buffers.
	buffers.RLock()
	if len(buffers.list) != 3 {
		t.Error("buffers list was not flushed", buffers.list)
	}
	for i := range buffers.list {
		if !buffers.list[i].Alive() {
			t.Error("should not have destroyed excluded buffers")
		}
	}
	if !key.right.Alive() || !key.left.Alive() || !key.rand.Alive() {
		t.Error("buffers left in list aren't the right ones")
	}
	buffers.RUnlock()

	// Verify that the buffer was destroyed.
	if buffer.alive {
		t.Error("buffer was not destroyed")
	}

	// Verify that the old key was destroyed.
	if oldKey.left.alive || oldKey.right.alive {
		t.Error("old key was not destroyed")
	}

	// Verify that the new key is not destroyed.
	if !key.left.alive || !key.right.alive {
		t.Error("current key is destroyed")
	}

	// Verify that the Enclave was wiped: its ciphertext is zeroed in place and
	// released, and it can no longer be opened.
	if !bytes.Equal(ciphertext, make([]byte, len(ciphertext))) {
		t.Error("the Enclave's ciphertext was not zeroed")
	}
	if !EnclaveWiped(enclave) {
		t.Error("the Enclave is not wiped")
	}
	if _, err := Open(enclave); err != ErrEnclaveExpired {
		t.Error("expected ErrEnclaveExpired; got", err)
	}

	// Verify that the key changed: an Enclave sealed now opens, with a session
	// key that is not the old one.
	after, err := NewEnclave([]byte("yellow submarine"))
	if err != nil {
		t.Fatal(err)
	}
	opened, err := Open(after)
	if err != nil {
		t.Fatal("an Enclave sealed after Purge could not be opened:", err)
	}
	opened.Destroy()
	WipeEnclave(after)

	// Create a buffer with invalid canary.
	b, err := NewBuffer(32)
	if err != nil {
		t.Fatal(err)
	}
	if err := Scramble(b.inner); err != nil {
		t.Fatal(err)
	}
	b.Freeze()
	if !panics(func() {
		Purge()
	}) {
		t.Error("did not panic")
	}
	if !bytes.Equal(b.data, make([]byte, 32)) {
		t.Error("data not wiped")
	}
	buffers.remove(b)
}

func TestPanic(t *testing.T) {
	// Call Panic and check if it panics.
	if !panics(func() {
		Panic("test")
	}) {
		t.Error("did not panic")
	}
}

func panics(fn func()) (panicked bool) {
	defer func() {
		panicked = (recover() != nil)
	}()
	fn()
	return
}

// recovered runs fn and returns what it panicked with, or nil.
func recovered(fn func()) (value any) {
	defer func() { value = recover() }()
	fn()
	return nil
}

// sameStart reports whether two non-empty slices begin at the same address.
func sameStart(a, b []byte) bool {
	return len(a) > 0 && len(b) > 0 && &a[0] == &b[0]
}

// failFreeOf makes freeing the given regions fail with the given errors until
// the test ends. Every other free goes through to memcall.
func failFreeOf(t *testing.T, failures map[*byte]error) {
	t.Helper()
	original := memFree
	t.Cleanup(func() { memFree = original })
	memFree = func(b []byte) error {
		if len(b) > 0 {
			if err, found := failures[&b[0]]; found {
				return err
			}
		}
		return original(b)
	}
}

// failProtectOf makes changing the protection of the given regions fail with
// err until the test ends. Every other call goes through to memcall.
func failProtectOf(t *testing.T, err error, regions ...[]byte) {
	t.Helper()
	original := memProtect
	t.Cleanup(func() { memProtect = original })
	memProtect = func(b []byte, flag memcall.MemoryProtectionFlag) error {
		for _, region := range regions {
			if sameStart(b, region) {
				return err
			}
		}
		return original(b, flag)
	}
}

// TestPurgeWhenDestroyFails checks what Purge does with a Buffer it cannot
// destroy: it must wipe the data where it is, carry on with the rest, and
// panic with every failure. The memcall calls are replaced for one Buffer at a
// time to provoke failures that a healthy kernel does not produce.
func TestPurgeWhenDestroyFails(t *testing.T) {
	secret := []byte("yellow submarine")
	zeros := make([]byte, len(secret))

	// newSecret returns a Buffer holding the secret, which the test cleans up
	// once the injected failures have been removed.
	newSecret := func(t *testing.T, frozen bool) *Buffer {
		t.Helper()
		b, err := NewBuffer(len(secret))
		if err != nil {
			t.Fatal(err)
		}
		copy(b.Data(), secret)
		if frozen {
			b.Freeze()
		}
		return b
	}
	// finish removes the injected failures and checks that the Buffer, which
	// Purge left alive, can now be destroyed.
	finish := func(t *testing.T, restore func(), buffers ...*Buffer) {
		t.Helper()
		restore()
		for _, b := range buffers {
			if !b.alive {
				t.Error("a Buffer whose destroy failed is no longer marked alive")
			}
			if err := b.destroy(); err != nil {
				t.Errorf("destroy after the failure was removed: %v", err)
			}
		}
	}

	t.Run("free fails", func(t *testing.T) {
		errFree := errors.New("injected: free failed")
		b := newSecret(t, false)
		bystander := newSecret(t, false)
		original := memFree
		failFreeOf(t, map[*byte]error{&b.memory[0]: errFree})

		got, isError := recovered(Purge).(error)
		if !isError || !errors.Is(got, errFree) {
			t.Fatalf("Purge panicked with %v, want the injected free error", got)
		}
		if !bytes.Equal(b.data, zeros) {
			t.Error("the data of the Buffer that could not be freed was not wiped")
		}
		if bystander.alive {
			t.Error("another Buffer was not destroyed after the failure")
		}
		finish(t, func() { memFree = original }, b)
	})

	t.Run("frozen, first protect fails", func(t *testing.T) {
		errProtect := errors.New("injected: protect failed")
		b := newSecret(t, true)
		original := memProtect
		// destroy asks for the whole region; the fallback asks for the inner
		// pages only. Fail just the first.
		failProtectOf(t, errProtect, b.memory)

		got, isError := recovered(Purge).(error)
		if !isError || !errors.Is(got, errProtect) {
			t.Fatalf("Purge panicked with %v, want the injected protect error", got)
		}
		if !bytes.Equal(b.data, zeros) {
			t.Error("the data of a frozen Buffer that could not be destroyed was not wiped")
		}
		if !b.mutable {
			t.Error("the Buffer was made writable to wipe it but is still marked immutable")
		}
		finish(t, func() { memProtect = original }, b)
	})

	t.Run("frozen, cannot be made writable", func(t *testing.T) {
		errProtect := errors.New("injected: protect failed")
		b := newSecret(t, true)
		original := memProtect
		failProtectOf(t, errProtect, b.memory, b.inner)

		// Capture what Purge writes to standard error.
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		stderr := os.Stderr
		os.Stderr = writer
		got, isError := recovered(Purge).(error)
		os.Stderr = stderr
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		warning, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}

		if !isError || !errors.Is(got, errProtect) {
			t.Fatalf("Purge panicked with %v, want the injected protect error", got)
		}
		if !strings.Contains(got.Error(), "could not make an immutable buffer writable") {
			t.Errorf("the panic does not say the data could not be wiped: %v", got)
		}
		if !strings.Contains(string(warning), "failed to wipe immutable buffer data") {
			t.Errorf("no warning on standard error; got %q", warning)
		}
		// This is the one case where the data survives a Purge: the memory can
		// be neither released nor written. The test pins that down so that it
		// is a known limit and not a surprise.
		if !bytes.Equal(b.data, secret) {
			t.Error("the data changed although the memory could not be made writable")
		}
		finish(t, func() { memProtect = original }, b)
	})

	t.Run("two buffers fail", func(t *testing.T) {
		errFirst := errors.New("injected: first free failed")
		errSecond := errors.New("injected: second free failed")
		first := newSecret(t, false)
		second := newSecret(t, true)
		original := memFree
		failFreeOf(t, map[*byte]error{&first.memory[0]: errFirst, &second.memory[0]: errSecond})

		got, isError := recovered(Purge).(error)
		if !isError || !errors.Is(got, errFirst) || !errors.Is(got, errSecond) {
			t.Fatalf("Purge panicked with %v, want both injected errors", got)
		}
		if !bytes.Equal(first.data, zeros) || !bytes.Equal(second.data, zeros) {
			t.Error("the data of a Buffer that could not be freed was not wiped")
		}
		finish(t, func() { memFree = original }, first, second)
	})
}
