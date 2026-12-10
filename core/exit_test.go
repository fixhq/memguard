package core

import (
	"bytes"
	"testing"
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
