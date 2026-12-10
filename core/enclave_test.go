package core

import (
	"bytes"
	"runtime"
	"testing"
	"time"
)

func TestNewEnclave(t *testing.T) {
	// Initialize some sample plaintext.
	data := []byte("yellow submarine")

	// Create the Enclave object from this data.
	e, err := NewEnclave(data)
	if err != nil {
		t.Fatal(err)
	}

	// Check that the buffer has been wiped.
	if !bytes.Equal(data, make([]byte, 16)) {
		t.Error("data buffer was not wiped")
	}

	// Verify the length of the ciphertext is correct.
	if len(e.ciphertext) != len(data)+Overhead {
		t.Error("ciphertext has unexpected length;", len(e.ciphertext))
	}

	// Attempt with an empty data slice.
	data = make([]byte, 0)
	_, err = NewEnclave(data)
	if err != ErrNullEnclave {
		t.Error("expected ErrNullEnclave; got", err)
	}
}

func TestSeal(t *testing.T) {
	// Create a new buffer for testing with.
	b, err := NewBuffer(32)
	if err != nil {
		t.Fatal(err)
	}

	// Encrypt it into an Enclave.
	e, err := Seal(b)
	if err != nil {
		t.Fatal(err)
	}

	// Do a sanity check on the length of the ciphertext.
	if len(e.ciphertext) != 32+Overhead {
		t.Error("ciphertext has unexpected length:", len(e.ciphertext))
	}

	// Check that the buffer was destroyed.
	if b.alive {
		t.Error("buffer was not consumed")
	}

	// Decrypt the enclave into a new buffer.
	buf, err := Open(e)
	if err != nil {
		t.Fatal(err)
	}

	// Check that the decrypted data is correct.
	if !bytes.Equal(buf.Data(), make([]byte, 32)) {
		t.Error("decrypted data does not match original")
	}

	// Attempt sealing the destroyed buffer.
	e, err = Seal(b)
	if err != ErrBufferExpired {
		t.Error("expected ErrBufferExpired; got", err)
	}
	if e != nil {
		t.Error("expected nil enclave in error case")
	}

	// Destroy the hanging buffer.
	buf.Destroy()
}

func TestOpen(t *testing.T) {
	// Initialize an enclave to test on.
	data := []byte("yellow submarine")
	e, err := NewEnclave(data)
	if err != nil {
		t.Fatal(err)
	}

	// Open it.
	buf, err := Open(e)
	if err != nil {
		t.Fatal(err)
	}

	// Sanity check the output.
	if !bytes.Equal(buf.Data(), []byte("yellow submarine")) {
		t.Error("decrypted data does not match original")
	}
	buf.Destroy()

	// Modify the ciphertext to trigger an error case.
	for i := range e.ciphertext {
		e.ciphertext[i] = 0xdb
	}

	// Check for the error.
	buf, err = Open(e)
	if err != ErrDecryptionFailed {
		t.Error("expected decryption error; got", err)
	}
	if buf != nil {
		t.Error("expected nil buffer in error case")
	}
}

func TestEnclaveSize(t *testing.T) {
	if EnclaveSize(&Enclave{ciphertext: make([]byte, 1234)}) != 1234-Overhead {
		t.Error("invalid enclave size")
	}
	if EnclaveSize(nil) != 0 {
		t.Error("nil enclave should have zero size")
	}
}

func TestWipeEnclave(t *testing.T) {
	e, err := NewEnclave([]byte("yellow submarine"))
	if err != nil {
		t.Fatal(err)
	}

	// Keep a reference to the backing array so we can inspect it after the wipe.
	ciphertext := e.ciphertext
	if bytes.Equal(ciphertext, make([]byte, len(ciphertext))) {
		t.Fatal("ciphertext is zero before wipe")
	}

	WipeEnclave(e)

	// Check that the ciphertext was zeroed in place and released.
	if !bytes.Equal(ciphertext, make([]byte, len(ciphertext))) {
		t.Error("ciphertext was not wiped")
	}
	if e.ciphertext != nil {
		t.Error("ciphertext was not released")
	}
	if EnclaveSize(e) != 0 {
		t.Error("expected zero size; got", EnclaveSize(e))
	}

	// Opening a wiped enclave must fail cleanly.
	buf, err := Open(e)
	if err != ErrEnclaveExpired {
		t.Error("expected ErrEnclaveExpired; got", err)
	}
	if buf != nil {
		t.Error("expected nil buffer in error case")
	}

	// Wiping again, or wiping nil, is a no-op.
	WipeEnclave(e)
	WipeEnclave(nil)
	if _, err := Open(e); err != ErrEnclaveExpired {
		t.Error("expected ErrEnclaveExpired after second wipe; got", err)
	}
}

// TestEnclaveWiped checks the state query on the core type.
func TestEnclaveWiped(t *testing.T) {
	e, err := NewEnclave([]byte("yellow submarine"))
	if err != nil {
		t.Fatal(err)
	}
	if EnclaveWiped(e) {
		t.Error("a fresh enclave reports that it is wiped")
	}

	WipeEnclave(e)
	if !EnclaveWiped(e) {
		t.Error("a wiped enclave reports that it is not wiped")
	}

	if !EnclaveWiped(nil) {
		t.Error("a nil enclave reports that it is not wiped")
	}
	if !EnclaveWiped(new(Enclave)) {
		t.Error("a zero-value enclave reports that it is not wiped")
	}
}

// TestOpenNilEnclave checks that opening a nil Enclave is refused with an
// error and does not panic.
func TestOpenNilEnclave(t *testing.T) {
	b, err := Open(nil)
	if err != ErrNullEnclave {
		t.Errorf("Open(nil) error = %v, want ErrNullEnclave", err)
	}
	if b != nil {
		t.Error("Open(nil) returned a buffer")
	}
	if got := EnclaveSize(nil); got != 0 {
		t.Errorf("EnclaveSize(nil) = %d, want 0", got)
	}
}

// trackedEnclaves returns how many Enclaves are in the set that Purge wipes.
func trackedEnclaves() int {
	enclavesMu.Lock()
	defer enclavesMu.Unlock()
	return len(enclaves)
}

// TestPurgeWipesEnclaves checks that Purge wipes every Enclave sealed before
// it, zeroing the ciphertext in place, and leaves alone one sealed afterwards.
func TestPurgeWipesEnclaves(t *testing.T) {
	const count = 5
	sealed := make([]*Enclave, count)
	ciphertexts := make([][]byte, count)
	for i := range sealed {
		e, err := NewEnclave([]byte("yellow submarine"))
		if err != nil {
			t.Fatal(err)
		}
		sealed[i] = e
		// Keep hold of the backing array so the wipe can be observed.
		ciphertexts[i] = e.ciphertext
	}

	// One wiped by hand before the purge must not trouble it.
	WipeEnclave(sealed[0])

	Purge()

	for i, e := range sealed {
		if !EnclaveWiped(e) {
			t.Errorf("enclave %d is not wiped after Purge", i)
		}
		if !bytes.Equal(ciphertexts[i], make([]byte, len(ciphertexts[i]))) {
			t.Errorf("enclave %d: ciphertext was not zeroed in place", i)
		}
		if _, err := Open(e); err != ErrEnclaveExpired {
			t.Errorf("enclave %d: Open after Purge = %v, want ErrEnclaveExpired", i, err)
		}
	}
	if got := trackedEnclaves(); got != 0 {
		t.Errorf("%d enclaves are still tracked after Purge, want 0", got)
	}

	after, err := NewEnclave([]byte("yellow submarine"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Open(after)
	if err != nil {
		t.Fatalf("an Enclave sealed after Purge could not be opened: %v", err)
	}
	if !bytes.Equal(b.Data(), []byte("yellow submarine")) {
		t.Error("an Enclave sealed after Purge opened to the wrong data")
	}
	b.Destroy()

	// A second purge wipes that one too.
	Purge()
	if !EnclaveWiped(after) {
		t.Error("the later Enclave is not wiped after a second Purge")
	}
}

// TestEnclaveTrackingDoesNotKeepEnclavesAlive checks that the set Purge works
// from holds its Enclaves weakly: once the program drops its last reference,
// the garbage collector frees the Enclave and its entry goes with it. A set of
// ordinary pointers would grow for the life of the process.
func TestEnclaveTrackingDoesNotKeepEnclavesAlive(t *testing.T) {
	Purge() // start from an empty set
	if got := trackedEnclaves(); got != 0 {
		t.Fatalf("%d enclaves are tracked after Purge, want 0", got)
	}

	const count = 200
	func() {
		for range count {
			if _, err := NewEnclave([]byte("yellow submarine")); err != nil {
				t.Fatal(err)
			}
		}
	}()
	if got := trackedEnclaves(); got == 0 {
		t.Fatal("no enclaves are tracked after sealing some")
	}

	// Entries are dropped by cleanups that run after a collection, on another
	// goroutine, so give them a little time.
	deadline := time.Now().Add(10 * time.Second)
	for trackedEnclaves() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d unreachable enclaves are still tracked after 10 seconds of collections", trackedEnclaves(), count)
		}
		runtime.GC()
		time.Sleep(10 * time.Millisecond)
	}

	// One that is still referenced must stay tracked through a collection.
	held, err := NewEnclave([]byte("yellow submarine"))
	if err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	runtime.GC()
	if got := trackedEnclaves(); got != 1 {
		t.Errorf("%d enclaves are tracked while one is still referenced, want 1", got)
	}
	Purge()
	if !EnclaveWiped(held) {
		t.Error("the referenced Enclave was not wiped by Purge")
	}
}

// TestOpenInvalidCiphertext checks that an Enclave whose ciphertext is too
// short to hold any data is refused with an error and without a panic. Open
// holds the Enclave's lock, and a panic there would purge the session, which
// needs that lock.
func TestOpenInvalidCiphertext(t *testing.T) {
	for _, length := range []int{0, 1, Overhead - 1, Overhead} {
		e := &Enclave{ciphertext: make([]byte, length)}
		b, err := Open(e)
		if err != errInvalidCiphertext {
			t.Errorf("ciphertext of %d bytes: Open error = %v, want errInvalidCiphertext", length, err)
		}
		if b != nil {
			t.Errorf("ciphertext of %d bytes: Open returned a buffer", length)
		}
	}
}
