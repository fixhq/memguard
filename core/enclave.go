package core

import (
	"errors"
	"sync"
)

var (
	key    = &Coffer{}
	keyMtx = sync.Mutex{}
)

// getOrCreateKey returns the session key, creating it first if there is none. It returns an error, and does not panic, when the key cannot be created: it holds the key mutex, and a panic purges the session, which needs that mutex.
func getOrCreateKey() (*Coffer, error) {
	keyMtx.Lock()
	defer keyMtx.Unlock()

	if key.Destroyed() {
		fresh, err := newCoffer()
		if err != nil {
			return nil, err
		}
		key = fresh
	}

	return key, nil
}

func getKey() *Coffer {
	keyMtx.Lock()
	defer keyMtx.Unlock()

	return key
}

// ErrNullEnclave is returned when attempting to construct an enclave of size less than one.
var ErrNullEnclave = errors.New("<memguard::core::ErrNullEnclave> enclave size must be greater than zero")

// ErrEnclaveExpired is returned when attempting to open an enclave that has been wiped.
var ErrEnclaveExpired = errors.New("<memguard::core::ErrEnclaveExpired> enclave has been wiped and can no longer be used")

/*
Enclave is a sealed and encrypted container for sensitive data.
*/
type Enclave struct {
	ciphertext []byte
	mu         sync.RWMutex // Guards ciphertext against WipeEnclave.
}

/*
NewEnclave is a raw constructor for the Enclave object. The given buffer is wiped after the enclave is created.
*/
func NewEnclave(buf []byte) (*Enclave, error) {
	// Return an error if length < 1.
	if len(buf) < 1 {
		return nil, ErrNullEnclave
	}

	// Create a new Enclave.
	e := new(Enclave)

	// Get a view of the key.
	//
	// Nothing from here to the end of the function may panic. Seal calls it with the source Buffer's lock held, and a panic purges the session, which needs that lock. Failures are returned, and the caller panics once it holds no lock.
	sessionKey, err := getOrCreateKey()
	if err != nil {
		return nil, err
	}
	k, err := sessionKey.View()
	if err != nil {
		return nil, err
	}

	// Encrypt the plaintext.
	ciphertext, err := Encrypt(buf, k.Data())

	// Destroy our copy of the key, whether or not the encryption worked.
	if discardErr := k.discard(); err == nil {
		err = discardErr
	}
	if err != nil {
		return nil, err
	}
	e.ciphertext = ciphertext

	// Wipe the given buffer.
	Wipe(buf)

	return e, nil
}

/*
Seal consumes a given Buffer object and returns its data secured and encrypted inside an Enclave. The given Buffer is destroyed after the Enclave is created.
*/
func Seal(b *Buffer) (*Enclave, error) {
	// Check if the Buffer has been destroyed.
	if !b.Alive() {
		return nil, ErrBufferExpired
	}

	b.Melt() // Make the buffer mutable so that we can wipe it.

	// Construct the Enclave from the Buffer's data.
	e, err := func() (*Enclave, error) {
		b.Lock() // Attain a write lock since NewEnclave wipes the buffer.
		defer b.Unlock()
		return NewEnclave(b.Data())
	}()
	if err != nil {
		return nil, err
	}

	// Destroy the Buffer object.
	b.Destroy()

	// Return the newly created Enclave.
	return e, nil
}

/*
Open decrypts an Enclave and puts the contents into a Buffer object. The given Enclave is left untouched and may be reused.

The Buffer object should be destroyed after the contents are no longer needed.
*/
func Open(e *Enclave) (*Buffer, error) {
	if e == nil {
		return nil, ErrNullEnclave
	}

	// Hold a read lock so the ciphertext cannot be wiped mid-decrypt.
	e.mu.RLock()
	defer e.mu.RUnlock()

	// WipeEnclave leaves a nil ciphertext behind.
	if e.ciphertext == nil {
		return nil, ErrEnclaveExpired
	}

	// Allocate a secure Buffer to hold the decrypted data.
	b, err := NewBuffer(len(e.ciphertext) - Overhead)
	if err != nil {
		Panic("<memguard:core> ciphertext has invalid length") // ciphertext has invalid length
	}

	// Grab a view of the key.
	sessionKey, err := getOrCreateKey()
	if err != nil {
		b.Destroy()
		return nil, err
	}
	k, err := sessionKey.View()
	if err != nil {
		b.Destroy()
		return nil, err
	}

	// Decrypt the enclave into the buffer we created.
	_, err = Decrypt(e.ciphertext, k.Data(), b.Data())
	if err != nil {
		k.Destroy()
		b.Destroy()
		return nil, err
	}

	// Destroy our copy of the key.
	k.Destroy()

	// Return the contents of the Enclave inside a Buffer.
	return b, nil
}

/*
EnclaveSize returns the number of bytes of plaintext data stored inside an Enclave. A wiped Enclave has a size of zero.
*/
func EnclaveSize(e *Enclave) int {
	if e == nil {
		return 0
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.ciphertext == nil {
		return 0
	}
	return len(e.ciphertext) - Overhead
}

/*
WipeEnclave overwrites the ciphertext inside an Enclave with zeroes and releases it. The Enclave can no longer be opened; Open will return ErrEnclaveExpired.

It is safe to call more than once and concurrently with Open. Buffers that were already returned by Open are not affected.

What this does and does not promise: the ciphertext is an ordinary Go heap slice, not locked or guarded memory like a Buffer. WipeEnclave zeroes it where it lives in memory. It cannot reach a copy the operating system has already written to swap. And zeroing in place is complete only because the Go garbage collector does not move heap objects, which is how the runtime behaves today and not something the language guarantees.
*/
func WipeEnclave(e *Enclave) {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	Wipe(e.ciphertext)
	e.ciphertext = nil
}

/*
EnclaveWiped reports whether an Enclave has been wiped and can no longer be opened. A nil Enclave holds nothing and counts as wiped.

The answer can be out of date by the time it is used if another goroutine may wipe the Enclave. Open returns ErrEnclaveExpired in that case, so check its error as well.
*/
func EnclaveWiped(e *Enclave) bool {
	if e == nil {
		return true
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.ciphertext == nil
}
