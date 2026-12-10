package memguard

import (
	"bytes"
	"sync"
	"testing"

	"github.com/fixhq/memguard/core"
)

func TestNewEnclave(t *testing.T) {
	e := NewEnclave([]byte("yellow submarine"))
	if e == nil {
		t.Fatal("got nil enclave")
	}
	data, err := e.Open()
	if err != nil {
		t.Fatal("unexpected error:", err)
	}
	if !bytes.Equal(data.Bytes(), []byte("yellow submarine")) {
		t.Error("data doesn't match input")
	}
	data.Destroy()
	e = NewEnclave([]byte{})
	if e != nil {
		t.Error("enclave should be nil")
	}
}

func TestNewEnclaveRandom(t *testing.T) {
	e := NewEnclaveRandom(32)
	if e == nil {
		t.Fatal("got nil enclave")
	}
	data, err := e.Open()
	if err != nil {
		t.Fatal("unexpected error:", err)
	}
	if len(data.Bytes()) != 32 || cap(data.Bytes()) != 32 {
		t.Error("buffer sizes incorrect")
	}
	if bytes.Equal(data.Bytes(), make([]byte, 32)) {
		t.Error("buffer not randomized")
	}
	data.Destroy()
	e = NewEnclaveRandom(0)
	if e != nil {
		t.Error("should be nil")
	}
}

func TestOpen(t *testing.T) {
	e := NewEnclave([]byte("yellow submarine"))
	if e == nil {
		t.Fatal("got nil enclave")
	}
	b, err := e.Open()
	if err != nil {
		t.Fatal("unexpected error;", err)
	}
	if b == nil {
		t.Error("buffer should not be nil")
	}
	if e.Size() != b.Size() {
		t.Error("sizes don't match")
	}
	if !bytes.Equal(b.Bytes(), []byte("yellow submarine")) {
		t.Error("data does not match")
	}
	Purge() // reset the session, which wipes the enclave
	b, err = e.Open()
	if err != core.ErrEnclaveExpired {
		t.Error("expected ErrEnclaveExpired; got", err)
	}
	if b != nil {
		t.Error("buffer should be nil")
	}
	e = NewEnclaveRandom(0)
	if !panics(func() {
		_, _ = e.Open()
	}) {
		t.Error("func should panic on nil enclave")
	}
}

func TestEnclaveWipe(t *testing.T) {
	e := NewEnclave([]byte("yellow submarine"))
	if e == nil {
		t.Fatal("got nil enclave")
	}
	e.Wipe()
	if e.Size() != 0 {
		t.Error("expected zero size; got", e.Size())
	}

	// Opening a wiped enclave returns an error instead of panicking.
	b, err := e.Open()
	if err != core.ErrEnclaveExpired {
		t.Error("expected ErrEnclaveExpired; got", err)
	}
	if b != nil {
		t.Error("buffer should be nil")
	}

	// Wiping twice, or wiping nil, is fine.
	e.Wipe()
	var n *Enclave
	n.Wipe()
	if n.Size() != 0 {
		t.Error("nil enclave should have zero size")
	}
}

func TestEnclaveWipeConcurrent(t *testing.T) {
	data := []byte("yellow submarine")
	for i := 0; i < 100; i++ {
		e := NewEnclave(bytes.Clone(data))
		if e == nil {
			t.Fatal("got nil enclave")
		}

		var wg sync.WaitGroup
		for j := 0; j < 4; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				// Each reader gets either the plaintext or a clean error.
				b, err := e.Open()
				if err != nil {
					if err != core.ErrEnclaveExpired {
						t.Error("unexpected error:", err)
					}
					return
				}
				defer b.Destroy()
				if !bytes.Equal(b.Bytes(), data) {
					t.Error("data does not match")
				}
			}()
		}
		for j := 0; j < 2; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				e.Wipe()
			}()
		}
		wg.Wait()

		if _, err := e.Open(); err != core.ErrEnclaveExpired {
			t.Fatal("expected ErrEnclaveExpired; got", err)
		}
	}
}

func panics(fn func()) (panicked bool) {
	defer func() {
		panicked = (recover() != nil)
	}()
	fn()
	return
}

// TestEnclaveIsWiped checks the state query against every way an Enclave can
// come to hold nothing, and that it never reports a live Enclave as wiped.
func TestEnclaveIsWiped(t *testing.T) {
	e := NewEnclave([]byte("yellow submarine"))
	if e == nil {
		t.Fatal("got nil enclave")
	}
	if e.IsWiped() {
		t.Error("a fresh enclave reports that it is wiped")
	}

	// Opening an enclave does not wipe it.
	b, err := e.Open()
	if err != nil {
		t.Fatal(err)
	}
	b.Destroy()
	if e.IsWiped() {
		t.Error("an enclave reports that it is wiped after being opened")
	}

	e.Wipe()
	if !e.IsWiped() {
		t.Error("a wiped enclave reports that it is not wiped")
	}
	e.Wipe()
	if !e.IsWiped() {
		t.Error("an enclave wiped twice reports that it is not wiped")
	}

	// Enclaves that hold nothing count as wiped: a nil pointer, the zero value,
	// and what the constructors return for empty input.
	var none *Enclave
	if !none.IsWiped() {
		t.Error("a nil enclave reports that it is not wiped")
	}
	if !new(Enclave).IsWiped() {
		t.Error("a zero-value enclave reports that it is not wiped")
	}
	if !NewEnclave(nil).IsWiped() {
		t.Error("the nil enclave returned for empty input reports that it is not wiped")
	}

	// Purge wipes every enclave sealed before it, as well as replacing the key.
	purged := NewEnclave([]byte("yellow submarine"))
	Purge()
	if !purged.IsWiped() {
		t.Error("an enclave reports that it is not wiped after Purge")
	}
	if _, err := purged.Open(); err != core.ErrEnclaveExpired {
		t.Errorf("Open after Purge = %v, want ErrEnclaveExpired", err)
	}

	// An enclave sealed after the purge is not affected by it.
	fresh := NewEnclave([]byte("yellow submarine"))
	if fresh.IsWiped() {
		t.Error("an enclave sealed after Purge reports that it is wiped")
	}
	fresh.Wipe()
}

// TestEnclaveIsWipedConcurrent checks that IsWiped is safe to call while other
// goroutines open and wipe the same Enclave, and that it never goes back from
// wiped to not wiped. Run with the race detector to make the first part count.
func TestEnclaveIsWipedConcurrent(t *testing.T) {
	e := NewEnclave([]byte("yellow submarine"))
	if e == nil {
		t.Fatal("got nil enclave")
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			seenWiped := false
			for range 200 {
				wiped := e.IsWiped()
				if seenWiped && !wiped {
					t.Error("IsWiped went from true back to false")
					return
				}
				seenWiped = wiped

				b, err := e.Open()
				switch err {
				case nil:
					b.Destroy()
				case core.ErrEnclaveExpired:
					if !e.IsWiped() {
						t.Error("Open reported a wiped enclave but IsWiped is false")
						return
					}
				default:
					t.Errorf("Open() = %v", err)
					return
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		e.Wipe()
	}()
	wg.Wait()

	if !e.IsWiped() {
		t.Error("the enclave is not wiped after Wipe returned")
	}
}
