package core

import (
	"bytes"
	"math/rand/v2"
	"runtime/pprof"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNewCoffer(t *testing.T) {
	s := NewCoffer()

	// Attain a lock to halt the verify & rekey cycle.
	s.Lock()

	// Verify that fields are not nil.
	if s.left == nil || s.right == nil {
		t.Error("one or more fields are not initialized")
	}

	// Verify that fields are the expected sizes.
	if len(s.left.Data()) != 32 {
		t.Error("left side has unexpected lengths")
	}
	if len(s.right.Data()) != 32 {
		t.Error("right size has unexpected lengths")
	}

	// Verify that the data fields are not zeroed.
	if bytes.Equal(s.left.Data(), make([]byte, 32)) {
		t.Error("left side is zeroed")
	}
	if bytes.Equal(s.right.Data(), make([]byte, 32)) {
		t.Error("right side is zeroed")
	}

	s.Unlock() // Release mutex to allow destruction.
	if err := s.Destroy(); err != nil {
		t.Error(err)
	}
}

func TestCofferInit(t *testing.T) {
	s := NewCoffer()

	// Get the value stored inside.
	view, err := s.View()
	if err != nil {
		t.Fatal("unexpected error")
	}
	value := make([]byte, 32)
	copy(value, view.Data())
	view.Destroy()

	// Re-init the buffer with a new value.
	if err := s.Init(); err != nil {
		t.Error("unexpected error;", err)
	}

	// Get the new value stored inside.
	view, err = s.View()
	if err != nil {
		t.Fatal("unexpected error")
	}
	newValue := make([]byte, 32)
	copy(newValue, view.Data())
	view.Destroy()

	// Compare them.
	if bytes.Equal(value, newValue) {
		t.Error("value was not refreshed")
	}

	if err := s.Destroy(); err != nil {
		t.Error(err)
	}

	// Check error condition.
	if err := s.Init(); err != ErrCofferExpired {
		t.Error("expected ErrCofferExpired; got", err)
	}
}

func TestCofferView(t *testing.T) {
	s := NewCoffer()

	// Get the value stored inside.
	view, err := s.View()
	if err != nil {
		t.Fatal("unexpected error")
	}
	if view == nil {
		t.Fatal("returned object is nil")
	}

	// Some sanity checks on the inner value.
	if view.Data() == nil || len(view.Data()) != 32 {
		t.Error("unexpected data; got", view.Data())
	}
	if bytes.Equal(view.Data(), make([]byte, 32)) {
		t.Error("value inside coffer is zero")
	}

	// Destroy our temporary view of the coffer's contents.
	view.Destroy()

	if err := s.Destroy(); err != nil {
		t.Error(err)
	}

	// Check error condition.
	view, err = s.View()
	if err != ErrCofferExpired {
		t.Error("expected ErrCofferExpired; got", err)
	}
	if view != nil {
		t.Error("expected nil buffer object")
	}
}

func TestCofferRekey(t *testing.T) {
	s := NewCoffer()

	// remember the value stored inside
	view, err := s.View()
	if err != nil {
		t.Fatal("unexpected error;", err)
	}
	orgValue := make([]byte, 32)
	copy(orgValue, view.Data())
	view.Destroy()

	// remember the value of the partitions
	left := make([]byte, 32)
	right := make([]byte, 32)
	s.Lock() // halt re-key cycle
	copy(left, s.left.Data())
	copy(right, s.right.Data())
	s.Unlock() // un-halt re-key cycle

	if err := s.Rekey(); err != nil {
		t.Error(err)
	}

	view, err = s.View()
	if err != nil {
		t.Fatal("unexpected error;", err)
	}
	newValue := make([]byte, 32)
	copy(newValue, view.Data())
	view.Destroy()

	if !bytes.Equal(orgValue, newValue) {
		t.Error("value inside coffer changed!!")
	}

	if bytes.Equal(left, s.left.Data()) || bytes.Equal(right, s.right.Data()) {
		t.Error("partition values did not change")
	}

	if err := s.Destroy(); err != nil {
		t.Error(err)
	}

	if err := s.Rekey(); err != ErrCofferExpired {
		t.Error("expected ErrCofferExpired; got", err)
	}
}

func TestCofferDestroy(t *testing.T) {
	s := NewCoffer()
	if err := s.Destroy(); err != nil {
		t.Error(err)
	}

	// Check metadata flags.
	if !s.Destroyed() {
		t.Error("expected destroyed")
	}

	// Check both partitions are destroyed.
	if s.left.alive || s.right.alive {
		t.Error("some partition not destroyed")
	}
}

func TestCofferConcurrent(t *testing.T) {
	testConcurrency := 10
	testDuration := 2 * time.Second

	funcs := []func(s *Coffer) error{
		func(s *Coffer) error {
			return s.Rekey()
		},
		func(s *Coffer) error {
			b, err := s.View()
			if err != nil {
				return err
			}
			// Destroy the view. Leaving each one alive would lock a page per
			// call until the process ran out of lockable memory.
			b.Destroy()
			return nil
		},
	}
	wg := &sync.WaitGroup{}

	s := NewCoffer()
	defer func() {
		if err := s.Destroy(); err != nil {
			t.Error(err)
		}
	}()

	start := time.Now()

	for range testConcurrency {
		wg.Add(1)
		go func(t *testing.T) {
			defer wg.Done()
			defer func() {
				// With the views destroyed there is no reason to run out of
				// lockable memory, so a panic here is a failure.
				if r := recover(); r != nil {
					t.Errorf("panic in a worker: %v", r)
				}
			}()
			fIndex := rand.IntN(len(funcs))
			for time.Since(start) < testDuration {
				err := funcs[fIndex](s)
				if err != nil && err != ErrCofferExpired {
					t.Errorf("unexpected error: %v", err)
				}
			}
		}(t)
	}

	wg.Wait()
}

// TestRekeyGoroutineName pins the name of the goroutine every Coffer runs.
// Programs that check for leaked goroutines list it by name, so renaming the
// method, or turning it back into a function literal, breaks their tests. If
// this fails, the README's "Background goroutines" section and those programs
// need the new name.
func TestRekeyGoroutineName(t *testing.T) {
	const want = "github.com/fixhq/memguard/core.(*Coffer).rekeyLoop"

	s := NewCoffer()
	defer func() {
		if err := s.Destroy(); err != nil {
			t.Error(err)
		}
	}()

	// The goroutine has been created but may not have run yet, and it shows up
	// under its name only once it is waiting in its loop. Give it a moment.
	deadline := time.Now().Add(5 * time.Second)
	for {
		var profile strings.Builder
		if err := pprof.Lookup("goroutine").WriteTo(&profile, 1); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(profile.String(), want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no goroutine named %q appeared within 5 seconds\n%s", want, profile.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}
