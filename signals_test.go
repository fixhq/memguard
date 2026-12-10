//go:build !windows

package memguard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"
)

// signalHelper marks the second copy of the test binary that installs the
// handler and signals itself.
const signalHelper = "MEMGUARD_TEST_SIGNAL_HELPER"

// signalHandlerRan is printed by the handler, so the parent can tell an exit
// through the handler from any other exit with the same status.
const signalHandlerRan = "HANDLER RAN FOR"

// signalSelfAndWait sends this process a signal and then waits. The handler is
// expected to end the process with status 1 well before the wait runs out. If
// it does not, the helper ends with a different status.
func signalSelfAndWait(sig os.Signal) {
	process, err := os.FindProcess(os.Getpid())
	if err != nil {
		fmt.Println("find own process:", err)
		os.Exit(3)
	}
	if err := process.Signal(sig); err != nil {
		fmt.Println("signal own process:", err)
		os.Exit(3)
	}
	time.Sleep(10 * time.Second)
	fmt.Println("the signal did not end the process")
	os.Exit(4)
}

// runSignalHelper starts a second copy of the test binary for the named test
// and returns its exit status and output. It fails the test if the helper does
// not finish in time or exits cleanly.
func runSignalHelper(t *testing.T, test string) (status int, output []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	helper := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+test+"$", "-test.count=1")
	helper.Env = append(os.Environ(), signalHelper+"=1")
	output, err := helper.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("the helper did not finish within 30 seconds\n%s", output)
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("the helper ended with %v, want a non-zero exit\n%s", err, output)
	}
	return exit.ExitCode(), output
}

// TestCatchSignal checks that a named signal runs the handler with that signal
// and then ends the process with status 1.
func TestCatchSignal(t *testing.T) {
	if os.Getenv(signalHelper) == "1" {
		CatchSignal(func(s os.Signal) {
			fmt.Println(signalHandlerRan, s)
		}, os.Interrupt, syscall.SIGTERM)
		signalSelfAndWait(syscall.SIGTERM)
		return
	}

	status, output := runSignalHelper(t, "TestCatchSignal")
	if status != 1 {
		// A status of -1 means the signal killed the process outright.
		t.Errorf("exit status = %d, want 1\n%s", status, output)
	}
	if want := signalHandlerRan + " " + syscall.SIGTERM.String(); !bytes.Contains(output, []byte(want)) {
		t.Errorf("output does not contain %q, so the handler did not run for the signal sent\n%s", want, output)
	}
}

// TestCatchSignalIgnoresUnnamedSignals checks that a signal which was not
// named does not go through the handler. SIGURG is the one that matters: the
// Go runtime sends it to the process continually, and its default action is to
// do nothing. The helper stays busy long enough to be preempted many times.
func TestCatchSignalIgnoresUnnamedSignals(t *testing.T) {
	if os.Getenv(signalHelper) == "1" {
		CatchSignal(func(s os.Signal) {
			fmt.Println(signalHandlerRan, s)
		}, os.Interrupt)

		process, err := os.FindProcess(os.Getpid())
		if err != nil {
			fmt.Println("find own process:", err)
			os.Exit(3)
		}
		if err := process.Signal(syscall.SIGURG); err != nil {
			fmt.Println("signal own process:", err)
			os.Exit(3)
		}
		busyUntil := time.Now().Add(2 * time.Second)
		for total := 0; time.Now().Before(busyUntil); total++ {
			_ = total
		}
		fmt.Println("SURVIVED")
		os.Exit(5)
	}

	status, output := runSignalHelper(t, "TestCatchSignalIgnoresUnnamedSignals")
	if status != 5 || !bytes.Contains(output, []byte("SURVIVED")) {
		t.Errorf("exit status = %d, want 5: the process should outlive SIGURG and two seconds of work\n%s", status, output)
	}
	if bytes.Contains(output, []byte(signalHandlerRan)) {
		t.Errorf("the handler ran for a signal that was not named\n%s", output)
	}
}

// TestCatchInterrupt checks that CatchInterrupt ends the process with status 1
// on an interrupt.
func TestCatchInterrupt(t *testing.T) {
	if os.Getenv(signalHelper) == "1" {
		CatchInterrupt()
		signalSelfAndWait(os.Interrupt)
		return
	}

	status, output := runSignalHelper(t, "TestCatchInterrupt")
	if status != 1 {
		// A status of -1 means the signal killed the process outright.
		t.Errorf("exit status = %d, want 1\n%s", status, output)
	}
}

// TestCatchSignalRefusesMissingArguments checks that CatchSignal panics at
// setup when it is given no signals or no handler, instead of installing
// something that ends the process later. Each case runs in a second copy of
// the test binary, because the panic purges the session.
func TestCatchSignalRefusesMissingArguments(t *testing.T) {
	cases := []struct {
		name string
		call func()
		want string
	}{
		{
			name: "no signals",
			call: func() { CatchSignal(func(os.Signal) {}) },
			want: "no signals were given",
		},
		{
			name: "nil handler",
			call: func() { CatchSignal(nil, os.Interrupt) },
			want: "the handler function is nil",
		},
	}

	if os.Getenv(signalHelper) == "1" {
		for _, tc := range cases {
			if tc.name == os.Getenv(signalHelper+"_CASE") {
				tc.call()
				fmt.Println("RETURNED WITHOUT A PANIC")
				os.Exit(0)
			}
		}
		fmt.Println("unknown case")
		os.Exit(3)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(signalHelper+"_CASE", tc.name)
			status, output := runSignalHelper(t, "TestCatchSignalRefusesMissingArguments")
			if status != 2 {
				t.Errorf("exit status = %d, want 2 (a Go panic)\n%s", status, output)
			}
			if !strings.Contains(string(output), "panic: ") || !strings.Contains(string(output), tc.want) {
				t.Errorf("output does not show a panic containing %q\n%s", tc.want, output)
			}
		})
	}
}

// TestCatchSignalLaterCallReplacesSignals checks that a second call replaces
// the first call's signals as well as its function, and that the program's own
// signal channels are left alone.
//
// The helper registers its own channel for SIGUSR1 first, so that signal is
// never fatal. It then names SIGUSR1 in one CatchSignal call and only SIGUSR2
// in a second. A SIGUSR1 sent after that must reach the helper's own channel
// and must not run either function. A SIGUSR2 must then run the second
// function and end the process with status 1.
func TestCatchSignalLaterCallReplacesSignals(t *testing.T) {
	if os.Getenv(signalHelper) == "1" {
		own := make(chan os.Signal, 1)
		signal.Notify(own, syscall.SIGUSR1)

		CatchSignal(func(s os.Signal) { fmt.Println("FIRST", signalHandlerRan, s) }, syscall.SIGUSR1)
		CatchSignal(func(s os.Signal) { fmt.Println("SECOND", signalHandlerRan, s) }, syscall.SIGUSR2)

		process, err := os.FindProcess(os.Getpid())
		if err != nil {
			fmt.Println("find own process:", err)
			os.Exit(3)
		}
		if err := process.Signal(syscall.SIGUSR1); err != nil {
			fmt.Println("signal own process:", err)
			os.Exit(3)
		}
		select {
		case s := <-own:
			fmt.Println("OWN CHANNEL RECEIVED", s)
		case <-time.After(5 * time.Second):
			fmt.Println("the program's own channel received nothing")
			os.Exit(6)
		}
		// Give a wrongly-kept registration time to end the process.
		time.Sleep(500 * time.Millisecond)
		fmt.Println("SURVIVED THE FIRST CALL'S SIGNAL")

		signalSelfAndWait(syscall.SIGUSR2)
		return
	}

	status, output := runSignalHelper(t, "TestCatchSignalLaterCallReplacesSignals")
	if status != 1 {
		t.Errorf("exit status = %d, want 1 from the second function\n%s", status, output)
	}
	for _, want := range []string{
		"OWN CHANNEL RECEIVED " + syscall.SIGUSR1.String(),
		"SURVIVED THE FIRST CALL'S SIGNAL",
		"SECOND " + signalHandlerRan + " " + syscall.SIGUSR2.String(),
	} {
		if !bytes.Contains(output, []byte(want)) {
			t.Errorf("output does not contain %q\n%s", want, output)
		}
	}
	if bytes.Contains(output, []byte("FIRST "+signalHandlerRan)) {
		t.Errorf("the first call's function ran\n%s", output)
	}
	if bytes.Contains(output, []byte(signalHandlerRan+" "+syscall.SIGUSR1.String())) {
		t.Errorf("a function ran for a signal only the first call named\n%s", output)
	}
}

// TestCatchSignalSharedSignalStaysCaught checks the other half of replacement:
// a signal named in both calls is still caught, by the second function.
func TestCatchSignalSharedSignalStaysCaught(t *testing.T) {
	if os.Getenv(signalHelper) == "1" {
		CatchSignal(func(s os.Signal) { fmt.Println("FIRST", signalHandlerRan, s) }, syscall.SIGUSR1, syscall.SIGTERM)
		CatchSignal(func(s os.Signal) { fmt.Println("SECOND", signalHandlerRan, s) }, syscall.SIGTERM)
		signalSelfAndWait(syscall.SIGTERM)
		return
	}

	status, output := runSignalHelper(t, "TestCatchSignalSharedSignalStaysCaught")
	if status != 1 {
		t.Errorf("exit status = %d, want 1\n%s", status, output)
	}
	if want := "SECOND " + signalHandlerRan + " " + syscall.SIGTERM.String(); !bytes.Contains(output, []byte(want)) {
		t.Errorf("output does not contain %q\n%s", want, output)
	}
	if bytes.Contains(output, []byte("FIRST "+signalHandlerRan)) {
		t.Errorf("the first call's function ran\n%s", output)
	}
}
