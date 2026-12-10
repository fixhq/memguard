//go:build windows

package memguard

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// windowsSignalHelper names the handler a second copy of the test binary
// installs before it waits to be interrupted.
const windowsSignalHelper = "MEMGUARD_TEST_WINDOWS_SIGNAL_HELPER"

// The helper prints these so the parent knows when the handler is installed
// and whether it ran.
const (
	windowsSignalReady      = "HANDLER INSTALLED"
	windowsSignalHandlerRan = "HANDLER RAN FOR"
)

// runWindowsSignalHelper installs the named handler, reports that it is ready,
// and waits to be interrupted. The handler is expected to end the process with
// status 1. If nothing arrives, the helper ends with a different status.
func runWindowsSignalHelper(which string) {
	switch which {
	case "CatchSignal":
		CatchSignal(func(s os.Signal) {
			fmt.Println(windowsSignalHandlerRan, s)
		}, os.Interrupt)
	case "CatchInterrupt":
		CatchInterrupt()
	default:
		fmt.Println("unknown handler:", which)
		os.Exit(3)
	}

	fmt.Println(windowsSignalReady)
	time.Sleep(20 * time.Second)
	fmt.Println("no interrupt ended the process")
	os.Exit(4)
}

// interruptHelper starts a second copy of the test binary in a process group of
// its own, waits until it reports that its handler is installed, sends that
// group a Ctrl+Break, and returns the helper's exit status and output.
//
// Windows has no signals. The Go runtime turns the console's Ctrl+C and
// Ctrl+Break events into os.Interrupt, and a console event can be sent only to
// a process group. Ctrl+C is switched off for a process that starts a new
// group, so Ctrl+Break is the one that can be delivered. The helper needs its
// own group so that the event does not reach the test process as well.
func interruptHelper(t *testing.T, test, which string) (status int, output string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	helper := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+test+"$", "-test.count=1")
	helper.Env = append(os.Environ(), windowsSignalHelper+"="+which)
	helper.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
	helper.Stderr = os.Stderr

	stdout, err := helper.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	if err := helper.Start(); err != nil {
		t.Fatalf("start the helper: %v", err)
	}

	// Collect the helper's output, and notice the line that says it is ready.
	var (
		lines    []string
		linesMu  sync.Mutex
		ready    = make(chan struct{})
		finished = make(chan struct{})
	)
	go func() {
		defer close(finished)
		seenReady := false
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			line := scanner.Text()
			linesMu.Lock()
			lines = append(lines, line)
			linesMu.Unlock()
			if !seenReady && strings.Contains(line, windowsSignalReady) {
				seenReady = true
				close(ready)
			}
		}
	}()
	collected := func() string {
		linesMu.Lock()
		defer linesMu.Unlock()
		return strings.Join(lines, "\n")
	}

	select {
	case <-ready:
	case <-finished:
		_ = helper.Wait()
		t.Fatalf("the helper ended before installing its handler\n%s", collected())
	case <-ctx.Done():
		t.Fatalf("the helper did not install its handler within 60 seconds\n%s", collected())
	}

	// A process group is named by the process that started it.
	if err := windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(helper.Process.Pid)); err != nil {
		_ = helper.Process.Kill()
		<-finished
		_ = helper.Wait()
		// Without a console attached to the test process there is nothing to
		// send the event through. That is a property of where the test runs,
		// not of the code under test.
		t.Skipf("could not send Ctrl+Break to the helper, so the signal path cannot be exercised here: %v", err)
	}

	<-finished
	err = helper.Wait()
	if ctx.Err() != nil {
		t.Fatalf("the helper did not end within 60 seconds of the interrupt\n%s", collected())
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("the helper ended with %v, want a non-zero exit\n%s", err, collected())
	}
	return exit.ExitCode(), collected()
}

// TestCatchSignalOnWindows checks that an interrupt runs the function given to
// CatchSignal, with os.Interrupt, and then ends the process with status 1.
func TestCatchSignalOnWindows(t *testing.T) {
	if os.Getenv(windowsSignalHelper) != "" {
		runWindowsSignalHelper(os.Getenv(windowsSignalHelper))
		return
	}

	status, output := interruptHelper(t, "TestCatchSignalOnWindows", "CatchSignal")
	if status != 1 {
		t.Errorf("exit status = %d, want 1\n%s", status, output)
	}
	if want := windowsSignalHandlerRan + " " + os.Interrupt.String(); !strings.Contains(output, want) {
		t.Errorf("output does not contain %q, so the handler did not run for the interrupt\n%s", want, output)
	}
}

// TestCatchInterruptOnWindows checks that CatchInterrupt ends the process with
// status 1 on an interrupt.
func TestCatchInterruptOnWindows(t *testing.T) {
	if os.Getenv(windowsSignalHelper) != "" {
		runWindowsSignalHelper(os.Getenv(windowsSignalHelper))
		return
	}

	status, output := interruptHelper(t, "TestCatchInterruptOnWindows", "CatchInterrupt")
	if status != 1 {
		t.Errorf("exit status = %d, want 1\n%s", status, output)
	}
}

// TestCatchSignalRefusesMissingArgumentsOnWindows checks that CatchSignal
// panics at setup when it is given no signals or no handler. No console event
// is involved, so this runs wherever the tests run. Each case is a second copy
// of the test binary, because the panic purges the session.
func TestCatchSignalRefusesMissingArgumentsOnWindows(t *testing.T) {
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

	if which := os.Getenv(windowsSignalHelper); which != "" {
		for _, tc := range cases {
			if tc.name == which {
				tc.call()
				fmt.Println("RETURNED WITHOUT A PANIC")
				os.Exit(0)
			}
		}
		fmt.Println("unknown case:", which)
		os.Exit(3)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			helper := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCatchSignalRefusesMissingArgumentsOnWindows$", "-test.count=1")
			helper.Env = append(os.Environ(), windowsSignalHelper+"="+tc.name)
			output, err := helper.CombinedOutput()
			if ctx.Err() != nil {
				t.Fatalf("the helper did not finish within 30 seconds\n%s", output)
			}

			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Fatalf("the helper ended with %v, want a panic\n%s", err, output)
			}
			if exit.ExitCode() != 2 {
				t.Errorf("exit status = %d, want 2 (a Go panic)\n%s", exit.ExitCode(), output)
			}
			if !strings.Contains(string(output), "panic: ") || !strings.Contains(string(output), tc.want) {
				t.Errorf("output does not show a panic containing %q\n%s", tc.want, output)
			}
		})
	}
}
