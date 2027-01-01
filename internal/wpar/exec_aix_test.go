//go:build aix

/*
   Copyright The containerd Authors.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

package wpar

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// runWithLateReader runs a short command with its output in a FIFO, which gets a reader
// after the given time, and returns what that reads.
func runWithLateReader(t *testing.T, late time.Duration) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "stdout")
	if err := unix.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	out := make(chan string, 1)
	go func() {
		time.Sleep(late)
		f, err := os.Open(path) // waits for a writer
		if err != nil {
			out <- err.Error()
			return
		}
		defer f.Close()
		b, _ := io.ReadAll(f)
		out <- string(b)
	}()
	cmd := exec.Command("/usr/bin/echo", "hello")
	files, err := newStdio("", path, "").attach(cmd)
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	files.afterStart()
	if err := cmd.Wait(); err != nil {
		t.Error(err)
	}
	files.afterExit()
	select {
	case s := <-out:
		return s
	case <-time.After(5 * time.Second):
		// Let the reader go.
		if f, err := os.OpenFile(path, os.O_WRONLY|unix.O_NONBLOCK, 0); err == nil {
			f.Close()
		}
		return "the reader found no writer"
	}
}

func TestAttachWaitsForReader(t *testing.T) {
	for _, late := range []time.Duration{0, 300 * time.Millisecond} {
		for range 10 {
			if got := runWithLateReader(t, late); got != "hello\n" {
				t.Fatalf("with a reader after %v: %q", late, got)
			}
		}
	}
}

func TestAttachWithoutReader(t *testing.T) {
	defer func(d time.Duration) { readerTimeout = d }(readerTimeout)
	readerTimeout = 100 * time.Millisecond
	path := filepath.Join(t.TempDir(), "stdout")
	if err := unix.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/usr/bin/echo", "hello")
	files, err := newStdio("", path, "").attach(cmd)
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	files.afterStart()
	if err := cmd.Wait(); err != nil {
		t.Errorf("a process whose output nobody reads: %v", err)
	}
	files.afterExit()
}
