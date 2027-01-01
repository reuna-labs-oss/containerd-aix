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
	"path"
	"slices"
	"strconv"
	"strings"
)

// psEntry is one line of "ps -A -o pid= -o ppid= -o comm=".
type psEntry struct {
	pid, ppid int
	comm      string
}

// parsePS parses the output of "ps -A -o pid= -o ppid= -o comm=". Lines that
// do not start with two numbers (a header, for example) are skipped.
func parsePS(out string) []psEntry {
	var procs []psEntry
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		pid, err1 := strconv.Atoi(f[0])
		ppid, err2 := strconv.Atoi(f[1])
		if err1 != nil || err2 != nil {
			continue
		}
		procs = append(procs, psEntry{pid: pid, ppid: ppid, comm: strings.Join(f[2:], " ")})
	}
	return procs
}

// loginWrappers are the processes clogin may put between itself and the
// container's command.
var loginWrappers = map[string]bool{"clogin": true, "login": true, "su": true}

// containerProcess finds the container's main process below the clogin process
// that started it, by descending through login wrappers. The container's shell
// execs the command, so the first process that is not a wrapper is the one.
//
// It reports false when there is no such process, or when it cannot tell which
// it is, so that a signal is never sent to a process picked by guesswork.
func containerProcess(procs []psEntry, cloginPid int) (int, bool) {
	parent := cloginPid
	for range len(procs) {
		var child *psEntry
		for i := range procs {
			p := &procs[i]
			if p.ppid != parent || p.pid == parent || strings.Contains(p.comm, "<defunct>") {
				continue
			}
			if child != nil {
				return 0, false
			}
			child = p
		}
		if child == nil {
			return 0, false
		}
		if !loginWrappers[path.Base(child.comm)] {
			return child.pid, true
		}
		parent = child.pid
	}
	return 0, false
}

const (
	sigINT  = 2
	sigKILL = 9
	sigTERM = 15

	// exitUnknown is what clogin exits with when the container's process dies
	// from a signal. It is also reported when waiting for clogin fails.
	exitUnknown = 255
)

// signalledExitCode corrects the exit code of a container that Kill signalled.
// clogin does not say which signal ended the process, only 255; report the
// conventional 128+n for the terminating signal that was sent.
func signalledExitCode(exitCode, sent uint32) uint32 {
	if exitCode != exitUnknown {
		return exitCode
	}
	switch sent {
	case sigINT, sigKILL, sigTERM:
		return 128 + sent
	}
	return exitCode
}

// partitionCommand is a running command that changes a WPAR or its files.
type partitionCommand struct {
	pid  int
	name string
	// tree holds the PIDs of the command and all its descendants.
	tree []int
}

// partitionCommands finds the commands that work on the WPAR, or the directory
// in /wpool, called name in the output of "ps -A -o pid= -o ppid= -o args=".
func partitionCommands(out, name string) []partitionCommand {
	var cmds []partitionCommand
	children := map[int][]int{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 {
			continue
		}
		pid, err1 := strconv.Atoi(f[0])
		ppid, err2 := strconv.Atoi(f[1])
		if err1 != nil || err2 != nil {
			continue
		}
		children[ppid] = append(children[ppid], pid)
		f = f[2:]
		// Most are scripts: PERL -wT /usr/sbin/mkwpar -n NAME ...
		i := slices.IndexFunc(f, func(w string) bool {
			switch path.Base(w) {
			// populate is the part of mkwpar that installs the files.
			case "mkwpar", "populate", "startwpar", "stopwpar", "rmwpar", "pax":
				return true
			}
			return false
		})
		if i < 0 || i > 2 {
			continue
		}
		if slices.ContainsFunc(f[i+1:], func(w string) bool { return path.Base(w) == name }) {
			cmds = append(cmds, partitionCommand{pid: pid, name: path.Base(f[i])})
		}
	}
	for i := range cmds {
		tree := []int{cmds[i].pid}
		for j := 0; j < len(tree); j++ {
			for _, pid := range children[tree[j]] {
				if !slices.Contains(tree, pid) {
					tree = append(tree, pid)
				}
			}
		}
		cmds[i].tree = tree
	}
	return cmds
}
