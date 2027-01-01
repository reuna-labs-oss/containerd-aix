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
	"os"
	"os/exec"
	"strings"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
)

func TestCloginCommand(t *testing.T) {
	root := cloginCommand(&specs.Process{Args: []string{"id", "a b"}, Env: []string{"K=it's"}, Cwd: "/x y"})
	if want := `cd '/x y' && exec '/usr/bin/env' '-i' 'K=it'\''s' 'id' 'a b'`; root != want {
		t.Errorf("root: got %s, want %s", root, want)
	}

	for _, tc := range []struct {
		name string
		user specs.User
		want string
	}{
		{"uid only", specs.User{UID: 1234}, `'1234' '0' '0 0' '/usr/bin/env' '-i' 'PERL5OPT=-Mx' 'id'`},
		{"gid only", specs.User{GID: 5}, `'0' '5' '5 5' '/usr/bin/env' '-i' 'PERL5OPT=-Mx' 'id'`},
		{"groups", specs.User{UID: 1, GID: 2, AdditionalGids: []uint32{2, 3, 4}}, `'1' '2' '2 2 3 4' '/usr/bin/env' '-i' 'PERL5OPT=-Mx' 'id'`},
		{"root with a group", specs.User{AdditionalGids: []uint32{0, 7}}, `'0' '0' '0 0 7' '/usr/bin/env' '-i' 'PERL5OPT=-Mx' 'id'`},
	} {
		got := cloginCommand(&specs.Process{Args: []string{"id"}, Env: []string{"PERL5OPT=-Mx"}, User: tc.user})
		// The container's environment must not reach the script run as root.
		if !strings.HasPrefix(got, `exec '/usr/bin/env' '-i' '/usr/bin/perl' '-e' `) || !strings.HasSuffix(got, tc.want) {
			t.Errorf("%s: got %s, want suffix %s", tc.name, got, tc.want)
		}
	}
}

// TestCloginCommandRuns runs the command as clogin would, with a shell.
func TestCloginCommandRuns(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	const script = `print "$< $> $(|$)|$ENV{K}|@ARGV|", POSIX::setuid(0) ? "root again" : "not root"; exit 7`
	out, err := exec.Command("/bin/sh", "-c", cloginCommand(&specs.Process{
		Args: []string{"/usr/bin/perl", "-MPOSIX", "-e", script, "a  b", "it's"},
		Env:  []string{"K=v w"},
		Cwd:  "/",
		User: specs.User{UID: 1234, GID: 1235, AdditionalGids: []uint32{1300}},
	})).CombinedOutput()
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 7 {
		t.Errorf("got %v, want exit code 7", err)
	}
	if want := "1234 1234 1235 1235 1300|1235 1235 1300|v w|a  b it's|not root"; string(out) != want {
		t.Errorf("got %q, want %q", out, want)
	}
}
