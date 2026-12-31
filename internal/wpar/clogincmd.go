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
	"slices"
	"strconv"
	"strings"

	specs "github.com/opencontainers/runtime-spec/specs-go"
)

// setUserScript changes to a user and group by number and runs a command.
// clogin(1) and su(1) only take names from the WPAR's own user database, where
// the user of a container normally does not exist.
//
// It takes the uid, the gid, and "egid gid..." for the supplementary groups,
// followed by the command. Each step stops the container if it fails.
const setUserScript = `use POSIX (); ` +
	`my ($u, $g, $l) = splice(@ARGV, 0, 3); ` +
	`POSIX::setgid($g) or die "setgid $g: $!\n"; ` +
	`$! = 0; $) = $l; die "setgroups $l: $!\n" if $!; ` +
	`POSIX::setuid($u) or die "setuid $u: $!\n"; ` +
	`die "could not change to user $u\n" if $< != $u || $> != $u; ` +
	`exec { $ARGV[0] } @ARGV; die "$ARGV[0]: $!\n"`

// cloginCommand returns the shell command that runs p in a WPAR. clogin logs in
// as root, so this is also where the process gets its user:
//
//	cd CWD && exec [/usr/bin/env -i /usr/bin/perl -e SCRIPT UID GID GROUPS]
//	    /usr/bin/env -i K=V... ARGS...
//
// The environment of the container is only applied after changing the user:
// variables such as PERL5OPT would otherwise run its code as root. /usr is the
// one of the global environment, so the image cannot replace the commands.
func cloginCommand(p *specs.Process) string {
	var words []string
	if u := p.User; u.UID != 0 || u.GID != 0 || slices.ContainsFunc(u.AdditionalGids, func(g uint32) bool { return g != 0 }) {
		id := func(n uint32) string { return strconv.FormatUint(uint64(n), 10) }
		groups := []string{id(u.GID), id(u.GID)}
		for _, g := range u.AdditionalGids {
			if g != u.GID {
				groups = append(groups, id(g))
			}
		}
		words = append(words, "/usr/bin/env", "-i", "/usr/bin/perl", "-e", setUserScript,
			id(u.UID), id(u.GID), strings.Join(groups, " "))
	}
	words = append(words, "/usr/bin/env", "-i")
	words = append(words, p.Env...)
	words = append(words, p.Args...)

	var cmd strings.Builder
	if p.Cwd != "" {
		cmd.WriteString("cd " + shellQuote(p.Cwd) + " && ")
	}
	cmd.WriteString("exec")
	for _, w := range words {
		cmd.WriteString(" " + shellQuote(w))
	}
	return cmd.String()
}

// shellQuote returns a safely shell-quoted version of s using single quotes.
func shellQuote(s string) string {
	// Replace every ' with '\'' to handle single quotes inside the string.
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}
