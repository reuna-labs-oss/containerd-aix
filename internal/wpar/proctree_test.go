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
	"reflect"
	"testing"
)

func TestContainerProcess(t *testing.T) {
	for _, tc := range []struct {
		name string
		ps   string
		want int
		ok   bool
	}{
		{"direct child", "  PID  PPID COMMAND\n 100 1 shim\n 200 100 clogin\n 300 200 app\n 400 300 worker\n", 300, true},
		{"through wrappers", "200 100 clogin\n210 200 /usr/sbin/clogin\n220 210 su\n300 220 ksh\n", 300, true},
		{"already gone", "200 100 clogin\n", 0, false},
		{"defunct child", "200 100 clogin\n300 200 <defunct>\n", 0, false},
		{"ambiguous", "200 100 clogin\n300 200 app\n301 200 other\n", 0, false},
		{"other container", "200 100 clogin\n201 100 clogin\n301 201 app\n", 0, false},
		{"loop", "200 210 clogin\n210 200 clogin\n", 0, false},
		{"empty", "", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := containerProcess(parsePS(tc.ps), 200)
			if got != tc.want || ok != tc.ok {
				t.Fatalf("got %d, %v; want %d, %v", got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestSignalledExitCode(t *testing.T) {
	for _, tc := range []struct{ code, sent, want uint32 }{
		{255, 0, 255},  // failed by itself
		{255, 15, 143}, // killed by TERM
		{255, 9, 137},  // killed by KILL
		{7, 15, 7},     // a TERM handler chose the code
		{0, 15, 0},     // clean shutdown on TERM
		{255, 1, 255},  // HUP is usually handled, not fatal
	} {
		if got := signalledExitCode(tc.code, tc.sent); got != tc.want {
			t.Errorf("signalledExitCode(%d, %d) = %d, want %d", tc.code, tc.sent, got, tc.want)
		}
	}
}

func TestPartitionCommands(t *testing.T) {
	const ps = `
 10 1 /usr/bin/perl32 -wT /usr/sbin/mkwpar -n w12 -h box -d /wpars/w12
 11 1 /usr/bin/ksh /usr/sbin/stopwpar -F w12
 12 1 pax -rw -pe . /wpool/w12
 13 1 /usr/bin/perl32 -wT /usr/sbin/mkwpar -n w123
 14 1 /data/containerd-shim-wpar-v1 -id abcw12 -bundle /run/w12
 15 1 vi /tmp/notes about mkwpar w12
 16 1 pax -rw -pe . /wpool/hw12
 17 1 <defunct>
 20 10 /usr/bin/ksh /usr/lib/corrals/populate w12 /wpars/w12 no no box
 22 21 /usr/sbin/installp -Or
 21 20 /usr/bin/ksh /usr/sbin/syncroot -a
`
	want := []partitionCommand{
		{10, "mkwpar", []int{10, 20, 21, 22}},
		{11, "stopwpar", []int{11}},
		{12, "pax", []int{12}},
		{20, "populate", []int{20, 21, 22}},
	}
	if got := partitionCommands(ps, "w12"); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := partitionCommands(ps, "hw12"); !reflect.DeepEqual(got, []partitionCommand{{16, "pax", []int{16}}}) {
		t.Errorf("hw12: got %v", got)
	}
}
