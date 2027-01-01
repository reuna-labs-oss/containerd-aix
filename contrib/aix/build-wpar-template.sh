#!/bin/ksh
#
#   Copyright The containerd Authors.
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.

# Build the WPAR template that containerd-shim-wpar-v1 copies for each container.
#
# Without a template the shim has mkwpar populate every WPAR, which takes
# minutes. Run this as root, once, and again after each update of AIX: the shim
# refuses a template from another level. Running containers are not affected.
#
#   build-wpar-template.sh [-p VG[:SIZE]]
#
# -p also makes /wpool, where the copies are kept, a JFS2 file system of its own
# in volume group VG (SIZE as for crfs, 4G by default), mounted without a log.
# Copying is many times faster there, and nothing in it is worth a log: after a
# crash of the host its contents are leftovers, and the shim repairs it then.
# -p can only be left out if /wpool is a file system already: every container has
# a copy of the template there, which would soon fill the root file system.

set -e
# mkwpar looks up the name of the WPAR, which waits for a name server that does
# not answer.
export NSORDER=local
TEMPLATE=/wpars/.template
NAME=ctdtemplate

pool=
while getopts p: o; do
	case $o in
	p) pool=$OPTARG ;;
	*) echo "usage: $0 [-p VG[:SIZE]]" >&2; exit 2 ;;
	esac
done
[ "$(id -u)" = 0 ] || { echo "$0: must be run as root" >&2; exit 1; }
if lswpar "$NAME" >/dev/null 2>&1; then
	echo "$0: there is a WPAR $NAME already; remove it with rmwpar -F $NAME" >&2
	exit 1
fi

if [ -z "$pool" ]; then
	lsfs /wpool >/dev/null 2>&1 || {
		echo "$0: /wpool is not a file system; use -p VG[:SIZE] to create it" >&2
		exit 1
	}
else
	vg=${pool%%:*} size=4G
	case $pool in *:*) size=${pool#*:} ;; esac
	if lsfs /wpool >/dev/null 2>&1; then
		echo "$0: /wpool is a file system already; leaving it as it is"
	else
		[ -z "$(ls -A /wpool 2>/dev/null)" ] || { echo "$0: /wpool is not empty" >&2; exit 1; }
		crfs -v jfs2 -g "$vg" -m /wpool -A yes -a size="$size" -a options=rw,log=NULL
	fi
fi
if ! mount | awk '$2 == "/wpool" { found = 1 } END { exit !found }'; then
	# Without a log, it needs a repair after a crash.
	mount /wpool 2>/dev/null || { fsck -y /wpool; mount /wpool; }
fi
mkdir -p /wpool /wpars
chmod 700 /wpool /wpars

# All file systems of the WPAR are directories in one place.
mkwpar -n "$NAME" -d "/wpars/$NAME" \
	-M directory=/ vfs=directory -M directory=/home vfs=directory \
	-M directory=/tmp vfs=directory -M directory=/var vfs=directory

rm -rf "$TEMPLATE.new"
mkdir -m 755 "$TEMPLATE.new"
(cd "/wpars/$NAME" && pax -rw -pe -X . "$TEMPLATE.new")
rmwpar -F "$NAME"

# What the shim compares with the level of the host.
lslpp -qLc bos.rte bos.mp64 2>/dev/null | cut -d: -f2,3 >"$TEMPLATE.level.new"
[ -s "$TEMPLATE.level.new" ]
rm -rf "$TEMPLATE" "$TEMPLATE.level"
mv "$TEMPLATE.new" "$TEMPLATE"
mv "$TEMPLATE.level.new" "$TEMPLATE.level"
echo "$TEMPLATE is ready ($(du -sm "$TEMPLATE" | cut -f1) MB)"
