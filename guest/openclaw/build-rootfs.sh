#!/bin/sh
# Builds a root file system for the OpenClaw guest, for agent machines on a
# VM (PLAN P1-7). It is a test rig: the box's real image comes from the
# image build (P2-1). Everything it downloads is pinned by version and hash.
#
# Usage: build-rootfs.sh OUT_DIR    (MODEL=<provider model id> to set the model)
# Needs: python3 (tools/pins.py and its downloader), xz, go, and GUEST_BASE, a root from image/guest-base.sh,
# whose /bin/sh and coreutils are copied in with their libraries for OpenClaw's exec tool.
set -eu
NODE_VERSION=v24.22.3
OPENCLAW_VERSION=2026.10.9
OPENCLAW_INTEGRITY=sha512-KbIl0/7an0/nKBo92FnJg7LFcEpFVQyOgSRfHNE9yxELg1Ebql7BmBsdLL+1dDOLZnQtuwjt6Hy45CCrmYdJNA==
MODEL=${MODEL:-broker-default}

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cd "$out"
mkdir -p usr/local/bin usr/bin bin lib64 etc/openclaw opt/openclaw root tmp proc dev sys run/agentos

# Node, from the release tarball pinned in tools/fetch.pins (its published SHA-256), fetched and
# checked by tools/pins.py; the pin's URL names NODE_VERSION, or the build stops.
python3 -I "$repo/tools/pins.py" source "$repo/tools/fetch.pins" node.tar.xz | grep -qF "/node-$NODE_VERSION-linux-x64.tar.xz" ||
	{ echo "tools/fetch.pins node.tar.xz is not node $NODE_VERSION" >&2; exit 1; }
python3 -I "$repo/tools/pins.py" fetch "$repo/tools/fetch.pins" node.tar.xz "$work/node.tar.xz"
n=node-$NODE_VERSION-linux-x64
tar -xJf "$work/node.tar.xz" --strip-components=1 -C usr/local "$n/bin/node" "$n/bin/npm" "$n/bin/npx" "$n/lib/node_modules/npm"
# Node links its own OpenSSL statically, apart from Debian's libssl3t64, so no Debian scan reads it
# (#5853). The vulnerability gate's config records that copy and the advisories accepted against it
# ("bundled"); the build fails unless it records the OpenSSL this node reports.
ossl=$(usr/local/bin/node -p process.versions.openssl)
grep -qF "\"holder\": \"node@$NODE_VERSION\", \"copy\": \"openssl@$ossl\"" "$repo/assurance/vulncheck.json" ||
	{ echo "node $NODE_VERSION bundles OpenSSL $ossl; record it in assurance/vulncheck.json \"bundled\"" >&2; exit 1; }

# OpenClaw, unmodified but for pruning (PLN-5, D-308), with every transitive dependency pinned by
# the committed lockfile (npm ci checks each package's integrity). Install
# scripts stay off, as in S4 (finding 8).
cp "$here/package.json" "$here/package-lock.json" opt/openclaw/
(cd opt/openclaw && PATH="$out/usr/local/bin:$PATH" npm ci --ignore-scripts --no-audit --no-fund --omit=dev \
	>"$work/npm.log" 2>&1) || { cat "$work/npm.log"; exit 1; }
got=$(PATH="$out/usr/local/bin:$PATH" node -e \
	'console.log(require(process.argv[1]).packages["node_modules/openclaw"].integrity)' \
	"$out/opt/openclaw/node_modules/.package-lock.json")
[ "$got" = "$OPENCLAW_INTEGRITY" ] || { echo "openclaw integrity $got" >&2; exit 1; }
# Files the guest never loads are deleted (D-308): the "pruned" entries of the vulnerability
# gate's config for this lockfile, which tools/vulncheck.py then does not read. Any entry that
# does not match the installed tree fails the build.
PATH="$out/usr/local/bin:$PATH" node "$here/prune.js" "$repo/assurance/vulncheck.json" guest/openclaw/package-lock.json \
	"$out/opt/openclaw"
ln -sf /opt/openclaw/node_modules/.bin/openclaw usr/local/bin/openclaw

# The shell and a few tools, with every library they and node load, from GUEST_BASE, the Debian
# root image/guest-base.sh installs from the image's pinned apt sources, never from the build host
# (#5570).
sh "$here/../../image/guest-userland.sh" "${GUEST_BASE:?set GUEST_BASE to a root from image/guest-base.sh}" "$out" \
	/bin/sh /bin/bash /usr/bin/env /usr/bin/uname /usr/bin/id /bin/ls /bin/cat /bin/mkdir /bin/rm /bin/sleep \
	/usr/local/bin/node

# The bridge (guest code: it runs as PID 1 and starts OpenClaw).
(cd "$repo/broker" && CGO_ENABLED=0 go build -trimpath -o "$out/usr/local/bin/agentos-guest-bridge" ./cmd/agentos-guest-bridge)

sed "s/@MODEL@/$MODEL/g" "$here/openclaw.json5" >etc/openclaw/openclaw.json5
printf 'root:x:0:0:root:/root:/bin/sh\n' >etc/passwd
printf 'root:x:0:\n' >etc/group
printf '127.0.0.1 localhost\n::1 localhost\n' >etc/hosts
true >etc/resolv.conf # no resolver: the machine has no network but its socket
echo "rootfs ready: $out ($(du -sh "$out" | cut -f1))"
