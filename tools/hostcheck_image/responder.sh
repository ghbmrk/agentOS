# shellcheck shell=sh
# hostcheck's liveness responder in the agentOS image (HOST-1e2; HOST-1h part 2). Runs as
# hostcheck-responder.service; tools/hostcheck.py passes the unit and this script as SMBIOS
# credentials (tests/test_hostcheck.py IMAGE_CREDENTIALS), so the shipped image holds neither.
# It reads command lines from its console (ttyS0):
#   alive NONCE       print HOSTCHECK-ALIVE NONCE: hostcheck's power cut waits for it
#   poweroff | reboot ask systemd for that orderly exit, and keep answering
# It never stops itself, and it outlives SIGTERM, so it answers into a shutdown until the unit's stop
# timeout kills it: only that stop ends the answers, and the unit is ordered so that the stop comes
# before agentos-mor.service's ExecStop clears MOR. The image-in-shutdown test holds that.
# Each answer goes to the console, then to the journal through fd 4, a journald stream that
# systemd-cat opens and the script re-runs under: a line written there is stored even if the stop's
# SIGKILL comes next, and journald stamps it when it reads it, after the console's copy was written.
# So the journal's last answer is the console's last one, on a clock no earlier than it, and the
# image-in-shutdown test holds both; only a SIGKILL between the two writes would split them, and that
# fails the test.
# At its start and at SIGTERM it prints HOSTCHECK-DIAG lines: what the MOR clear will find (its
# unit's state, MOR, the directories the clear refuses on while they hold files) and the clear's
# journal, this boot's and the last one's, so a phase that finds MOR set says why on the console.
if [ "$1" != journaled ]; then
	command exec 3>&1
	exec systemd-cat -t hostcheck-responder /bin/sh "$0" journaled
fi
command exec 4>&1 1>&3 2>&3 3>&-
MOR=/sys/firmware/efi/efivars/MemoryOverwriteRequestControl-e20939be-32d4-41be-a150-897f85d49829
diag() {
	echo "HOSTCHECK-DIAG $1 agentos-mor.service $(systemctl show -p ActiveState -p SubState -p Result --value agentos-mor.service | tr '\n' ' ')"
	echo "HOSTCHECK-DIAG $1 mor $(od -An -tu1 -v "$MOR" 2>&1 | tr -s ' \n' ' ')"
	for d in /run/agentos-setup /run/agentos-link-capture; do
		echo "HOSTCHECK-DIAG $1 $d $(ls -A "$d" 2>&1 | tr '\n' ' ')"
	done
	for b in 0 -1; do
		journalctl -q -b "$b" -u agentos-mor.service -o cat 2>&1 | tail -n 5 | sed "s/^/HOSTCHECK-DIAG $1 journal $b: /"
	done
	# The last boot's last answers and its MOR clear on one clock (the journal's monotonic stamps), for
	# the image-in-shutdown test: the console shows no agentos-mor line, so it reads the order here.
	journalctl -q -b -1 -o short-monotonic -t hostcheck-responder -t agentos-mor 2>&1 | tail -n 4 |
		sed "s/^/HOSTCHECK-DIAG $1 order: /"
}
# IMG-seccomp-at-boot (#6881, #6890): every process of every running service runs under the seccomp filters its
# unit's files load: Seccomp: 2, and Seccomp_filters: as many as the image build counted for the unit. The build
# (mkosi.finalize, from the units its bpf check reads, #6836) writes "<service> <filters>" a line to
# /usr/lib/agentos/seccomp-units, which dm-verity keeps as built, so a drop-in or credential that weakens or
# replaces a unit's filters changes the count and fails, and none can take a service off the list. Every service
# carries a filter: the type-wide drop-in denies bpf() to all of them (service.d/99-agentos-bpf.conf). A service
# the list does not name (a transient or generated one) needs Seccomp: 2 alone, and is marked so.
# Read once startup has finished, so every unit the boot starts has started; a boot already stopping says so and
# checks nothing. agentosd.service is checked first, and a missing list or core fails. A process gone between its
# cgroup's list and its status is skipped; a service with no process left fails if the list names it (the core
# always) and is named as exited otherwise. A process not yet right is read again each second, up to 5 seconds
# for the whole check, while its unit stays in the run and state its read began in (the core: whatever its
# state): PID 1 puts a unit's process in its group before systemd-executor loads the filters and execs the
# unit's command, and a filter, once loaded, never goes. A unit other than the core that restarted
# (another InvocationID) or left the running state while it was read, whose group may then hold a "+" command
# that runs without the filters by design (the build check lists each), is read again once it is back at
# running, within the same 5 seconds, and fails if a process is still not right then, or if it is not back
# and the list names it. The core runs no "+" command, so its bad processes fail whatever its state. The
# checked line ends the check with its count of failures. /run/hostcheck-seccomp.done is made at the end and
# removed at the start, for a probe that stops units (the image test's isolate).
# HOSTCHECK_SECCOMP_ROOT is for tests/test_hostcheck.py.
status() { sed -n 's/^Seccomp:[[:space:]]*/m=/p; s/^Seccomp_filters:[[:space:]]*/f=/p' "$r/proc/$1/status" 2>/dev/null | tr '\n' ' '; }
# want UNIT: the filters the list gives UNIT, or its template's, or nothing.
want() {
	t=$1
	case $1 in *@?*.service) t=${1%%@*}@.service ;; esac
	U=$1 T=$t awk '$1 == ENVIRON["U"] { print $2; f = 1; exit } $1 == ENVIRON["T"] { t = $2 } END { if (!f && t != "") print t }' \
		"$r/usr/lib/agentos/seccomp-units" 2>/dev/null
}
# ok PID: whether PID's status shows Seccomp 2 and, for a listed unit, its count ($w).
ok() {
	st=" $(status "$1")"
	case $st in *" m=2 "*) ;; *) return 1 ;; esac
	[ -z "$w" ] || case $st in *" f=$w "*) ;; *) return 1 ;; esac
}
# same UNIT: whether UNIT is the core, or still in the run ($inv) and state it was in when its read began.
same() { [ "$1" = agentosd.service ] || [ "$(systemctl show -p InvocationID --value "$1")/$(systemctl show -p SubState --value "$1")" = "$inv/running" ]; }
# procs UNIT: read every process of UNIT's group and every group below it into n (how many) and bad.
procs() {
	cg=$(systemctl show -p ControlGroup --value "$1")
	n=0 bad=
	for pid in $([ -n "$cg" ] && find "$r/sys/fs/cgroup$cg" -name cgroup.procs -exec cat {} + 2>/dev/null); do
		while ! ok "$pid" && [ -e "$r/proc/$pid" ] && [ "$waited" -lt 5 ] && same "$1"; do
			sleep 1
			waited=$((waited + 1))
		done
		[ -e "$r/proc/$pid" ] || continue
		n=$((n + 1))
		ok "$pid" || bad="$bad $pid"
	done
}
fail() { echo "HOSTCHECK-SECCOMP-FAILED $*"; failed=$((failed + 1)); }
seccomp() {
	r=${HOSTCHECK_SECCOMP_ROOT:-}
	rm -f "$r/run/hostcheck-seccomp.done"
	state=$(systemctl is-system-running --wait 2>/dev/null)
	case $state in
	running | degraded) ;;
	*) echo "HOSTCHECK-SECCOMP skipped: system ${state:-unknown}"; true 2>/dev/null >"$r/run/hostcheck-seccomp.done"; return ;;
	esac
	checked= failed=0 waited=0
	listed=yes
	[ -s "$r/usr/lib/agentos/seccomp-units" ] || { listed=; fail "no list of services at /usr/lib/agentos/seccomp-units"; }
	for u in agentosd.service $(systemctl list-units --type=service --state=running --plain --no-legend | cut -d' ' -f1); do
		case "$checked " in *" $u:"*) continue ;; esac
		w=$(want "$u") mark= gone=
		[ -n "$w" ] || mark=undeclared:
		[ -n "$w" ] || [ "$u" != agentosd.service ] || [ -z "$listed" ] || fail "agentosd.service is not on the list of services"
		inv=$(systemctl show -p InvocationID --value "$u")
		procs "$u"
		if [ -n "$bad" ] && [ "$u" != agentosd.service ]; then
			now=$(systemctl show -p InvocationID --value "$u")/$(systemctl show -p SubState --value "$u")
			if [ "$now" != "$inv/running" ]; then
				echo "HOSTCHECK-SECCOMP restarted: $u $now, not $inv/running:$bad; read again at running"
				until [ "$(systemctl show -p SubState --value "$u")" = running ] || [ "$waited" -ge 5 ]; do
					sleep 1
					waited=$((waited + 1))
				done
				n=0 bad= inv=$(systemctl show -p InvocationID --value "$u")
				if [ "$(systemctl show -p SubState --value "$u")" = running ]; then procs "$u"; else gone="was not back at running"; fi
			fi
		fi
		if [ "$n" -eq 0 ]; then
			if [ -n "$w" ]; then fail "$u ${gone:-has no process}"; else checked="$checked $u:${mark}exited"; continue; fi
		fi
		for b in $bad; do
			s=$(status "$b")
			fail "$u pid $b $(echo "${s:-m=unread }" | sed 's/m=/Seccomp /; s/ f=/ filters /; s/ $//'), want 2${w:+ and $w}"
		done
		checked="$checked $u:$mark$n"
	done
	echo "HOSTCHECK-SECCOMP checked, $failed failed:$checked"
	true 2>/dev/null >"$r/run/hostcheck-seccomp.done"
}
# A trapped SIGTERM ends a pending read, so the loop below resumes reading after one; only end of
# input with no SIGTERM since ends it.
stopping=
trap 'stopping=1; diag stop' TERM
stty -echo 2>/dev/null
diag start
seccomp
echo HOSTCHECK-READY
while :; do
	while read -r cmd arg; do
		case $cmd in
		alive)
			echo "HOSTCHECK-ALIVE $arg"
			echo "HOSTCHECK-ALIVE $arg" >&4 ;;
		# The request starts the stop of this unit, whose SIGTERM reaches the whole cgroup, so it can
		# kill systemctl before it reads systemd's answer: systemctl runs with SIGTERM ignored, and
		# fails only on a refusal (HOST-restart-flake, #5992). The trap above would reset it.
		poweroff | reboot) (trap '' TERM; exec systemctl --no-block "$cmd") || echo "HOSTCHECK-EXIT-FAILED $cmd" ;;
		esac
	done
	[ -n "$stopping" ] || exit 0
	stopping=
done
