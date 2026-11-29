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
# IMG-seccomp-at-boot (#6881): every process of agentosd.service, and of each running service whose loaded
# SystemCallFilter= is set, runs under a seccomp filter (Seccomp: 2), so a unit whose filter silently failed
# to load, or that a drop-in took away, fails the phase. Read once startup has finished, so every unit the
# boot starts has started; a boot already stopping says so and checks nothing. agentosd.service is checked
# whatever its loaded filter says, and with no process it fails. A process gone between its cgroup's list and
# its status is skipped. /run/hostcheck-seccomp.done marks the end, for a probe that would stop units (the
# image test's isolate). HOSTCHECK_SECCOMP_ROOT is for tests/test_hostcheck.py.
seccomp() {
	r=${HOSTCHECK_SECCOMP_ROOT:-}
	state=$(systemctl is-system-running --wait 2>/dev/null)
	case $state in
	running | degraded) ;;
	*) echo "HOSTCHECK-SECCOMP skipped: system ${state:-unknown}"; true 2>/dev/null >"$r/run/hostcheck-seccomp.done"; return ;;
	esac
	checked=
	for u in agentosd.service $(systemctl list-units --type=service --state=running --plain --no-legend | cut -d' ' -f1); do
		case "$checked " in *" $u:"*) continue ;; esac
		[ "$u" = agentosd.service ] || [ -n "$(systemctl show -p SystemCallFilter --value "$u")" ] || continue
		cg=$(systemctl show -p ControlGroup --value "$u")
		n=0
		for pid in $([ -n "$cg" ] && find "$r/sys/fs/cgroup$cg" -name cgroup.procs -exec cat {} + 2>/dev/null); do
			s=$(sed -n 's/^Seccomp:[[:space:]]*//p' "$r/proc/$pid/status" 2>/dev/null)
			[ -n "$s" ] || [ -e "$r/proc/$pid" ] || continue
			n=$((n + 1))
			[ "$s" = 2 ] || echo "HOSTCHECK-SECCOMP-FAILED $u pid $pid Seccomp ${s:-unread}"
		done
		[ "$n" -gt 0 ] || echo "HOSTCHECK-SECCOMP-FAILED $u has no process"
		checked="$checked $u:$n"
	done
	echo "HOSTCHECK-SECCOMP checked$checked"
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
