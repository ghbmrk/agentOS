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
# IMG-seccomp-at-boot (#6881, #6890): every process under every unit runs under the seccomp filters its unit's
# files load: Seccomp: 2, and, for a service, Seccomp_filters: as many as the image build counted for it. The
# build (mkosi.finalize, from the units its bpf check reads, #6836) writes "<service> <filters>" a line to
# /usr/lib/agentos/seccomp-units, which dm-verity keeps as built, so a drop-in or credential that weakens or
# replaces a unit's filters changes the count and fails, and none can take a service off the list. Every service
# carries a filter: the type-wide drop-in denies bpf() to all of them (service.d/99-agentos-bpf.conf). A unit
# the list does not name (a transient or generated service, a scope, a mount's or socket's helper) needs
# Seccomp: 2 alone, and is marked so; PID 1 alone in init.scope runs without one, by design.
# The processes are found by control group, not by unit state: every group in the tree, each owned by the first
# group on its path that is not a slice. A process whose groups are all slices (the root's) must be a kernel
# thread. Then every service in auto-restart or failed fails, whatever the list says: one that loops or died
# had processes this check could not read (#6990).
# Read once startup has finished and the job queue is empty, so every unit the boot starts has started; a boot
# already stopping says so and checks nothing. The queue is for an isolate (the image test's "systemctl default"
# from emergency.target, #7030): the system is already running while the isolate's start jobs wait, the core's
# among them. A queue still not empty (or unread) after 120 seconds fails, and the check goes on. A unit in
# auto-restart holds no job (a timer restarts it), so it is read, and fails, at once. agentosd.service is
# checked first, and a missing list or core fails. A process gone between its
# group's list and its first read is skipped; a unit with no process left fails if the list names it (the core
# always) and is named as exited otherwise. A process not yet right is read again each second, up to 5 seconds
# for the whole check, while its unit stays in the run and state its read began in (the core: whatever its
# state): PID 1 puts a unit's process in its group before systemd-executor loads the filters and execs the
# unit's command, and a filter, once loaded, never goes. A service other than the core that restarted
# (another InvocationID) or left the running state while it was read, or one of whose processes exited while not
# right, whose group may then have held a "+" command that runs without the filters by design (the build check
# lists each), is read again once it is back at running, within the same 5 seconds, and fails if a process is
# still not right then, or if it is not back, listed or not. Any other process seen not right that exited fails.
# The checked line ends the check with its count of failures. /run/hostcheck-seccomp.done is made at the end and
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
# groups: each control group as "<owner> <path>", its owner the first group on its path that is not a slice, or,
# when all are, its own name ("-.slice" for the root).
groups() {
	(cd "$r/sys/fs/cgroup" 2>/dev/null && find . -name cgroup.procs) | awk -F/ '{
		o = ""; for (i = 2; i < NF; i++) if ($i !~ /\.slice$/) { o = $i; break }
		if (o == "") o = NF > 2 ? $(NF - 1) : "-.slice"
		print o, substr($0, 2, length($0) - 14) }'
}
# pids OWNER: the processes of every group OWNER owns.
pids() { groups | while read -r o g; do [ "$o" != "$1" ] || cat "$r/sys/fs/cgroup$g/cgroup.procs" 2>/dev/null; done; }
# owners: every owner with a process, sorted.
owners() { groups | while read -r o g; do [ -z "$(cat "$r/sys/fs/cgroup$g/cgroup.procs" 2>/dev/null)" ] || echo "$o"; done | sort -u; }
# kthread PID: whether PID is a kernel thread (PF_KTHREAD in its stat flags, the 9th field).
kthread() {
	k=$(sed 's/.*) //' "$r/proc/$1/stat" 2>/dev/null | cut -d' ' -f7)
	case $k in '' | *[!0-9]*) return 1 ;; esac
	[ $((k / 2097152 % 2)) -eq 1 ]
}
# ok PID: whether PID is right for its owner $u: a kernel thread outside any unit; PID 1 in init.scope; else
# Seccomp 2 and, for a listed service, its count ($w). st holds what was read.
ok() {
	st=" $(status "$1")"
	case $u in *.service | *.scope | *.socket | *.mount | *.swap) ;; *) kthread "$1"; return ;; esac
	[ "$u/$1" != init.scope/1 ] || return 0
	case $st in *" m=2 "*) ;; *) return 1 ;; esac
	[ -z "$w" ] || case $st in *" f=$w "*) ;; *) return 1 ;; esac
}
prop() { systemctl show -p "$1" --value -- "$2"; }
# same UNIT: whether UNIT is the core, or still in the run ($inv) and state it was in when its read began.
same() { [ "$1" = agentosd.service ] || [ "$(prop InvocationID "$1")/$(prop SubState "$1")" = "$inv/running" ]; }
# procs UNIT: read every process UNIT owns into n (how many), bad (not right) and lost (seen not right, then gone).
procs() {
	n=0 bad= lost=
	for pid in $(pids "$1"); do
		seen=
		while ! ok "$pid"; do
			case $st in *" m="*) seen=1 ;; esac
			[ -e "$r/proc/$pid" ] && [ "$waited" -lt 5 ] && same "$1" || break
			sleep 1
			waited=$((waited + 1))
		done
		[ -e "$r/proc/$pid" ] || { [ -z "$seen" ] || lost="$lost $pid"; continue; }
		n=$((n + 1))
		ok "$pid" || bad="$bad $pid"
	done
}
fail() { echo "HOSTCHECK-SECCOMP-FAILED $*"; failed=$((failed + 1)); }
# failstate UNIT SUBSTATE: fail a service that loops or died, with why: its result and PID 1's last lines about it
# (the manager's own, so no text the service wrote reaches the console).
failstate() {
	fail "$1 is $2"
	echo "HOSTCHECK-DIAG seccomp $1 $(systemctl show -p Result -p ExecMainCode -p ExecMainStatus -p NRestarts -- "$1" | tr '\n' ' ')"
	journalctl -q -b _PID=1 UNIT="$1" -o cat -n 5 2>&1 | sed "s/^/HOSTCHECK-DIAG seccomp $1: /"
}
seccomp() {
	r=${HOSTCHECK_SECCOMP_ROOT:-}
	rm -f "$r/run/hostcheck-seccomp.done"
	state=$(systemctl is-system-running --wait 2>/dev/null)
	case $state in
	running | degraded) ;;
	*) echo "HOSTCHECK-SECCOMP skipped: system ${state:-unknown}"; true 2>/dev/null >"$r/run/hostcheck-seccomp.done"; return ;;
	esac
	checked= failed=0 waited=0 gone=
	j=0
	until jobs=$(systemctl list-jobs --no-legend 2>&1) && [ -z "$jobs" ]; do
		[ "$j" -lt 120 ] || { fail "job queue not empty after $j seconds: $(printf '%s\n' "$jobs" | tr -s ' \n' ' ')"; break; }
		sleep 1
		j=$((j + 1))
	done
	listed=yes
	[ -s "$r/usr/lib/agentos/seccomp-units" ] || { listed=; fail "no list of services at /usr/lib/agentos/seccomp-units"; }
	for u in agentosd.service $(owners); do
		case "$checked " in *" $u:"*) continue ;; esac
		w= mark= inv=
		case $u in
		*.service) w=$(want "$u") ;;
		*.scope | *.socket | *.mount | *.swap) ;;
		*) mark=kernel: ;;
		esac
		[ -n "$w" ] || [ -n "$mark" ] || mark=undeclared:
		[ -n "$w" ] || [ "$u" != agentosd.service ] || [ -z "$listed" ] || fail "agentosd.service is not on the list of services"
		[ "$mark" = kernel: ] || inv=$(prop InvocationID "$u")
		procs "$u"
		case $u in agentosd.service) ;; *.service)
			now=$(prop InvocationID "$u")/$(prop SubState "$u")
			if [ -n "$lost" ] || { [ -n "$bad" ] && [ "$now" != "$inv/running" ]; }; then
				echo "HOSTCHECK-SECCOMP read again at running: $u $now, was $inv/running, not right:$bad$lost"
				until [ "$(prop SubState "$u")" = running ] || [ "$waited" -ge 5 ]; do
					sleep 1
					waited=$((waited + 1))
				done
				inv=$(prop InvocationID "$u")
				if [ "$(prop SubState "$u")" = running ]; then
					procs "$u"
				else
					n=0 bad= lost=
					gone="$gone $u"
					fail "$u was not back at running"
				fi
			fi ;;
		esac
		for b in $lost; do
			fail "$u pid $b exited before it showed Seccomp 2${w:+ and $w}"
		done
		if [ "$n" -eq 0 ]; then
			# A listed service whose processes all exited before they were read: the core fails; another fails
			# unless it ended cleanly (dead or exited), and one that looped or died fails below, by its state.
			case " $gone " in *" $u "*) ;; *)
				sub=
				case $u in *.service) sub=$(prop SubState "$u") ;; esac
				case $sub in
				auto-restart* | failed*) gone="$gone $u"; failstate "$u" "$sub" ;;
				*) if [ "$u" = agentosd.service ]; then
					fail "$u has no process"
				elif [ -n "$w" ]; then
					case $sub in dead | exited) ;; *) fail "$u has no process" ;; esac
				fi ;;
				esac ;;
			esac
			[ -n "$w" ] || { checked="$checked $u:${mark}exited"; continue; }
		fi
		for b in $bad; do
			if [ "$mark" = kernel: ]; then
				fail "$u pid $b is not a kernel thread, and no unit owns it"
			else
				s=$(status "$b")
				fail "$u pid $b $(echo "${s:-m=unread }" | sed 's/m=/Seccomp /; s/ f=/ filters /; s/ $//'), want 2${w:+ and $w}"
			fi
		done
		checked="$checked $u:$mark$n"
	done
	# A service that loops or died between its starts holds no process to read: auto-restart and failed fail.
	for us in $(systemctl list-units --all --type=service --plain --no-legend |
		awk '$1 !~ /\./ { $1 = ""; $0 = $0 } $4 ~ /^(auto-restart|failed)/ { print $1 "=" $4 }'); do
		case " $gone " in *" ${us%%=*} "*) continue ;; esac
		failstate "${us%%=*}" "${us#*=}"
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
