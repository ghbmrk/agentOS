package main

// REQ: REV-CHK-mut (#6761)
//
// OWN-page-session-mut4: each check below fails when mutgate deletes one of
// the statements of backupchoice.go, backups.go, cgroot.go, kernel.go,
// learnstate.go, lostcard.go, passkeys.go, planwire.go, providerjournal.go,
// recovery.go, restoreconfirm.go, secondline.go, setup.go, setupsignin.go
// and simroles.go that #5194's run listed as surviving. As in #5848
// (zz_mut3_test.go), the checks are plain functions, not Test functions: a
// new Test changes the package's run list, which mutgate reads as changing
// every test of the package (pacing_test.go's at23, #6764). mut4Checks runs
// them all as subtests of one existing test.

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ghbmrk/agentos/broker/bridgeclient"
	"github.com/ghbmrk/agentos/broker/budget"
	"github.com/ghbmrk/agentos/broker/kernel/key"
	"github.com/ghbmrk/agentos/broker/localapi"
	"github.com/ghbmrk/agentos/broker/modelroute"
	"github.com/ghbmrk/agentos/broker/owner/kernelsock"
	"github.com/ghbmrk/agentos/broker/provagent"
	"github.com/ghbmrk/agentos/broker/vm"
)

// mut4Checks runs every check of this file; TestBackupLinesAreOwnerWorded
// calls it last.
func mut4Checks(t *testing.T) {
	for _, c := range []struct {
		name string
		f    func(*testing.T)
	}{
		{"backups", mut4BackupScheduleLogsWhatItSees},
		{"backupchoice", mut4BackupChoiceAnswersEachFailureAsItself},
		{"backupchoice-reread", mut4BackupChoiceRereadsAfterEachChange},
		{"cgroot", mut4DelegatedRootReadsTheFirstV2Entry},
		{"kernel", mut4ReachKernelWaitsAndStopsOnShutdown},
		{"learnstate", mut4RemoveLearnedSaysWhatStayed},
		{"planwire", mut4PlanAnswersWithNoVault},
		{"providerjournal", mut4ProviderRunLoggedWhenUnwired},
		{"secondline", mut4SecondLineReadsLockedAsOKAndEndsItsAsk},
		{"setupsignin", mut4SetupHostLogsAFailedOpen},
		{"restoreconfirm", mut4PlainNameKeepsPlainShortText},
		{"setup", mut4SetupAnswersShutdownAndItsStepsErrors},
		{"lostcard", mut4LostCardAnswersEachFailureAsItself},
		{"lostcard-tapped", mut4LostCardTappedFailuresAreTheirOwn},
	} {
		t.Run(c.name, c.f)
	}
}

// mut4Logs reports whether the log holds each of want, in any order.
func mut4Logs(t *testing.T, log string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(log, w) {
			t.Errorf("log %q lacks %q", log, w)
		}
	}
}

// backups.go: the wipeable line's singular, tick's logs, snapshot with no
// view, and logLines' change detection.
func mut4BackupScheduleLogsWhatItSees(t *testing.T) {
	if got := backupWipeable(1); got != "Backups: 1 place keeps no old copies, so a hacked box could wipe it; use one that does." {
		t.Errorf("backupWipeable(1) = %q", got)
	}
	ctx := context.Background()

	s, _, _ := rig(kernelsock.BackupsView{Recipient: "r1"})
	if _, ok := s.snapshot(); ok {
		t.Error("a schedule never read keeps a view")
	}
	buf := mut3Log(t)
	s.tick(ctx) // tick logs the lines it leaves
	mut4Logs(t, buf.String(), "backups: "+backupNoTarget)
	buf.Reset()
	s.tick(ctx) // unchanged lines are not logged again
	if buf.Len() != 0 {
		t.Errorf("unchanged lines logged again: %q", buf.String())
	}

	s, k, _ := rig(kernelsock.BackupsView{Recipient: "r1", Targets: []kernelsock.TargetView{driveAt("a", true)}})
	k.fail = errors.New("kernel gone")
	buf.Reset()
	s.tick(ctx)
	mut4Logs(t, buf.String(), "backups: the kernel took none: kernel gone")

	s, k, _ = rig(kernelsock.BackupsView{Recipient: "r1", Targets: []kernelsock.TargetView{driveAt("a", true)}})
	k.failOne = "disk full"
	buf.Reset()
	s.tick(ctx)
	mut4Logs(t, buf.String(), `backups: destination "a": disk full`)

	// Two append-only places with verified backups: nothing to say, and
	// that is logged once.
	s, _, _ = rig(kernelsock.BackupsView{Recipient: "r1", Targets: []kernelsock.TargetView{driveAt("a", true), driveAt("b", true)}})
	s.said = "something before"
	buf.Reset()
	s.tick(ctx)
	if got := s.lines(); len(got) != 0 {
		t.Fatalf("lines %q, want none", got)
	}
	mut4Logs(t, buf.String(), "backups: a verified backup counts; nothing to say")
}

// mut4ChoiceKernel is a backup-choice kernel whose reads, adds and keys
// answer what the test sets.
type mut4ChoiceKernel struct {
	keysFail
	v       kernelsock.BackupsView
	readErr error
	addErr  error
}

func (k *mut4ChoiceKernel) Backups(context.Context) (kernelsock.BackupsView, error) {
	return k.v, k.readErr
}

func (k *mut4ChoiceKernel) BackupTarget(context.Context, kernelsock.Target, key.Cosign) error {
	return k.addErr
}

func (k *mut4ChoiceKernel) Untarget(context.Context, string) error { return nil }

func (k *mut4ChoiceKernel) Backup(context.Context) ([]kernelsock.Taken, error) { return nil, nil }

func mut4Choice(k *mut4ChoiceKernel) *backupChoice {
	s := newBackupSchedule(k)
	s.started = time.Now().Add(-backupStartGrace)
	return &backupChoice{K: k, S: s}
}

// backupchoice.go: List's empty lists, and Begin's and Add's refusals.
func mut4BackupChoiceAnswersEachFailureAsItself(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UnixMilli()
	k := &mut4ChoiceKernel{v: kernelsock.BackupsView{Recipient: "r1",
		Targets: []kernelsock.TargetView{driveAt("a", true), driveAt("b", true)},
		Backups: []kernelsock.BackupView{{Target: "a", Recipient: "r1", Created: now, Verified: true},
			{Target: "b", Recipient: "r1", Created: now, Verified: true}}}}
	out, err := mut4Choice(k).List(ctx)
	if err != nil || out.Lines == nil || out.Wipeable == nil {
		t.Errorf("nothing to say: List %+v, %v; want empty lists, not nil", out, err)
	}

	setup := &mut4ChoiceKernel{readErr: kernelsock.ErrSetupOnly}
	if _, err := mut4Choice(setup).Begin(ctx, drivePlace("c", true)); code(err) != localapi.ErrBackupSetup {
		t.Errorf("Begin on a setup-only read: %v", err)
	}
	buf := mut3Log(t)
	if _, err := mut4Choice(&mut4ChoiceKernel{}).Begin(ctx, drivePlace("c", true)); code(err) != localapi.ErrBackupUnavailable {
		t.Errorf("Begin the kernel took unsigned: %v", err)
	}
	mut4Logs(t, buf.String(), LogBackupUnsigned)

	bad := drivePlace("c", true)
	bad.Kind = "s3"
	if err := mut4Choice(&mut4ChoiceKernel{}).Add(ctx, bad, 0, nil, nil, nil); code(err) != localapi.ErrBadArgs {
		t.Errorf("Add of a place of no kind: %v", err)
	}
	if err := mut4Choice(setup).Add(ctx, drivePlace("c", true), 0, nil, nil, nil); code(err) != localapi.ErrBackupSetup {
		t.Errorf("Add on a setup-only read: %v", err)
	}
	keys := &mut4ChoiceKernel{keysFail: keysFail{anchors: kernelsock.ErrSetupOnly}}
	if err := mut4Choice(keys).Add(ctx, drivePlace("c", true), 0, nil, nil, nil); code(err) != localapi.ErrBackupSetup {
		t.Errorf("Add with setup-only keys: %v", err)
	}
}

// backupchoice.go: Add and Remove read the kernel again after the change,
// so the schedule's view (and STATUS) has it at once.
func mut4BackupChoiceRereadsAfterEachChange(t *testing.T) {
	r := newChoiceRig(t)
	if err := r.add(drivePlace("a", true), r.anchors[0]); err != nil {
		t.Fatal(err)
	}
	if v, _ := r.c.S.snapshot(); len(v.Targets) != 1 {
		t.Fatalf("after Add the schedule's view has %d destinations", len(v.Targets))
	}
	if err := r.c.Remove(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
	if v, _ := r.c.S.snapshot(); len(v.Targets) != 1 || !v.Targets[0].Removed {
		t.Fatalf("after Remove the schedule's view is %+v", v.Targets)
	}
}

// cgroot.go: an unreadable /proc/self/cgroup is its own error, the first
// cgroup v2 entry is the broker's, a file with none says so, and opening
// the machines logs the io.weight note.
func mut4DelegatedRootReadsTheFirstV2Entry(t *testing.T) {
	h, own := fakeCgroupfs(t, true)
	gone := h
	gone.ProcSelf = filepath.Join(t.TempDir(), "none")
	if _, err := delegatedRoot(gone, "", false); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("no /proc/self/cgroup: %v", err)
	}
	if err := os.WriteFile(h.ProcSelf, []byte("0::/system.slice/agentos.service\n0::/elsewhere\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if root, err := delegatedRoot(h, "", false); err != nil || root != own {
		t.Errorf("two v2 entries: %q, %v; want the first, %q", root, err, own)
	}
	for _, b := range []string{"1:memory:/foo\n", "0::system.slice\n"} {
		os.WriteFile(h.ProcSelf, []byte(b), 0o644)
		if _, err := delegatedRoot(h, "", false); err == nil || !strings.Contains(err.Error(), "no cgroup v2 entry") {
			t.Errorf("%q: %v", b, err)
		}
	}
	os.WriteFile(h.ProcSelf, []byte("0::/system.slice/agentos.service\n"), 0o644)
	for _, c := range []string{"broker", "machines"} {
		os.MkdirAll(filepath.Join(own, c), 0o755)
	}
	os.WriteFile(filepath.Join(own, "machines", "cgroup.controllers"), []byte("cpu io memory pids"), 0o644)
	os.WriteFile(filepath.Join(own, "machines", "cgroup.subtree_control"), []byte("cpu io memory pids"), 0o644)
	mem, err := budget.ForHost(7680, 4, budget.Floor())
	if err != nil {
		t.Fatal(err)
	}
	buf := mut3Log(t)
	if _, err := openMachines(h, "", false, mem); err != nil {
		t.Fatal(err)
	}
	mut4Logs(t, buf.String(), "cgroup: iocost is off on every disk (io.cost.qos)")
}

// mut4Setup's first SetupOpen ends the probe's context and answers
// unreachable; any later call is counted and answers running.
type mut4Setup struct {
	cancel func()
	calls  int
}

func (f *mut4Setup) SetupOpen(context.Context) (bool, error) {
	f.calls++
	if f.calls == 1 {
		f.cancel()
		return false, kernelsock.ErrUnreachable
	}
	return false, nil
}

// kernel.go: between tries the probe waits, and shutdown ends it there.
func mut4ReachKernelWaitsAndStopsOnShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	f := &mut4Setup{cancel: cancel}
	reachKernel(ctx, f, time.Hour, func(string, ...any) {})
	if f.calls != 1 {
		t.Errorf("SetupOpen called %d times; shutdown during the wait should end the probe after 1", f.calls)
	}
}

// learnstate.go: a dir that is no glob pattern is an error, and what
// removeLearned could not remove is logged.
func mut4RemoveLearnedSaysWhatStayed(t *testing.T) {
	if err := sweepLearnTemp(filepath.Join(t.TempDir(), "a[")); !errors.Is(err, filepath.ErrBadPattern) {
		t.Errorf("sweep of a bad pattern: %v", err)
	}
	sweep, remove := sweepTemp, removeAll
	t.Cleanup(func() { sweepTemp, removeAll = sweep, remove })
	sweepTemp = func(string) error { return errors.New("temp stuck") }
	removeAll = func(string) error { return errors.New("state stuck") }
	buf := mut3Log(t)
	if removeLearned(t.TempDir()) {
		t.Error("removeLearned reports all gone")
	}
	mut4Logs(t, buf.String(), "learn: crash-left temp files not removed: temp stuck",
		"learn: old learning state "+learnedFiles[0]+" not removed: state stuck")
}

// planwire.go: with no vault process wired, no plan is granted or private.
func mut4PlanAnswersWithNoVault(t *testing.T) {
	if planGranted(nil, "p") || planPrivateOK(nil, "p") {
		t.Error("no vault process reads as granted or private")
	}
}

// providerjournal.go: with no journal wired, the run is logged.
func mut4ProviderRunLoggedWhenUnwired(t *testing.T) {
	buf := mut3Log(t)
	providerJournal{}.journal(provagent.Event{Machine: "m1", Provider: "p", TaskClass: "c", Outcome: "ok", ResultBytes: 3, Elapsed: time.Second})
	mut4Logs(t, buf.String(), "provider run (journal unwired): m1 provider-p c: provider run ok: 3 result bytes in 1s")
}

// secondline.go: a locked vault reads as nothing to say whatever state it
// came with, each ask's context ends when the ask does, and no texting
// account is asked nothing.
func mut4SecondLineReadsLockedAsOKAndEndsItsAsk(t *testing.T) {
	var asked, askedTexts context.Context
	s := &secondLine{
		get: func(ctx context.Context) (modelroute.SecondLineState, error) {
			asked = ctx
			return modelroute.SecondLineConfirm, modelroute.ErrVaultLocked
		},
		texts: func(ctx context.Context) (modelroute.TextsState, error) {
			askedTexts = ctx
			return modelroute.TextsSignIn, modelroute.ErrVaultLocked
		},
		st: modelroute.SecondLineConfirm, tx: modelroute.TextsSignIn,
	}
	s.refresh(context.Background())
	s.refreshTexts(context.Background())
	if s.st != modelroute.SecondLineOK || s.tx != modelroute.TextsOK {
		t.Errorf("locked vault: %q %q, want OK", s.st, s.tx)
	}
	if asked.Err() == nil || askedTexts.Err() == nil {
		t.Error("an ask's context outlives the ask")
	}
	(&secondLine{}).refreshTexts(context.Background()) // no texts: no call
}

// setupsignin.go: a machine manager that will not open is logged.
func mut4SetupHostLogsAFailedOpen(t *testing.T) {
	h := newSetupHost(func(context.Context) (provagent.Host, error) { return nil, errors.New("no kvm") })
	defer h.Close(context.Background())
	buf := mut3Log(t)
	if _, err := h.CreateProviderWorker(context.Background(), "w", vm.Spec{}, nil); err == nil {
		t.Fatal("a worker with no machines")
	}
	mut4Logs(t, buf.String(), "setup: sign-in machines: no kvm")
}

// restoreconfirm.go: a destination's name keeps only plain characters,
// trimmed, at most 24, and none is "its drive".
func mut4PlainNameKeepsPlainShortText(t *testing.T) {
	for in, want := range map[string]string{
		"Drive\u20ac 1!":        "Drive 1",
		"  x  ":                 "x",
		strings.Repeat("a", 30): strings.Repeat("a", 24),
		"\u20ac\u20ac":          "its drive",
	} {
		if got := plainName(in); got != want {
			t.Errorf("plainName(%q) = %q, want %q", in, got, want)
		}
	}
}

// setup.go: shutdown before the owner finishes is run's error, the Owner
// Card step's own error is cardStep's, and enrollErr keeps nil nil.
func mut4SetupAnswersShutdownAndItsStepsErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if owner, err := newSetupMode(t).run(ctx); !errors.Is(err, context.Canceled) || owner != "" {
		t.Errorf("shut down during setup: %q, %v", owner, err)
	}
	mut4SetupWaitsForItsOpsBeforeReturning(t)
	// A finished setup stops its sockets itself (run's stop()), with no
	// shutdown to end them.
	TestAgentosdServesSetupUntilFinishThenReadsTheRecord(t)
	want := errors.New("card reader gone")
	if _, err := (setupMode{Card: func() (cardHold, error) { return nil, want }}).cardStep(); !errors.Is(err, want) {
		t.Errorf("Owner Card step failed: %v", err)
	}
	if err := enrollErr(nil); err != nil {
		t.Errorf("enrollErr(nil) = %v", err)
	}
	if err := recoveryCode(nil); err != nil {
		t.Errorf("recoveryCode(nil) = %v", err) // recovery.go
	}
}

// mut4LostFake is a lost-card kernel whose reads answer what the test sets.
type mut4LostFake struct {
	keysFail
	readErr, idErr error
}

func (k *mut4LostFake) Backups(context.Context) (kernelsock.BackupsView, error) {
	return kernelsock.BackupsView{Recipient: strings.Repeat("ab", 16)}, k.readErr
}
func (k *mut4LostFake) Backup(context.Context) ([]kernelsock.Taken, error) { return nil, nil }
func (k *mut4LostFake) RecoveryRotate(context.Context, string, key.Cosign) ([]byte, error) {
	return []byte("approval"), nil
}
func (k *mut4LostFake) RecoveryCardID(context.Context) (string, error) {
	return strings.Repeat("cd", 16), k.idErr
}
func (k *mut4LostFake) RecoveryCard(context.Context, key.Cosign) ([]byte, error) { return nil, nil }
func (k *mut4LostFake) RecoveryCardDone(context.Context) error                   { return nil }

func mut4Lost(t *testing.T, k *mut4LostFake) *lostCard {
	dir := t.TempDir()
	return &lostCard{K: k, S: newBackupSchedule(k), Request: filepath.Join(dir, "request"), Shown: filepath.Join(dir, "shown"),
		Reboot: func(context.Context) error { return errors.New("no systemd") }, Booted: func() time.Time { return time.Now().Add(-time.Hour) }}
}

// lostcard.go: each read or key failure before a tap is its own code, a
// shown record or restart that fails is logged, and a withdraw is logged.
func mut4LostCardAnswersEachFailureAsItself(t *testing.T) {
	ctx := context.Background()
	setup := &mut4LostFake{readErr: kernelsock.ErrSetupOnly}
	if _, err := mut4Lost(t, setup).LostBegin(ctx); code(err) != localapi.ErrRecoverySetup {
		t.Errorf("LostBegin on a setup-only read: %v", err)
	}
	if err := mut4Lost(t, setup).Lost(ctx, nil, nil, nil); code(err) != localapi.ErrRecoverySetup {
		t.Errorf("Lost on a setup-only read: %v", err)
	}
	keys := &mut4LostFake{keysFail: keysFail{anchors: kernelsock.ErrSetupOnly}}
	if err := mut4Lost(t, keys).Lost(ctx, nil, nil, nil); code(err) != localapi.ErrRecoverySetup {
		t.Errorf("Lost with setup-only keys: %v", err)
	}
	if _, err := mut4Lost(t, &mut4LostFake{idErr: kernelsock.ErrSetupOnly}).LostCard(ctx, nil, nil, nil); code(err) != localapi.ErrRecoverySetup {
		t.Errorf("LostCard with a setup-only card ID: %v", err)
	}
	if _, err := mut4Lost(t, keys).LostCard(ctx, nil, nil, nil); code(err) != localapi.ErrRecoverySetup {
		t.Errorf("LostCard with setup-only keys: %v", err)
	}

	l := mut4Lost(t, &mut4LostFake{})
	l.Request = filepath.Join(l.Request, "under-a-file")
	if err := os.WriteFile(filepath.Dir(l.Request), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := l.Restart(ctx); code(err) != localapi.ErrRecoveryUnavailable {
		t.Errorf("Restart with an unreadable request: %v", err)
	}

	buf := mut3Log(t)
	l = mut4Lost(t, &mut4LostFake{})
	if err := os.WriteFile(l.Request, []byte("approval"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := l.Restart(ctx); code(err) != localapi.ErrRecoveryUnavailable {
		t.Errorf("Restart that cannot reboot: %v", err)
	}
	if err := l.LostWithdraw(ctx); err != nil {
		t.Fatal(err)
	}
	l.Shown = filepath.Join(t.TempDir(), "none", "shown")
	l.writeShown(shown{ID: strings.Repeat("cd", 16)})
	mut4Logs(t, buf.String(), "recovery key: restart: no systemd", LogLostWithdrawn, "recovery key: record the card shown: ")
}

// mut4LostKernel answers RecoveryRotate and RecoveryCard with the set
// errors, after the tap has verified.
type mut4LostKernel struct {
	lostKernel
	rotateErr, cardErr error
}

func (k *mut4LostKernel) RecoveryRotate(context.Context, string, key.Cosign) ([]byte, error) {
	return nil, k.rotateErr
}
func (k *mut4LostKernel) RecoveryCard(context.Context, key.Cosign) ([]byte, error) {
	return nil, k.cardErr
}

// lostcard.go: on an anchor's good tap, the kernel's refusal of the
// rotation or the card, and a request that will not file, are each their
// own answer.
func mut4LostCardTappedFailuresAreTheirOwn(t *testing.T) {
	ctx := context.Background()
	r := newLostRig(t, strings.Repeat("ab", 16))
	b, err := r.l.LostBegin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ad, cd, sig := r.anchors[0].get(t, b.Challenge)
	real := r.l.K
	r.l.K = &mut4LostKernel{lostKernel: real, rotateErr: kernelsock.ErrSetupOnly}
	if err := r.l.Lost(ctx, ad, cd, sig); code(err) != localapi.ErrRecoverySetup || r.filed() != nil {
		t.Errorf("a refused rotation: %v, filed %q", err, r.filed())
	}
	r.l.K = real
	r.l.Request = filepath.Join(t.TempDir(), "none", "request")
	buf := mut3Log(t)
	if err := r.l.Lost(ctx, ad, cd, sig); code(err) != localapi.ErrRecoveryUnavailable {
		t.Errorf("a request that will not file: %v", err)
	}
	mut4Logs(t, buf.String(), "recovery key: file the lost-card request: ")

	r.hold(strings.Repeat("cd", 16), 7)
	cb, err := r.l.LostCardBegin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ad, cd, sig = r.anchors[0].get(t, cb.Challenge)
	for want, kerr := range map[string]error{localapi.ErrRecoveryNoCard: kernelsock.ErrNoRecoveryCard, localapi.ErrRecoverySetup: kernelsock.ErrSetupOnly} {
		r.l.K = &mut4LostKernel{lostKernel: real, cardErr: kerr}
		if c, err := r.l.LostCard(ctx, ad, cd, sig); code(err) != want || c.Card != nil {
			t.Errorf("RecoveryCard answering %v: %v, %v", kerr, c, err)
		}
	}
}

// setup.go: run returns only once the ops it was serving have answered
// (srv.Wait), so nothing serves setup after it.
func mut4SetupWaitsForItsOpsBeforeReturning(t *testing.T) {
	m := newSetupMode(t)
	entered, release := make(chan struct{}, 1), make(chan struct{})
	m.Progress = func() localapi.SetupProgress {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return localapi.SetupProgress{Phase: "ready"}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { m.run(ctx); close(done) }()
	c := bridgeclient.Client{Path: filepath.Join(m.Dir, localapi.Socket)}
	go func() {
		for ctx.Err() == nil {
			cctx, end := context.WithTimeout(context.Background(), 5*time.Second)
			err := c.Call(cctx, localapi.OpSetupProgress, nil, nil)
			end()
			if err == nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("setup never served a progress call")
	}
	cancel()
	select {
	case <-done:
		t.Error("run returned while it was still answering an op")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("run did not return once its last op answered")
	}
}
