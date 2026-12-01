package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ghbmrk/agentos/broker/admission"
	"github.com/ghbmrk/agentos/broker/clock"
	"github.com/ghbmrk/agentos/broker/daemon"
	"github.com/ghbmrk/agentos/broker/question"
)

// REQ: CAP-10, CH-15, ARC-6

// Agents' questions run in agentosd (W9): the guest tools reach the book
// with the lineage as asker, the owner channel's answer hook and the
// gate's shared budget are the book's, and with no owner channel nothing
// is offered.
func TestQuestionsRunInAgentosd(t *testing.T) {
	dir := t.TempDir()
	qs := &questions{}
	cfg := daemon.Config{
		JournalPath: filepath.Join(dir, "journal.log"), SocketDir: filepath.Join(dir, "run"),
		OwnerNumber: ownerNum, ModemUID: os.Getuid(), Admission: admission.Config{CapacityMB: 4500, HeadroomMB: 600},
		OwnerState: filepath.Join(dir, "owner.json"),
	}
	qs.wire(&cfg) // as main does
	if len(cfg.Notes) != 1 {
		t.Fatalf("wired %d STATUS notes, want the clock line", len(cfg.Notes))
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer qs.wait() // after cancel: the loops write into dir until they stop
	defer cancel()
	if _, ok := qs.Answer(ctx, "Q100 yes"); ok {
		t.Fatal("answered before the book opened")
	}
	if qs.tools() != nil {
		t.Fatal("tools offered before the book opened")
	}
	d, err := daemon.Run(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Until the guard opens, STATUS says the time check is not running
	// (#1246).
	if l := qs.Clock(); l != clockNotRunning {
		t.Fatalf("clock line before the guard opened: %q", l)
	}
	if err := qs.open(ctx, d, &preempter{}, defaultQuestionConfig(dir)); err != nil {
		t.Fatal(err)
	}
	bookLoopRuns(t)
	// STATUS carries the guard's time check (W9a, UX R3 on #95).
	if l := qs.Clock(); !strings.HasPrefix(l, "Time check: ") {
		t.Fatalf("STATUS clock line: %q", l)
	}
	if qs.tools() == nil {
		t.Fatal("no tools for the guest plane once the book is open")
	}

	text, handled, err := qs.Call(ctx, "agent", "agent", question.ToolAsk,
		json.RawMessage(`{"request_id":"q1","question":"Which slot?","choices":["9:00","9:30"],"default":"9:30","wait_minutes":30}`))
	if err != nil || !handled {
		t.Fatalf("ask: %v %v", handled, err)
	}
	var res question.ToolResult
	if err := json.Unmarshal([]byte(text), &res); err != nil || res.Question != "Q100" {
		t.Fatalf("ask result %s", text)
	}
	if _, _, err := qs.Call(ctx, "other", "other", question.ToolStatus, json.RawMessage(`{"request_id":"q1"}`)); err == nil {
		t.Fatal("another lineage read the question")
	}
	if _, handled, _ := qs.Call(ctx, "agent", "agent", "effect_request", nil); handled {
		t.Fatal("took the effect tool")
	}
	// Hidden is owner.SecretShaped: an answer only it calls secret-shaped
	// (a short code beside a code word; the book's own checks pass it) is
	// refused.
	if reply, ok := cfg.Answer(ctx, "Q100 my pin is A1B2"); !ok || !strings.Contains(reply, "Codes and keys") {
		t.Fatalf("secret-shaped answer: %q %v", reply, ok)
	}
	if reply, ok := cfg.Answer(ctx, "Q100 9:00"); !ok || !strings.Contains(reply, "Q100") {
		t.Fatalf("answer hook: %q %v", reply, ok)
	}
	// Reserve is the gate's: with the hour's CH-15 budget spent on the
	// gate, a new question is held, not texted.
	for d.Gate().Reserve(false) {
	}
	text, _, err = qs.Call(ctx, "agent", "agent", question.ToolAsk,
		json.RawMessage(`{"request_id":"q2","question":"Lunch at noon?","default":"yes","wait_minutes":30}`))
	if err != nil || !strings.Contains(text, `"state":"held"`) {
		t.Fatalf("question with the budget spent: %s %v", text, err)
	}
	// A locked session never reaches the hook, so the reply is the unlock
	// prompt (the hook's own tests cover the unlocked path).
	if got := d.Owner().Handle(ctx, ownerNum, "Q100 9:30"); len(got) != 1 || !strings.HasPrefix(got[0], "Locked.") {
		t.Fatalf("locked reply: %q", got)
	}

	// No owner channel: the book does not open.
	cfg2 := cfg
	cfg2.OwnerState, cfg2.JournalPath, cfg2.SocketDir = "", filepath.Join(dir, "j2.log"), filepath.Join(dir, "run2")
	d2, err := daemon.Run(ctx, cfg2)
	if err != nil {
		t.Fatal(err)
	}
	if err := (&questions{}).open(ctx, d2, &preempter{}, defaultQuestionConfig(t.TempDir())); err == nil {
		t.Fatal("opened with no owner channel")
	}
}

// REQ: TIM-1, CH-11

// W9a (L3 S1 on #95): an unreadable clock.json restricts the guard until
// phone-network time agrees, which with no carrier is never; STATUS says
// so, since the guard texts nothing yet.
func TestStatusShowsAnUnreadableClockRestriction(t *testing.T) {
	dir := t.TempDir()
	qs := &questions{}
	cfg := daemon.Config{
		JournalPath: filepath.Join(dir, "journal.log"), SocketDir: filepath.Join(dir, "run"),
		OwnerNumber: ownerNum, ModemUID: os.Getuid(), Admission: admission.Config{CapacityMB: 4500, HeadroomMB: 600},
		OwnerState: filepath.Join(dir, "owner.json"),
	}
	qs.wire(&cfg)
	ctx, cancel := context.WithCancel(context.Background())
	defer qs.wait() // after cancel: the loops write into dir until they stop
	defer cancel()
	d, err := daemon.Run(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	qc := defaultQuestionConfig(dir)
	if err := os.WriteFile(qc.ClockPath, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := qs.open(ctx, d, &preempter{}, qc); err != nil {
		t.Fatal(err)
	}
	if l := qs.Clock(); !strings.HasPrefix(l, "Time check: saved check unreadable since") {
		t.Fatalf("STATUS clock line: %q", l)
	}
}

// UX-98-1: STATUS shows the time check only for exceptions. Agreement adds
// nothing; a disagreement, a hold and every degraded check stay visible.
func TestClockLineOnlyForExceptions(t *testing.T) {
	t.Run("TIM1StatusLineIsTheInterval", tim1StatusLineIsTheInterval)
	t.Run("TIM1NoGuardLineNamesNoRestrictedMode", tim1NoGuardLineNamesNoRestrictedMode)
	t.Run("TIM1QuestionClockIsTheInterval", tim1QuestionClockIsTheInterval)
	t.Run("TIM1UnverifiedBootStillDefaults", tim1UnverifiedBootStillDefaults)
	if l := clockLine(clock.Status{State: clock.Agreed}, time.UTC); l != "" {
		t.Fatalf("agreed: %q", l)
	}
	for _, st := range []clock.State{clock.Disagree, clock.Held, clock.NetworkOnly, clock.CarrierOnly, clock.Unchecked} {
		if l := clockLine(clock.Status{State: st}, time.UTC); !strings.HasPrefix(l, "Time check: ") {
			t.Fatalf("state %v: %q", st, l)
		}
	}
}

// REQ: TIM-1

// CLOCK-guard-own (#1246): the box clock guard is its own dependency. A
// question store that fails to load, or no owner channel, leaves the
// guard open, so STATUS still reads it; a guard that never opened reads
// as not running.
func TestTheClockGuardOutlivesAQuestionStoreFailure(t *testing.T) {
	var unopened questions
	if l := unopened.Clock(); l != clockNotRunning {
		t.Fatalf("STATUS clock line with no guard: %q", l)
	}
	unopenedRefusesAsks(t, &unopened)

	for _, ownerless := range []bool{false, true} {
		dir := t.TempDir()
		qs := &questions{}
		cfg := daemon.Config{
			JournalPath: filepath.Join(dir, "journal.log"), SocketDir: filepath.Join(dir, "run"),
			OwnerNumber: ownerNum, ModemUID: os.Getuid(), Admission: admission.Config{CapacityMB: 4500, HeadroomMB: 600},
			OwnerState: filepath.Join(dir, "owner.json"),
		}
		if ownerless {
			cfg.OwnerState = ""
		}
		qs.wire(&cfg)
		ctx, cancel := context.WithCancel(context.Background())
		d, err := daemon.Run(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		qc := defaultQuestionConfig(dir)
		// An unreadable saved check keeps the guard disagreeing until phone-network
		// time agrees, which here is never; the question store is corrupt.
		for _, p := range []string{qc.ClockPath, qc.Path} {
			if err := os.WriteFile(p, []byte("{not json"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		caps := newCapState("")
		qs.start(ctx, d, &preempter{}, qc, caps)
		guardChecks(t, qs.g.Load())
		if !caps.questionsOff.Load() {
			t.Fatalf("ownerless %v: questions opened on a corrupt store", ownerless)
		}
		if qs.tools() != nil {
			t.Fatalf("ownerless %v: question tools offered", ownerless)
		}
		if qs.g.Load() == nil {
			t.Fatalf("ownerless %v: the clock guard did not open", ownerless)
		}
		if qs.g.Load().Status().State != clock.Disagree {
			t.Fatalf("ownerless %v: the guard's disagreement did not hold", ownerless)
		}
		if l := qs.Clock(); !strings.HasPrefix(l, "Time check: saved check unreadable since") {
			t.Fatalf("ownerless %v: STATUS clock line: %q", ownerless, l)
		}
		cancel()
		qs.wait()
	}
}
