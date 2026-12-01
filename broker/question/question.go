package question

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ghbmrk/agentos/broker/guesterr"
	"github.com/ghbmrk/agentos/broker/kernel/privfile"
)

// A guest asks the owner a question with a default and a wait (CAP-10).
// The broker texts it, matches the owner's tagged reply back to it, and,
// when no reply has come by the deadline, closes it on the default and
// lists that in the digest. The broker's own timer decides the lapse:
// nothing the guest sends moves a question. A default, or an answer,
// carries no authority. This package reaches neither the journal nor the
// grants gate (boundary_test.go); an irreversible effect that follows
// still needs its own approval (REV-2).

// Bounds the broker puts on a question (P3-8 Q2, Q3).
const (
	DefaultMinWait      = 5 * time.Minute
	DefaultMaxWait      = 24 * time.Hour
	DefaultPerAsker     = 3
	DefaultMaxOpen      = 8
	DefaultSendsPerHour = 3 // CH-15's default for unsolicited texts
	// DefaultMaxSendsPerHour is the ceiling on question texts in any hour,
	// open chat included, once PerHour or Chat is wired: CH-15's highest
	// TEXTS setting.
	DefaultMaxSendsPerHour = 20
	DefaultRestartGrace    = 2 * time.Minute
	DefaultKeep            = 4 * 24 * time.Hour
	// DefaultWaitersPerMachine is how many owner_question_status calls
	// one machine may hold open at once (PQ3): the guest plane serves a
	// machine 8 requests at a time (guest G1), and its bridge holds one
	// for owner messages, so two leaves the rest for effects and models.
	DefaultWaitersPerMachine = 2

	// MaxPerText is how many questions share one owner text (PQ1).
	MaxPerText = 3
	// MaxPoll bounds one owner_question_status wait (PQ3), as the guest
	// plane's own /owner/next poll is bounded.
	MaxPoll = 25 * time.Second
	// DefaultAgedAfter is how long a question waits unsent before its
	// text may go ahead of a waiting approval batch (PQ5; Config.Reserve).
	DefaultAgedAfter = time.Hour

	// DefaultMaxWidth is the widest interval the book dates records from:
	// twice the clock guard's agreeing tolerance (clock.DefaultTolerance).
	// Wider, the book runs on the monotonic clock (Q9).
	DefaultMaxWidth = 10 * time.Minute

	MaxText = 200 // runes
	// MaxRendered is the longest owner text a question may render to, in
	// bytes: control.MaxText (459), since Notify adds no label (CH-21),
	// so Fit never cuts off the default or the deadline
	// (owner/question_test.go pins both).
	MaxRendered = 459
	MaxDefault  = 80
	MaxChoices  = 4
	MaxChoice   = 40
	MaxAnswer   = 480
)

// ErrTooMany: the asker, or the box, has as many open questions as allowed.
var ErrTooMany error = guesterr.New("question: too many open questions; wait for one to be answered or to lapse")

// ErrNotFound: no question by that request ID for this asker.
var ErrNotFound error = guesterr.New("question: no such question")

// ErrNotSent, wrapped by a Send or Converse error, means the text
// provably did not go (the modem refused it, or the channel held it).
var ErrNotSent = errors.New("question: text not sent")

// ErrConflict: the request ID was already used for another question.
var ErrConflict error = guesterr.New("question: request ID already used for a different question")

// State is where a question stands.
type State string

const (
	// Held: not texted yet (pacing, quiet hours, no modem, or the clock
	// interval has no known start), or texted but the interval has no
	// known start, so the deadline is not running.
	Held State = "held"
	// Waiting: texted; the deadline is running.
	Waiting State = "waiting"
	// Answered: the owner replied in time.
	Answered State = "answered"
	// Defaulted: no reply by the deadline; the default stands.
	Defaulted State = "defaulted"
	// NotAsked: still unsent when the asker's ask-by time passed, so the
	// owner never saw it (PQ2).
	NotAsked State = "not_asked"
)

// Spec is what a guest asks.
type Spec struct {
	Text    string
	Default string
	// Choices, when set, are the only answers (at most MaxChoices); the
	// default must be one of them.
	Choices []string
	// Wait is how long after the owner is texted the default takes over.
	// It is clamped to [MinWait, MaxWait].
	Wait time.Duration
	// AskWithin, when set, is how long after asking the question may
	// still be texted; past it, an unsent question closes NotAsked (PQ2).
	// It is clamped to [MinWait, MaxWait].
	AskWithin time.Duration
}

// Status is what the asker learns.
type Status struct {
	ID    string // the tag the owner replies with, e.g. "Q4"
	State State
	// Answer is the owner's answer (FromOwner) or the default.
	Answer    string
	FromOwner bool
	// Late is an owner reply that came after the default had been taken.
	Late     string
	Default  string
	Deadline time.Time // zero unless the deadline is running
	Reason   string
}

// Config configures a Book.
type Config struct {
	// Send texts the owner at once. The wiring passes
	// owner.Channel.NotifyNow: the question is agent-written, so it goes
	// out with no label (CH-21), checked, with secret-shaped text replaced
	// (CH-19), and it is never held, since its deadline starts when Send
	// returns nil (#989, #1563). The Book paces it itself: Quiet and
	// Reserve. An error wrapping ErrNotSent means the text provably did
	// not go: its questions stay held for a retry under the same IDs. Any
	// other error may have sent it, so the send is booked as if it went:
	// counted toward the hour, its questions waiting, never texted twice
	// (#2363, D-116). Required.
	Send func(text string) error
	// Interval is the time for deadlines: the clock guard's credible
	// interval (clock.Guard.Interval), true time lying between earliest
	// and latest (TIM-1). A move that widens (a default on timeout, the
	// end of a restart grace, of an hour's pacing, of quiet hours, or of a
	// closed question's tag) waits until earliest passes it; one that
	// narrows (an ask-by) fires once latest does (reading). A zero
	// earliest (no known start), an interval wider than MaxWidth or an
	// error runs the book on the monotonic clock instead (Q15). Required.
	Interval func(context.Context) (earliest, latest time.Time, err error)
	// Reveal raises the reading machine's label to private before it is
	// given text the owner wrote (REV-5). An error withholds the answer.
	// Nil withholds every owner answer.
	Reveal func(machine string) error
	// Quiet reports the owner's quiet hours: questions wait to be texted
	// until they end (CH-15). Nil: never quiet.
	Quiet func(time.Time) bool
	// QuietHours reports whether the owner set quiet hours at all. While
	// the interval has no start, or spans a day, questions wait only if
	// so (PQ4). Nil, with Quiet set: assume set.
	QuietHours func() bool
	// Path keeps questions and pending digest lines across restarts
	// (0600). Empty keeps nothing.
	Path string
	// Location renders times in texts; nil means time.Local.
	Location *time.Location
	// Hidden reports whether Send would withhold the text as secret-shaped
	// (owner.SecretShaped). Such a question is refused at Ask, since the
	// owner would see only a pointer and it would still default. Nil:
	// nothing is.
	Hidden func(string) bool
	// ApprovalsOpen reports whether the owner channel has an approval
	// request open. An untagged reply answers the only open question only
	// when none is, so a bare reply meant for a request never lands here.
	// Nil: untagged replies are never answers.
	ApprovalsOpen func() bool
	// Reserve takes one text of the owner channel's CH-15 budget, shared
	// with approval requests, just before a question is texted; false
	// holds the question (Q3, UX-71-1). The wiring passes the gate's
	// Reserve, which refuses while an approval request waits to be sent
	// and counts the text in the same step. aged is set when the text's
	// first question has waited AgedAfter unsent: the gate then lets it
	// ahead of a waiting batch, at most once an hour (PQ5). Nil:
	// questions are paced alone, by SendsPerHour.
	Reserve func(aged bool) bool
	// PerHour is the owner's hourly limit on texts (TEXTS n, CH-15), read
	// at each send so a change takes effect at once. It bounds questions
	// on the urgent path too, which skips Reserve (D-129). Nil, or a value
	// below 1: SendsPerHour.
	PerHour func() int
	// Chat reports whether the owner's task chat is open (CH-15). A
	// question then is conversation: it goes by Converse, in quiet hours
	// too, without Reserve, and does not count toward the hour. Nil:
	// never open.
	Chat func() bool
	// Converse texts the owner as conversation (owner.Channel.Converse),
	// not counted toward the hour. Nil: Send.
	Converse func(text string) error
	// Mono reads a monotonic clock (any origin). While the interval has
	// no known start, a texted question's wait is counted on it, so a
	// missing start never stretches a deadline the owner was given (PQ4). Nil: the process's
	// monotonic clock.
	Mono func() time.Duration
	// Logf records store failures. Nil: discarded.
	Logf func(format string, args ...any)

	MinWait, MaxWait  time.Duration
	PerAsker, MaxOpen int
	SendsPerHour      int
	// MaxSendsPerHour bounds every question text in an hour, counted or
	// not, so a flooding agent stays bounded in an open chat too. Zero: SendsPerHour when PerHour and
	// Chat are nil, else DefaultMaxSendsPerHour; never below SendsPerHour.
	MaxSendsPerHour   int
	WaitersPerMachine int
	RestartGrace      time.Duration
	Keep              time.Duration
	// AgedAfter: a question held this long since it was asked leads the
	// next text and may go ahead of a waiting approval batch (PQ5).
	AgedAfter time.Duration
	// MaxWidth: an interval wider than this dates nothing (Q9).
	MaxWidth time.Duration
}

type entry struct {
	ID      string        `json:"id"`
	Asker   string        `json:"asker"`
	Req     string        `json:"req"`
	Text    string        `json:"text"`
	Default string        `json:"default"`
	Choices []string      `json:"choices,omitempty"`
	Wait    time.Duration `json:"wait"`
	// AskWithin is the asker's ask-by, counted from Asked: the start of
	// the first interval with one after the question was asked (PQ2).
	AskWithin time.Duration `json:"ask_within,omitempty"`
	Asked     time.Time     `json:"asked,omitempty"`

	State State `json:"state"`
	// Texted is set when the question's text went out; Sent and Deadline
	// stay zero for a text sent with no known start until the next
	// tick with one dates them (PQ4).
	Texted    bool      `json:"texted,omitempty"`
	Sent      time.Time `json:"sent,omitempty"`
	Deadline  time.Time `json:"deadline,omitempty"`
	Closed    time.Time `json:"closed,omitempty"`
	Answer    string    `json:"answer,omitempty"`
	FromOwner bool      `json:"from_owner,omitempty"`
	Late      string    `json:"late,omitempty"`

	// sentMono is Mono when the question was texted (monoSet), and
	// askedMono when it was asked (askMono). Monotonic time does not
	// survive a restart, so a loaded question takes the time of loading:
	// its wait and its age never run short.
	sentMono, askedMono time.Duration
	monoSet, askMono    bool
	// askLoaded: askedMono is the time of loading, which understates the
	// age, so with no known start the book cannot tell the ask-by (PQ2).
	askLoaded bool
	// span is the width of the reading Deadline was dated from, by this
	// process (spanSet); a loaded deadline's is up to MaxWidth.
	span    time.Duration
	spanSet bool
}

// texted reports whether e's text went out (Sent, from files written
// before Texted, or Texted).
func (e *entry) texted() bool { return e.Texted || !e.Sent.IsZero() }

func (e *entry) open() bool { return e.State == Held || e.State == Waiting }

// Open reports a question held or waiting for the owner: the sleeper does
// not stop the agent then (PE7 condition 2).
func (b *Book) Open() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, e := range b.qs {
		if e.open() {
			return true
		}
	}
	return false
}

// reading is one answer of Config.Interval: true time lies in [lo, hi]
// (TIM-1). A move that widens waits until lo passes it, and one that
// narrows fires once hi does. The times the book records are the bound
// that keeps each move safe: an ask is dated from lo, so its ask-by (a
// narrowing) is never late; a send, a deadline, a close and a restart
// grace from hi, so a lapse, the hour's end and a tag's release (each a
// widening) are never early. The owner is told the deadline from hi too,
// so a clock the owner reads anywhere in the interval never shows a
// deadline before the lapse. Only a reading at most MaxWidth wide is
// dated (ok): a wider one, or one with no known start, runs the book on
// the monotonic clock (Q15), so a forged far-off carrier time never dates
// a record that outlives it by more than MaxWidth (Security 1 on #7001).
// Quiet hours still read a wider span (waitsQuiet).
type reading struct {
	lo, hi time.Time
	dated  bool
}

func (r reading) ok() bool { return r.dated }

// read takes one reading. An error, a zero end or an inverted interval
// reads as no reading at all; a zero start, or a width past MaxWidth, as
// undated.
func (b *Book) read(ctx context.Context) reading {
	lo, hi, err := b.cfg.Interval(ctx)
	if err != nil || hi.IsZero() || !lo.IsZero() && hi.Before(lo) {
		return reading{}
	}
	return reading{lo: lo, hi: hi, dated: !lo.IsZero() && hi.Sub(lo) <= b.cfg.MaxWidth}
}

// dueLocked reports whether e may be texted: held, never sent, and not
// past its ask-by. With no known start the ask-by is read on the
// monotonic clock, and a question whose ask-by cannot be read that way
// (asked before a restart) waits for a known start (L3 MUST on #125).
func (b *Book) dueLocked(e *entry, r reading, m time.Duration) bool {
	if e.State != Held || e.texted() || b.askByPassed(e, r, m) {
		return false
	}
	// Any reading's end bounds true time from above, so an ask-by it has
	// not passed has not passed (Potency 1 on #7001).
	return r.ok() || e.AskWithin == 0 || e.askMono && !e.askLoaded || !r.hi.IsZero() && !e.Asked.IsZero()
}

// askByPassed reports whether e, unsent, is past its ask-by: on the
// monotonic clock from the ask, or once the interval's end passes it from
// Asked (a narrowing, TIM-1).
func (b *Book) askByPassed(e *entry, r reading, m time.Duration) bool {
	if e.AskWithin == 0 {
		return false
	}
	if e.askMono && !e.askLoaded && m-e.askedMono >= e.AskWithin {
		return true
	}
	return !r.hi.IsZero() && e.pastAskBy(r.hi) // any reading's end, dated or wide (Potency 1 on #7001)
}

func (e *entry) pastAskBy(now time.Time) bool {
	return e.AskWithin > 0 && !e.Asked.IsZero() && !now.Before(e.Asked.Add(e.AskWithin))
}

// tagged reports whether e's tag means something to the owner: it is
// open, or it was texted. A question closed without a text never showed
// its tag, so the tag is free again (PQ2).
func (e *entry) tagged() bool { return e.open() || e.texted() }

type file struct {
	Next      int      `json:"next"`
	Questions []*entry `json:"questions"`
	Digest    []string `json:"digest"`
	Refused   int      `json:"refused,omitempty"`
	// NotAskedLines and NotAskedMore count not-asked digest lines pending
	// and those past maxNotAskedLines, which the digest only counts.
	NotAskedLines int    `json:"not_asked_lines,omitempty"`
	NotAskedMore  int    `json:"not_asked_more,omitempty"`
	Sends         []send `json:"sends,omitempty"`
	// Sending is a text that was about to go out when the book was saved
	// (#2379). Files written before it have none.
	Sending *sending `json:"sending,omitempty"`
}

// sending is a question text saved before it is sent, so a crash between
// the send and the save that books it cannot text it again: a restart
// books it as sent at the recorded time, as an unknown outcome (D-116).
type sending struct {
	IDs  []string `json:"ids"`
	Send send     `json:"send"`
}

// send is one owner text, kept an hour for pacing (CH-15). Others are
// the askers of further questions that shared it (PQ1).
type send struct {
	At     time.Time `json:"at"` // zero for a text sent with no known start; else the interval's end
	Asker  string    `json:"asker"`
	Others []string  `json:"others,omitempty"`
	// Chat marks a text sent in an open task chat: conversation, so it
	// counts only toward MaxSendsPerHour (CH-15, #2363).
	Chat bool `json:"chat,omitempty"`
	// mono is Mono at the text, or at loading (monoSet), so pacing holds
	// with no known start (PQ4).
	mono    time.Duration
	monoSet bool
	// span is the width of the reading At came from.
	span time.Duration
}

// Book holds the box's questions.
type Book struct {
	cfg    Config
	stop   func(i int) bool   // tests: crash persist's file write after step i
	write  func([]byte) error // tests: replaces persist's file write
	sendMu sync.Mutex         // one sender at a time, so no question is texted twice
	mu     sync.Mutex
	qs     []*entry
	next   int
	digest []string
	// refused counts answers refused as code- or key-shaped since the last
	// digest: a guard hit the owner should see (security R1 on #71).
	refused int
	// notAskedLines are the not-asked lines pending in digest; past
	// maxNotAskedLines, notAskedMore counts the rest.
	notAskedLines, notAskedMore int
	sends                       []send
	sending                     *sending
	// loaded is set when questions came from disk; grace, set at the first
	// tick with a known start after that, is when lapsing resumes, so owner replies
	// the carrier queued while the box was down arrive first.
	loaded bool
	grace  time.Time
	// changed is closed, and replaced, whenever a question changes state,
	// waking owner_question_status waits (PQ3); waiters counts them by
	// machine.
	changed chan struct{}
	waiters map[string]int
}

// New opens a Book, loading Config.Path if it exists.
func New(cfg Config) (*Book, error) {
	if cfg.Send == nil || cfg.Interval == nil {
		return nil, errors.New("question: Send and Interval are required")
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	defi := func(n *int, v int) {
		if *n <= 0 {
			*n = v
		}
	}
	def(&cfg.MinWait, DefaultMinWait)
	def(&cfg.MaxWait, DefaultMaxWait)
	def(&cfg.RestartGrace, DefaultRestartGrace)
	def(&cfg.Keep, DefaultKeep)
	def(&cfg.AgedAfter, DefaultAgedAfter)
	def(&cfg.MaxWidth, DefaultMaxWidth)
	defi(&cfg.PerAsker, DefaultPerAsker)
	defi(&cfg.MaxOpen, DefaultMaxOpen)
	defi(&cfg.SendsPerHour, DefaultSendsPerHour)
	defi(&cfg.WaitersPerMachine, DefaultWaitersPerMachine)
	if cfg.MaxSendsPerHour <= 0 && (cfg.PerHour != nil || cfg.Chat != nil) {
		cfg.MaxSendsPerHour = DefaultMaxSendsPerHour
	}
	cfg.MaxSendsPerHour = max(cfg.MaxSendsPerHour, cfg.SendsPerHour)
	if cfg.Location == nil {
		cfg.Location = time.Local
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.Mono == nil {
		origin := time.Now()
		cfg.Mono = func() time.Duration { return time.Since(origin) }
	}
	b := &Book{cfg: cfg}
	if cfg.Path == "" {
		return b, nil
	}
	raw, err := os.ReadFile(cfg.Path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		var f file
		if err := json.Unmarshal(raw, &f); err != nil {
			return nil, fmt.Errorf("question: %s: %v", cfg.Path, err)
		}
		b.qs, b.next, b.digest, b.sends, b.refused = f.Questions, f.Next, f.Digest, f.Sends, f.Refused
		b.notAskedLines, b.notAskedMore = f.NotAskedLines, f.NotAskedMore
		b.loaded = len(b.qs) > 0
		m := cfg.Mono()
		if p := f.Sending; p != nil {
			var batch []*entry
			for _, id := range p.IDs {
				if e := b.byIDLocked(id); e != nil && !e.texted() {
					batch = append(batch, e)
				}
			}
			p.Send.mono, p.Send.monoSet = m, true
			b.textedLocked(batch, p.Send)
		}
		for _, e := range b.qs {
			if e.State == Held && !e.texted() {
				e.askedMono, e.askMono, e.askLoaded = m, true, true
			}
			if e.State == Waiting {
				// Every waiting question, dated or not, runs its wait again
				// on the monotonic clock from loading, so one dated before a
				// reboot still defaults if no reading is dated this boot
				// (L3 delta on #7001); its span is unknown (MaxWidth).
				e.sentMono, e.monoSet, e.spanSet = m, true, false
			}
		}
		for i := range b.sends {
			b.sends[i].mono, b.sends[i].monoSet = m, true
		}
	}
	return b, nil
}

// persist writes the book through. Called with mu held. A write that
// failed only at the directory sync (privfile.ErrUnsynced) renamed the new
// book into place, so it counts as written and is only logged: a caller
// that reverted memory would disagree with the file, and its next persist
// would undo the change on disk too (#4971).
func (b *Book) persist() error {
	err := b.writeBook()
	if errors.Is(err, privfile.ErrUnsynced) {
		b.cfg.Logf("question: persist: %v", err)
		return nil
	}
	return err
}

func (b *Book) writeBook() error {
	if b.cfg.Path == "" {
		return nil
	}
	raw, err := json.Marshal(file{Next: b.next, Questions: b.qs, Digest: b.digest, Sends: b.sends, Refused: b.refused,
		NotAskedLines: b.notAskedLines, NotAskedMore: b.notAskedMore, Sending: b.sending})
	if err != nil {
		return err
	}
	if b.write != nil {
		return b.write(raw)
	}
	return privfile.WriteAtomic(filepath.Dir(b.cfg.Path), filepath.Base(b.cfg.Path), raw, b.stop)
}

// save persists after a change that has already taken effect (a text
// sent, a lapse): a failure is logged, and a restart may repeat it.
func (b *Book) save(what string) {
	if err := b.persist(); err != nil {
		b.cfg.Logf("question: save after %s: %v", what, err)
	}
}

// flatten makes guest or owner text one line of printable characters, so
// a question cannot lay out what looks like a broker template.
func flatten(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

func (b *Book) normalize(s Spec) (Spec, error) {
	out := Spec{Text: flatten(s.Text), Default: flatten(s.Default), Wait: s.Wait, AskWithin: s.AskWithin}
	switch n := utf8.RuneCountInString(out.Text); {
	case n == 0:
		return out, guesterr.New("question: the question is empty")
	case n > MaxText:
		return out, guesterr.Newf("question: the question is longer than %d characters", guesterr.Num(MaxText))
	}
	switch n := utf8.RuneCountInString(out.Default); {
	case n == 0:
		return out, guesterr.New("question: a default is required")
	case n > MaxDefault:
		return out, guesterr.Newf("question: the default is longer than %d characters", guesterr.Num(MaxDefault))
	}
	if out.Wait <= 0 {
		return out, guesterr.New("question: a wait is required")
	}
	out.Wait = min(max(out.Wait, b.cfg.MinWait), b.cfg.MaxWait)
	if out.AskWithin < 0 {
		return out, guesterr.New("question: ask-by must be positive")
	}
	if out.AskWithin > 0 {
		out.AskWithin = min(max(out.AskWithin, b.cfg.MinWait), b.cfg.MaxWait)
	}
	if len(s.Choices) > MaxChoices {
		return out, guesterr.Newf("question: more than %d choices", guesterr.Num(MaxChoices))
	}
	found := len(s.Choices) == 0
	for _, c := range s.Choices {
		c = flatten(c)
		if w := strings.Fields(squeezeAll(c)); len(w) > 0 && controlWords[strings.ToUpper(w[0])] {
			return out, guesterr.New("question: a choice cannot be an owner-channel word (STOP, YES, NO, RUN...), since the channel takes it when sent alone; use words like \"go ahead\" or \"wait\"")
		}
		if c == "" || utf8.RuneCountInString(c) > MaxChoice {
			return out, guesterr.Newf("question: each choice must be 1 to %d characters", guesterr.Num(MaxChoice))
		}
		for _, o := range out.Choices {
			if strings.EqualFold(o, c) {
				return out, guesterr.New("question: choices repeat")
			}
		}
		if strings.EqualFold(c, out.Default) {
			out.Default, found = c, true
		}
		out.Choices = append(out.Choices, c)
	}
	if !found {
		return out, guesterr.New("question: the default must be one of the choices")
	}
	for _, t := range append([]string{out.Text, out.Default}, out.Choices...) {
		if codeShaped(t) {
			return out, guesterr.New("question: no 6 to 8 digit numbers; they read as codes")
		}
		if tagShape.MatchString(t) {
			return out, guesterr.New("question: no question tags (like Q104); the owner's answer to one question must never be steered to another")
		}
		if replyShape.MatchString(t) {
			return out, guesterr.New("question: no owner-channel replies (YES, NO, UNDO, RESUME... and an ID or code)")
		}
		if credWords.MatchString(t) || credWords.MatchString(squeeze(t)) {
			return out, guesterr.New("question: no questions about codes, PINs, passwords, keys or the Owner Card; they are never needed")
		}
	}
	q := &entry{ID: "Q999", Text: out.Text, Default: out.Default, Choices: out.Choices}
	text := b.renderBy(q, "by Mon 15:04")
	if t := b.renderBy(q, "within "+waitWords(out.Wait)); len(t) > len(text) {
		text = t
	}
	if len(text) > MaxRendered {
		return out, guesterr.Newf("question: the question, choices and default are too long for one text (%d bytes, at most %d)", guesterr.Num(len(text)), guesterr.Num(MaxRendered))
	}
	if b.cfg.Hidden != nil && b.cfg.Hidden(text) {
		return out, guesterr.New("question: it reads as carrying a secret, so the owner would not see it")
	}
	return out, nil
}

// squeezeAll turns everything but letters and digits into spaces, as the
// owner channel splits a message into words (owner fields): "(run)" and
// "yes, please" start with a channel word.
func squeezeAll(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return r
		}
		return ' '
	}, s)
}

// squeeze drops punctuation inside words ("pass-word", "P.I.N."), so the
// credential words match through it. The list is a backstop: a question
// carries no authority whatever it says (Q8), and answers are filtered.
func squeeze(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsSpace(r) {
			return r
		}
		return -1
	}, s)
}

// credWords are words that only a question fishing for a credential needs
// (security C2 on #71). The agent never needs a code, PIN, password,
// recovery key or anything on the Owner Card, so no question may name one.
var credWords = regexp.MustCompile(`(?i)\b(codes?|otps?|pins?|passwords?|passphrases?|recovery|seeds?|grids?|cells?|cards?|2fa|verification|authenticators?)\b`)

// keyShaped reports text shaped like part of an Owner Card recovery key
// (security C1 on #71): split on anything but letters and digits, two or
// more five-symbol groups, or one run of ten or more, of card-alphabet
// symbols mixing letters and digits.
func keyShaped(s string) bool {
	groups := 0
	for _, w := range strings.FieldsFunc(s, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		if !cardMixed(w) {
			continue
		}
		if len(w) >= 10 {
			return true
		}
		if len(w) == 5 {
			if groups++; groups >= 2 {
				return true
			}
		}
	}
	return false
}

// cardMixed reports whether w is all card-alphabet symbols and mixes
// letters and digits, as most groups of a random key do and words do not.
func cardMixed(w string) bool {
	letter, digit := false, false
	for _, r := range strings.ToUpper(w) {
		if !strings.ContainsRune(cardAlphabet, r) {
			return false
		}
		if r >= '0' && r <= '9' {
			digit = true
		} else {
			letter = true
		}
	}
	return letter && digit
}

// cardAlphabet is the Owner Card's symbol set (card.Alphabet).
const cardAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// controlWords are the owner channel's whole-message words (CH-11, and
// the channel's own replies). Sent alone they go to the channel, never to
// a question, so no choice may be one (#71 L3): a choice is what the owner
// is invited to send. A default is not; the owner answers with the tag
// ("Q104 no"), which the channel never takes.
var controlWords = map[string]bool{
	"STOP": true, "STATUS": true, "HELP": true, "YES": true, "NO": true, "UNDO": true, "MORE": true,
	"PUBLIC": true, "RUN": true, "RESUME": true, "UNLOCK": true, "PAUSE": true, "REVOKE": true,
}

// tagShape is a question tag. Questions from several lineages can share a
// text (PQ1), so a question naming a tag could steer the owner's answer
// to another lineage's question (security F1 on #117, CH-12, Q1).
var tagShape = regexp.MustCompile(`(?i)\bq[1-9][0-9]{2}\b`)

// replyShape is an owner-channel reply word with an ID or code after it:
// a question must not hand the owner a reply to copy (CH-12).
var replyShape = regexp.MustCompile(`(?i)\b(yes|no|undo|more|resume|unlock|pause|revoke|run)\b[^a-z0-9]*([a-z][0-9]{1,4}|[0-9]{4,})\b`)

// codeShaped reports a run of 6 or more digits, other than a phone-shaped
// one (10 or 11 digits, or 10 to 13 after a "+"), any Unicode digits counted,
// with digit groups joined across up to maxJoin separators ("482 913",
// "4-8-2-9-1-3"), as owner.SecretShaped does. A run is excused only when
// the whole run, exactly, is a strict date or a list of clock times
// (benign): when in doubt, refuse.
func codeShaped(s string) bool {
	start, end, n, gap := -1, 0, 0, 0
	flush := func() bool {
		intl := start > 0 && s[start-1] == '+'
		phone := n == 10 || n == 11 || intl && n >= 10 && n <= 13 // E.164 is at most 15 with the country code; 13 covers most
		hit := n >= 6 && !phone && !benign(s[start:end])
		start, n, gap = -1, 0, 0
		return hit
	}
	for i, r := range s {
		switch {
		case unicode.IsDigit(r):
			if n == 0 {
				start = i
			}
			n++
			gap = 0
			end = i + utf8.RuneLen(r)
		case n > 0 && gap < maxJoin && !unicode.IsLetter(r):
			gap++ // a short run of separators joins two groups
		default:
			if n > 0 && flush() {
				return true
			}
		}
	}
	return n > 0 && flush()
}

// Strict shapes a digit run may be and not be a code (#71 L3): clock times
// alone or in a list ("9:30, 10:00"), and dates with a four-digit year and
// real day and month ranges ("05/10/2026", "2026-10-05"), or a season
// ("2026/27", the next year). Amounts are not excused: "£1,250.00" is
// refused, and the owner writes it another way ("1250 pounds").
var (
	clockList = regexp.MustCompile(`^([01]?[0-9]|2[0-3]):[0-5][0-9](( ?[,–-] ?| )([01]?[0-9]|2[0-3]):[0-5][0-9])*$`)
	clockAt   = regexp.MustCompile(`([0-9]{1,2}):([0-9]{2})`)
	years     = regexp.MustCompile(`^((?:19|20)[0-9]{2}) ?[–-] ?((?:19|20)[0-9]{2})$`)
	dmy       = regexp.MustCompile(`^(0?[1-9]|[12][0-9]|3[01])([/.-])(0?[1-9]|[12][0-9]|3[01])([/.-])(19|20)[0-9]{2}$`)
	iso       = regexp.MustCompile(`^(19|20)[0-9]{2}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$`)
	season    = regexp.MustCompile(`^((?:19|20)[0-9]{2})/([0-9]{2})$`)
)

func benign(run string) bool {
	if iso.MatchString(run) {
		return true
	}
	if clockList.MatchString(run) {
		// Two or more times pass only as people write them: on the five
		// minutes and ascending ("9:30, 10:00"). "4:28, 9:13" could be any
		// code (#71 L3).
		ts := clockAt.FindAllStringSubmatch(run, -1)
		if len(ts) == 1 {
			return true
		}
		last := -1
		for _, t := range ts {
			h, _ := strconv.Atoi(t[1])
			m, _ := strconv.Atoi(t[2])
			if m%5 != 0 || h*60+m <= last {
				return false
			}
			last = h*60 + m
		}
		return true
	}
	if m := years.FindStringSubmatch(run); m != nil {
		a, _ := strconv.Atoi(m[1])
		b, _ := strconv.Atoi(m[2])
		return a < b
	}
	if m := dmy.FindStringSubmatch(run); m != nil {
		// Day and month in either order, but one of them is a month.
		a, _ := strconv.Atoi(m[1])
		b, _ := strconv.Atoi(m[3])
		return m[2] == m[4] && (a <= 12 || b <= 12)
	}
	if m := season.FindStringSubmatch(run); m != nil {
		y, _ := strconv.Atoi(m[1])
		yy, _ := strconv.Atoi(m[2])
		return (y+1)%100 == yy
	}
	return false
}

// maxJoin is the longest run of separators (anything but a letter or a
// digit) that joins two digit groups: "482 913", "482/913", "482:913",
// "4, 8, 2, 9, 1, 3".
const maxJoin = 3

func same(e *entry, s Spec) bool {
	if e.Text != s.Text || e.Default != s.Default || e.Wait != s.Wait || e.AskWithin != s.AskWithin || len(e.Choices) != len(s.Choices) {
		return false
	}
	for i := range e.Choices {
		if e.Choices[i] != s.Choices[i] {
			return false
		}
	}
	return true
}

// Ask records a question from asker (the guest's lineage) under its own
// request ID, and texts it if pacing allows. Asking again with the same
// request ID and question returns the same question.
func (b *Book) Ask(ctx context.Context, asker, req string, s Spec) (Status, error) {
	if asker == "" || req == "" {
		return Status{}, guesterr.New("question: asker and request ID are required")
	}
	s, err := b.normalize(s)
	if err != nil {
		return Status{}, err
	}
	now := b.read(ctx)
	b.mu.Lock()
	if e := b.findLocked(asker, req); e != nil {
		b.mu.Unlock()
		if !same(e, s) {
			return Status{}, ErrConflict
		}
		return b.Status(ctx, asker, req, "")
	}
	mine, all := 0, 0
	for _, e := range b.qs {
		if e.open() {
			all++
			if e.Asker == asker {
				mine++
			}
		}
	}
	if mine >= b.cfg.PerAsker || all >= b.cfg.MaxOpen {
		b.mu.Unlock()
		return Status{}, ErrTooMany
	}
	id := b.allocLocked()
	if id == "" {
		b.mu.Unlock()
		return Status{}, ErrTooMany
	}
	e := &entry{ID: id, Asker: asker, Req: req, Text: s.Text, Default: s.Default, Choices: s.Choices, Wait: s.Wait,
		AskWithin: s.AskWithin, State: Held}
	if now.ok() {
		e.Asked = now.lo // else the first tick with a known start sets it
	}
	e.askedMono, e.askMono = b.cfg.Mono(), true
	b.qs = append(b.qs, e)
	if err := b.persist(); err != nil {
		b.qs = b.qs[:len(b.qs)-1]
		b.mu.Unlock()
		// The os error names the store path. The guest must not see it.
		b.cfg.Logf("question: persist: %v", err)
		return Status{}, errors.New("the broker could not store that question; retry")
	}
	b.mu.Unlock()
	b.sendDue(ctx)
	return b.Status(ctx, asker, req, "")
}

// Tags are Q100 to Q999: four characters, so never an approval request
// ID, which is a letter and one or two digits (owner newIDLocked, CH-12);
// "YES Q104" is not an approval reply and "Q104 yes" is not a channel word.
const (
	firstTag = 100
	numTags  = 900
)

// mayTextLocked reports whether one more of asker's questions may be
// texted, with add[a] of a's questions already joined to the text being
// built. A texted question holds its tag until Keep after it closes, and
// an untexted one only while it is open, so at most numTags-MaxOpen
// texted questions are kept at once: an asker under the open cap always
// finds a tag, whatever TEXTS and Keep are, and a tag is never reused
// while the owner may still answer its question (P3-8 Q5, security B2 on
// #2372). Of that room, an asker may keep at most half, rounded up, of
// what the other askers leave, so no flood of lineages holds another's
// question: n flooders keep about 1/(n+1) of the room each, and the rest
// stays free (#2380). Past its share, an asker's questions are held until
// its kept ones age out.
func (b *Book) mayTextLocked(asker string, add map[string]int) bool {
	mine, others := add[asker], 0
	for a, n := range add {
		if a != asker {
			others += n
		}
	}
	for _, e := range b.qs {
		switch {
		case !e.texted():
		case e.Asker == asker:
			mine++
		default:
			others++
		}
	}
	return 2*(mine+1) <= numTags-b.cfg.MaxOpen-others+1
}

// allocLocked returns the next free tag, skipping any still known (open,
// or closed within Keep), or "" when none is free.
func (b *Book) allocLocked() string {
	used := map[string]bool{}
	for _, e := range b.qs {
		if e.tagged() {
			used[e.ID] = true
		}
	}
	if b.next < firstTag {
		b.next = firstTag - 1
	}
	for i := 0; i < numTags; i++ {
		b.next = firstTag + (b.next-firstTag+1+numTags)%numTags
		if id := "Q" + strconv.Itoa(b.next); !used[id] {
			return id
		}
	}
	return ""
}

func (b *Book) findLocked(asker, req string) *entry {
	for _, e := range b.qs {
		if e.Asker == asker && e.Req == req {
			return e
		}
	}
	return nil
}

func (b *Book) byIDLocked(id string) *entry {
	for _, e := range b.qs {
		if e.tagged() && strings.EqualFold(e.ID, id) {
			return e
		}
	}
	return nil
}

// Status reports asker's question by request ID. Before it returns text
// the owner wrote, it raises machine's label (Config.Reveal).
func (b *Book) Status(ctx context.Context, asker, req, machine string) (Status, error) {
	now := b.read(ctx)
	clockErr := !now.ok()
	b.mu.Lock()
	e := b.findLocked(asker, req)
	if e == nil {
		b.mu.Unlock()
		return Status{}, ErrNotFound
	}
	st := Status{ID: e.ID, State: e.State, Default: e.Default, Late: e.Late}
	counting := e.State == Waiting && e.monoSet // the wait runs on with no known start (PQ4)
	switch e.State {
	case Held:
		st.Reason = "not texted yet (pacing, quiet hours, or too many recent questions: it waits for older ones to clear); the deadline starts when the owner is texted"
	case Waiting:
		st.Deadline = e.Deadline
		if st.Deadline.IsZero() && !clockErr {
			st.Deadline = now.hi.Add(e.Wait - (b.cfg.Mono() - e.sentMono)) // texted with no known start (PQ4)
		}
	case Answered:
		st.Answer, st.FromOwner = e.Answer, true
	case Defaulted:
		st.Answer = e.Default
	case NotAsked:
		st.Reason = "not texted by its ask-by time (pacing, quiet hours or the clock check), so the owner never saw it"
	}
	b.mu.Unlock()
	switch {
	case clockErr && counting:
		st.Reason = "the clock is being checked; the wait the owner was given still runs"
	case clockErr && (st.State == Held || st.State == Waiting):
		st.State, st.Deadline = Held, time.Time{}
		st.Reason = "the clock is being checked; the default waits until it is"
	}
	if st.FromOwner || st.Late != "" {
		if machine == "" {
			// Ask's own status: no machine to raise, so no owner text.
			st.Answer, st.Late = "", ""
			if st.FromOwner {
				st.Reason = "answered; read it with the status tool"
			}
		} else if b.cfg.Reveal == nil {
			return Status{}, guesterr.New("question: cannot reveal the owner's answer")
		} else if err := b.cfg.Reveal(machine); err != nil {
			return Status{}, fmt.Errorf("question: machine label: %w", err)
		}
	}
	return st, nil
}

// sendDue texts held questions, oldest first, while it is not quiet hours
// and the hourly budget allows (CH-15). One text carries up to MaxPerText
// questions that fit in it together (PQ1), so the budget counts texts,
// not questions. A question's wait starts when its text is sent; a failed
// text leaves them all held. With no known start, texts still
// go out, giving the wait ("within 2 hours") instead of a clock time, and
// pacing and the wait run on the monotonic clock (PQ4); with quiet hours
// configured nothing is texted then, since they cannot be told.
func (b *Book) sendDue(ctx context.Context) {
	b.sendMu.Lock()
	defer b.sendMu.Unlock()
	for {
		// A cancelled ctx is not a missing start: Interval fails with
		// ctx.Err, and texting then would give no deadline (#1564). The
		// ctx can end during Interval, so it is checked again after.
		if ctx.Err() != nil {
			return
		}
		now := b.read(ctx)
		if ctx.Err() != nil {
			return
		}
		// In an open task chat a question is conversation: neither quiet
		// hours nor the hour's limit hold it (CH-15, #2363).
		chat := b.cfg.Chat != nil && b.cfg.Chat()
		if !chat && b.waitsQuiet(now) {
			return
		}
		m := b.cfg.Mono()
		b.mu.Lock()
		keep := b.sends[:0]
		recent := map[string]bool{}
		counted := 0
		for _, t := range b.sends {
			if b.withinHour(t, now, m) {
				keep = append(keep, t)
				if !t.Chat {
					counted++
				}
				recent[t.Asker] = true
				for _, a := range t.Others {
					recent[a] = true
				}
			}
		}
		b.sends = keep
		// Oldest first, but an asker texted in the last hour waits behind
		// one that was not, so one lineage cannot take the whole budget;
		// a question held AgedAfter goes first (PQ5).
		var batch []*entry
		if len(b.sends) < b.cfg.MaxSendsPerHour && (chat || counted < b.perHour()) {
			for tier := range 3 {
				for _, q := range b.qs {
					if !b.dueLocked(q, now, m) || !b.mayTextLocked(q.Asker, nil) {
						continue
					}
					t := 2
					switch {
					case b.heldFor(q, now, m) >= b.cfg.AgedAfter:
						t = 0
					case !recent[q.Asker]:
						t = 1
					}
					if t == tier {
						batch = append(batch, q)
					}
				}
			}
		}
		if len(batch) == 0 {
			b.mu.Unlock()
			return
		}
		by := func(q *entry) string {
			if now.ok() {
				return "by " + b.clock(now.hi, now.hi.Add(q.Wait))
			}
			return "within " + waitWords(q.Wait)
		}
		aged := b.heldFor(batch[0], now, m) >= b.cfg.AgedAfter
		// The first goes alone if need be; the rest join while the text
		// still fits and is not withheld as secret-shaped (CH-19).
		text := b.renderBy(batch[0], by(batch[0]))
		n, add := 1, map[string]int{batch[0].Asker: 1}
		for _, q := range batch[1:] {
			if n == MaxPerText {
				break
			}
			t := text + " " + b.renderBy(q, by(q))
			if len(t) > MaxRendered || b.cfg.Hidden != nil && b.cfg.Hidden(t) || !b.mayTextLocked(q.Asker, add) {
				continue
			}
			text, batch[n] = t, q
			add[q.Asker]++
			n++
		}
		batch = batch[:n]
		s := send{Asker: batch[0].Asker, Chat: chat, mono: m, monoSet: true}
		if now.ok() {
			s.At, s.span = now.hi, now.hi.Sub(now.lo)
		}
		var ids []string
		for _, e := range batch {
			if e != batch[0] {
				s.Others = append(s.Others, e.Asker)
			}
			ids = append(ids, e.ID)
		}
		b.mu.Unlock()
		// The shared budget is reserved outside b.mu, and sendMu keeps it
		// to one text at a time.
		deliver := b.cfg.Send
		if chat && b.cfg.Converse != nil {
			deliver = b.cfg.Converse
		} else if b.cfg.Reserve != nil && !b.cfg.Reserve(aged) {
			return
		}
		// Saved before it is sent (#2379): a book that cannot record the
		// text does not send it, so the questions stay held.
		b.mu.Lock()
		b.sending = &sending{IDs: ids, Send: s}
		if err := b.persist(); err != nil {
			b.sending = nil
			b.mu.Unlock()
			b.cfg.Logf("question: save before send: %v", err)
			return
		}
		b.mu.Unlock()
		if err := deliver(text); errors.Is(err, ErrNotSent) {
			b.mu.Lock()
			b.sending = nil
			b.save("unsent")
			b.mu.Unlock()
			return
		} else if err != nil {
			// It may have gone: booked as sent, so the hour counts it and
			// the owner never gets it twice (#2363).
			b.cfg.Logf("question text outcome unknown, counted as sent: %v", err)
		}
		b.mu.Lock()
		for _, e := range batch {
			// How long questions wait for a text, to tune AgedAfter (PQ5).
			b.cfg.Logf("question %s texted after %s held", e.ID, b.heldFor(e, now, m).Round(time.Minute))
		}
		b.sending = nil
		b.textedLocked(batch, s)
		b.wakeLocked()
		b.save("send")
		b.mu.Unlock()
	}
}

// textedLocked books batch as texted by s: at s.At, the interval's end,
// when it had a known start, else on the monotonic clock until a tick
// with one dates it (PQ4).
func (b *Book) textedLocked(batch []*entry, s send) {
	for _, e := range batch {
		if e.State == Held { // the owner may have answered meanwhile
			e.State = Waiting
			if !s.At.IsZero() {
				e.Deadline = s.At.Add(e.Wait)
				e.span, e.spanSet = s.span, true
			}
		}
		e.Texted, e.sentMono, e.monoSet = true, s.mono, true
	}
	b.sends = append(b.sends, s)
}

// perHour is the hour's limit on question texts: the owner's TEXTS
// setting when the wiring passes it, else SendsPerHour.
func (b *Book) perHour() int {
	if b.cfg.PerHour != nil {
		if n := b.cfg.PerHour(); n >= 1 {
			return n
		}
	}
	return b.cfg.SendsPerHour
}

// waitsQuiet reports whether questions wait for quiet hours to end
// (CH-15): while any minute of the interval is inside them, since their
// end is a widening and their start a narrowing (TIM-1); with no known
// start, or an interval spanning a day, whenever the owner set any, since
// the time cannot tell (PQ4). Quiet hours are whole minutes (owner
// Pacing), so a reading each minute sees every window. Needs only sendMu.
func (b *Book) waitsQuiet(now reading) bool {
	if b.cfg.Quiet == nil {
		return false
	}
	if now.lo.IsZero() || now.hi.Sub(now.lo) >= 24*time.Hour {
		return b.cfg.QuietHours == nil || b.cfg.QuietHours()
	}
	if b.cfg.Quiet(now.lo) || b.cfg.Quiet(now.hi) {
		return true
	}
	for t := now.lo.Truncate(time.Minute).Add(time.Minute); t.Before(now.hi); t = t.Add(time.Minute) {
		if b.cfg.Quiet(t) {
			return true
		}
	}
	return false
}

// withinHour reports whether t counts against this hour's texts: until
// the interval's start is an hour past t.At (the end of the hour is a
// widening) when both have a time, else on the monotonic clock. A loaded
// send reads as sent at loading, so with no known start it counts for
// the hour after a restart.
func (b *Book) withinHour(t send, now reading, m time.Duration) bool {
	if now.ok() && !t.At.IsZero() {
		return now.lo.Sub(t.At) < time.Hour
	}
	return !t.monoSet || m-t.mono < time.Hour
}

// heldFor is how long q has waited since it was asked: the longer of the
// monotonic reading and, with a known start, the interval's start less
// Asked.
func (b *Book) heldFor(q *entry, now reading, m time.Duration) time.Duration {
	var d time.Duration
	if q.askMono {
		d = m - q.askedMono
	}
	if now.ok() && !q.Asked.IsZero() {
		d = max(d, now.lo.Sub(q.Asked))
	}
	return d
}

// waitWords renders a wait for a text sent with no known start:
// "2 hours", "1 hour 30 minutes", "45 minutes". Seconds are dropped, so
// the owner is never given longer than the wait.
func waitWords(d time.Duration) string {
	unit := func(n int, one string) string {
		if n == 1 {
			return "1 " + one
		}
		return fmt.Sprintf("%d %ss", n, one)
	}
	h, m := int(d/time.Hour), int(d%time.Hour/time.Minute)
	switch {
	case h == 0:
		return unit(m, "minute")
	case m == 0:
		return unit(h, "hour")
	}
	return unit(h, "hour") + " " + unit(m, "minute")
}

// wakeLocked wakes every owner_question_status wait (PQ3).
func (b *Book) wakeLocked() {
	if b.changed != nil {
		close(b.changed)
		b.changed = nil
	}
}

func (b *Book) clock(now, t time.Time) string {
	t, now = t.In(b.cfg.Location), now.In(b.cfg.Location)
	if t.Format("2006-01-02") == now.Format("2006-01-02") {
		return t.Format("15:04")
	}
	return t.Format("Mon 15:04")
}

// renderBy is the owner's text for a question, by being "by 14:30" or,
// with no known start, "within 2 hours" (PQ4). It is sent
// through NotifyNow as agent text, whose CH-21 check holds a line that
// opens with a request ID and ":", so it opens with a word ("Question
// Q101: ...", #2189).
func (b *Book) renderBy(e *entry, by string) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Question %s: %s", e.ID, e.Text)
	if len(e.Choices) > 0 {
		sb.WriteString(" Choices:")
		for i, c := range e.Choices {
			fmt.Fprintf(&sb, " %d) %s", i+1, c)
		}
		sb.WriteString(".")
	}
	fmt.Fprintf(&sb, ` Reply %s and your answer %s. No reply: it goes ahead with "%s".`, e.ID, by, e.Default)
	return sb.String()
}

func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

// lapseLocked closes e on its default and queues its digest line.
// A question texted with no known start and lapsed before one has no
// deadline, so its line gives the wait (PQ4).
func (b *Book) lapseLocked(e *entry, now time.Time) {
	e.State, e.Closed = Defaulted, now
	by := "within " + waitWords(e.Wait)
	if !e.Deadline.IsZero() {
		ref := now
		if ref.IsZero() { // closed on the monotonic clock, dated later
			ref = e.Deadline
		}
		by = "by " + b.clock(ref, e.Deadline)
	}
	b.digest = append(b.digest, fmt.Sprintf(`%s "%s": no reply %s, so I went ahead with "%s".`,
		e.ID, clip(e.Text, 60), by, e.Default))
}

// maxNotAsked is how many not-asked questions are kept for status reads;
// older ones are dropped (S2 on #117). Their digest lines are bounded by
// maxNotAskedLines, past which the digest counts them.
const (
	maxNotAsked      = 32
	maxNotAskedLines = 8
)

// notAskedLocked closes e, never texted, past its ask-by (PQ2), and
// queues its digest line. The owner never saw its tag, so the line has
// none.
func (b *Book) notAskedLocked(e *entry, now time.Time) {
	e.State, e.Closed = NotAsked, now
	if b.notAskedLines >= maxNotAskedLines {
		b.notAskedMore++
		return
	}
	b.notAskedLines++
	by := "its ask-by time" // closed with no known start, or asked then
	if !now.IsZero() && !e.Asked.IsZero() {
		by = b.clock(now, e.Asked.Add(e.AskWithin))
	}
	b.digest = append(b.digest, fmt.Sprintf(`Not asked: my question "%s" was held past %s (texts paced or quiet hours), so I went ahead without asking.`,
		clip(e.Text, 60), by))
}

// startGraceLocked starts the restart grace at the first reading with a known
// start after questions were loaded from disk.
func (b *Book) startGraceLocked(now reading) {
	if b.loaded && b.grace.IsZero() {
		b.grace = now.hi.Add(b.cfg.RestartGrace)
	}
}

// lapsedLocked reports whether e's deadline and any restart grace have
// passed by the interval's start: a default on timeout is a widening, so
// it waits until the earliest true time is past both (TIM-1).
func (b *Book) lapsedLocked(e *entry, now reading) bool {
	return now.ok() && !e.Deadline.IsZero() && !now.lo.Before(e.Deadline) && !now.lo.Before(b.grace)
}

// monoLapsedLocked reports whether e's wait has run out on the monotonic
// clock (PQ4). Only a reading with no known start relies on it. It needs no restart
// grace: either e was texted by this process, so no reply to it was
// queued while the box was down, or it was texted with no known start before
// a restart and its reading is the time of loading, so its whole wait,
// at least MinWait and longer than the grace, runs again from there.
//
// A question dated from a reading was told a deadline up to that
// reading's width past its true send plus wait (MaxWidth for a loaded
// one), so it lapses this way only that much later, never before the time
// its text gave (Security R1 on #7001).
func (b *Book) monoLapsedLocked(e *entry, m time.Duration) bool {
	wait := e.Wait
	switch {
	case e.Deadline.IsZero():
	case e.spanSet:
		wait += e.span
	default:
		wait += b.cfg.MaxWidth
	}
	return e.State == Waiting && e.monoSet && m-e.sentMono >= wait
}

// tickNoStart lapses, on the monotonic clock, the questions whose wait
// ran out while the interval has no known start (PQ4). A deadline set
// from a known start dates the lapse; one texted with none has none, and
// the next tick with a known start dates its close.
func (b *Book) tickNoStart(now reading) {
	m := b.cfg.Mono()
	b.mu.Lock()
	defer b.mu.Unlock()
	changed := false
	for _, e := range b.qs {
		if b.monoLapsedLocked(e, m) {
			// Closed undated: the next dated tick dates it, so a late reply
			// never names the old deadline as when it went ahead (UX 2 on
			// #7001).
			b.lapseLocked(e, time.Time{})
			changed = true
		}
		if e.State == Held && !e.texted() && b.askByPassed(e, now, m) {
			b.notAskedLocked(e, time.Time{}) // the next tick with a known start dates its close
			changed = true
		}
	}
	if changed {
		b.wakeLocked()
		b.save("tick")
	}
}

// dateLocked gives a question texted with no known start, so with no
// deadline, its Sent and Deadline from the monotonic clock back from the
// interval's end, now that it has a start (PQ4). It reports whether it changed e.
func (b *Book) dateLocked(e *entry, now reading, m time.Duration) bool {
	if e.State != Waiting || !e.Deadline.IsZero() {
		return false
	}
	e.Sent = now.hi.Add(-(m - e.sentMono))
	e.Deadline = e.Sent.Add(e.Wait)
	e.span, e.spanSet = now.hi.Sub(now.lo), true
	return true
}

// Tick lapses questions past their deadline, drops old closed ones, and
// texts held ones. With no known start it lapses only texted
// questions whose wait ran out on the monotonic clock, and texts held
// ones with their wait instead of a time (PQ4).
func (b *Book) Tick(ctx context.Context) {
	now := b.read(ctx)
	if ctx.Err() != nil { // a cancelled ctx is not a missing start (#1564)
		return
	}
	if !now.ok() {
		b.tickNoStart(now)
		b.sendDue(ctx)
		return
	}
	m := b.cfg.Mono()
	b.mu.Lock()
	b.startGraceLocked(now)
	changed := false
	keep := b.qs[:0]
	for _, e := range b.qs {
		if b.dateLocked(e, now, m) {
			changed = true
		}
		if e.State == Waiting && b.lapsedLocked(e, now) {
			b.lapseLocked(e, now.hi)
			changed = true
		}
		if e.State == Held && !e.texted() {
			if e.Asked.IsZero() { // asked with no known start
				e.Asked, changed = now.lo, true
				if e.askMono && !e.askLoaded {
					e.Asked = now.lo.Add(-(m - e.askedMono))
				}
			}
			if b.askByPassed(e, now, m) {
				b.notAskedLocked(e, now.hi)
				changed = true
			}
		}
		if !e.open() && e.Closed.IsZero() {
			e.Closed, changed = now.hi, true // answered with no known start
		}
		if !e.open() && now.lo.Sub(e.Closed) > b.cfg.Keep {
			changed = true
			continue
		}
		keep = append(keep, e)
	}
	b.qs = keep
	// Not-asked questions hold no tag, so the tag bound does not limit
	// them; keep only the newest maxNotAsked (S2 on #117).
	for n, i := 0, len(b.qs)-1; i >= 0; i-- {
		if b.qs[i].State != NotAsked {
			continue
		}
		if n++; n > maxNotAsked {
			b.qs = append(b.qs[:i], b.qs[i+1:]...)
			changed = true
		}
	}
	if changed {
		b.wakeLocked()
		b.save("tick")
	}
	b.mu.Unlock()
	b.sendDue(ctx)
}

// Run ticks every interval until ctx is done.
func (b *Book) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			b.Tick(ctx)
		}
	}
}

// TakeDigest returns and clears the digest lines for defaulted questions.
func (b *Book) TakeDigest() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := append([]string(nil), b.digest...)
	if b.refused > 0 {
		n := fmt.Sprintf("%d answers", b.refused)
		if b.refused == 1 {
			n = "1 answer"
		}
		out = append(out, n+" to my questions held a code or key and were not passed on. If that was not you, reply STOP.")
	}
	if b.notAskedMore > 0 {
		out = append(out, fmt.Sprintf("Not asked: %d more of my questions were held (texts paced or quiet hours), so I went ahead without asking.", b.notAskedMore))
	}
	if len(out) == 0 {
		return nil
	}
	digest, refused, lines, more := b.digest, b.refused, b.notAskedLines, b.notAskedMore
	b.digest, b.refused, b.notAskedLines, b.notAskedMore = nil, 0, 0, 0
	if err := b.persist(); err != nil {
		// Keep them for the next digest rather than lose them on restart.
		b.digest, b.refused, b.notAskedLines, b.notAskedMore = digest, refused, lines, more
	}
	return out
}

var (
	tagRE = regexp.MustCompile(`^[Qq]([1-9][0-9]{2})[:.,]?$`)
)

// untaggedLocked returns the only open question when it has choices and
// text is exactly one of them (UX R2 on #71): with one question open, "9:30"
// can only mean it. Anything else untagged stays chat.
func (b *Book) untaggedLocked(text string) *entry {
	var only *entry
	for _, e := range b.qs {
		if e.open() {
			if only != nil {
				return nil
			}
			only = e
		}
	}
	if only == nil || !only.texted() || b.cfg.ApprovalsOpen == nil || b.cfg.ApprovalsOpen() {
		return nil
	}
	for _, c := range only.Choices {
		if strings.EqualFold(c, text) {
			return only
		}
	}
	return nil
}

// Answer takes an owner text that starts with a question's tag ("Q4 yes")
// and returns the fixed reply. ok is false when the text is not an answer
// to a known question; the channel then treats it as chat. The wiring
// calls Answer only for text the channel would pass to the agent: from
// the owner's number, in an unlocked session, with any code already
// stripped (CH-3, CH-14).
func (b *Book) Answer(ctx context.Context, text string) (reply string, ok bool) {
	f := strings.Fields(text)
	if len(f) == 0 {
		return "", false
	}
	now := b.read(ctx)
	b.mu.Lock()
	defer b.mu.Unlock()
	var e *entry
	var ans string
	if tagRE.MatchString(f[0]) {
		if e = b.byIDLocked("Q" + tagRE.FindStringSubmatch(f[0])[1]); e == nil {
			return "", false
		}
		ans = flatten(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(text), f[0])))
	} else if e = b.untaggedLocked(flatten(text)); e != nil {
		ans = flatten(text)
	} else {
		return "", false
	}
	for _, w := range strings.Fields(ans) {
		if m := tagRE.FindStringSubmatch(w); m != nil {
			if o := b.byIDLocked("Q" + m[1]); o != nil && o != e {
				// One answer per text, so the owner's words for one
				// question never land in another (UX-117-1).
				return fmt.Sprintf("Send one answer per question, like %s %s.", e.ID, e.Default), true
			}
		}
	}
	switch {
	case ans == "":
		return fmt.Sprintf("Add your answer after %s, like: %s %s", e.ID, e.ID, e.Default), true
	case utf8.RuneCountInString(ans) > MaxAnswer:
		return fmt.Sprintf("That answer is too long for %s. Keep it under %d characters.", e.ID, MaxAnswer), true
	case codeShaped(ans) || keyShaped(ans) || b.cfg.Hidden != nil && b.cfg.Hidden(ans):
		b.refused++
		b.save("refused answer")
		return "Codes and keys are only for me, so that answer was not passed on. Write it another way, without codes or keys.", true
	}
	if now.ok() {
		b.startGraceLocked(now)
		// A question texted with no known start has no deadline until
		// the next tick with one; a zero one never reads as passed (#1564).
		if b.dateLocked(e, now, b.cfg.Mono()) {
			b.save("answer")
		}
	}
	if e.State == Waiting && now.ok() && b.lapsedLocked(e, now) {
		b.lapseLocked(e, now.hi) // the deadline passed before the timer ran
	} else if !now.ok() && b.monoLapsedLocked(e, b.cfg.Mono()) {
		b.lapseLocked(e, time.Time{}) // likewise, counted on the monotonic clock; dated later
	}
	switch e.State {
	case Answered:
		return fmt.Sprintf("%s was already answered: \"%s\". To change course, tell me.", e.ID, clip(e.Answer, 60)), true
	case Defaulted:
		if e.Late == "" {
			e.Late = ans
			b.wakeLocked()
			b.save("late answer")
		}
		at := ""
		if !e.Closed.IsZero() {
			ref := e.Closed
			if now.ok() {
				ref = now.hi
			}
			at = " at " + b.clock(ref, e.Closed)
		}
		return fmt.Sprintf("Too late for %s: I went ahead with \"%s\"%s. Your answer is passed on.",
			e.ID, e.Default, at), true
	}
	if len(e.Choices) > 0 {
		pick := ""
		if n, err := strconv.Atoi(ans); err == nil && n >= 1 && n <= len(e.Choices) {
			pick = e.Choices[n-1]
		}
		for _, c := range e.Choices {
			if strings.EqualFold(c, ans) {
				pick = c
			}
		}
		if pick == "" {
			var opts []string
			for i, c := range e.Choices {
				opts = append(opts, fmt.Sprintf("%d) %s", i+1, c))
			}
			return fmt.Sprintf("%s takes one of: %s.", e.ID, strings.Join(opts, ", ")), true
		}
		ans = pick
	}
	e.State, e.Answer, e.FromOwner = Answered, ans, true
	if now.ok() {
		e.Closed = now.hi
	}
	if err := b.persist(); err != nil {
		e.State, e.Answer, e.FromOwner, e.Closed = Held, "", false, time.Time{}
		if e.texted() {
			e.State = Waiting
		}
		return "Could not save your answer. Send it again.", true
	}
	b.wakeLocked()
	return fmt.Sprintf("Got it: %s answered \"%s\".", e.ID, clip(ans, 60)), true
}

// Await is Status after waiting up to d (at most MaxPoll) for asker's open
// question to change state: texted, answered, defaulted or not asked
// (PQ3), so a guest need not spend turns polling. At most
// WaitersPerMachine waits per machine are held (guest G1); past that, and
// for a closed question, it answers at once.
func (b *Book) Await(ctx context.Context, asker, req, machine string, d time.Duration) (Status, error) {
	if d = min(d, MaxPoll); d > 0 && machine != "" && b.enterWait(machine) {
		defer b.leaveWait(machine)
		timer := time.NewTimer(d)
		defer timer.Stop()
		var from State
		for {
			b.mu.Lock()
			e := b.findLocked(asker, req)
			if e == nil || !e.open() || from != "" && e.State != from {
				b.mu.Unlock()
				break
			}
			from = e.State
			if b.changed == nil {
				b.changed = make(chan struct{})
			}
			ch := b.changed
			b.mu.Unlock()
			select {
			case <-ch:
				continue
			case <-timer.C:
			case <-ctx.Done():
			}
			break
		}
	}
	return b.Status(ctx, asker, req, machine)
}

func (b *Book) enterWait(machine string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.waiters[machine] >= b.cfg.WaitersPerMachine {
		return false
	}
	if b.waiters == nil {
		b.waiters = map[string]int{}
	}
	b.waiters[machine]++
	return true
}

func (b *Book) leaveWait(machine string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.waiters[machine]--; b.waiters[machine] <= 0 {
		delete(b.waiters, machine)
	}
}
