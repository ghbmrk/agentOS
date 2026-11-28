package sim

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"

	"github.com/ghbmrk/agentos/broker/kernel"
	"github.com/ghbmrk/agentos/broker/kernel/key"
)

// SIM-erase (docs/migration/cases.md §4): a forget reaches every derived
// view exactly once. RunErase opens subjects, seals their items into two
// stores, has agent lineages read some of them (ReadFor), then erases some of them with a crash at the nth durable write of
// the erase phase (the log, the key table or a store), reboots, lets the
// owner erase again whatever the crash left unlogged, and ticks until done.
// Stores also fail deletes now and then, for a while, and lineages keep
// reading throughout, so a crash also falls on a read's entry. Before the
// erase phase lineages also submit plans, between their reads, whose steps
// wait out a long hold: an erase must cancel each plan a reader submitted
// after its first read, in its own entry (#3870).

// machine counts durable writes and crashes at the armed one: that write
// does not land, and none does until the reboot.
type machine struct {
	left    int // writes until the crash; 0 is disarmed
	crashed bool
	hit     string // the kind of write the crash fell on
	flaky   bool   // stores fail deletes
	rng     *rand.Rand
	mutant  Mutant
}

func (m *machine) write(kind string) error {
	if m.crashed {
		return errCrash
	}
	if m.left > 0 {
		m.left--
		if m.left == 0 {
			m.crashed, m.hit = true, kind
			return errCrash
		}
	}
	return nil
}

type crashLog struct {
	*Disk
	m *machine
}

func (c crashLog) Append(b []byte) error {
	if !c.m.crashed && c.m.left == 1 {
		c.m.left, c.m.crashed, c.m.hit = 0, true, "log"
		c.Disk.Arm(1) // the frame is torn
	} else if c.m.crashed {
		return errCrash
	} else if c.m.left > 0 {
		c.m.left--
	}
	return c.Disk.Append(b)
}

type crashKeys struct {
	*kernel.MemKeys
	m *machine
}

func (c crashKeys) Put(s string, k kernel.SubjectKey) error {
	if err := c.m.write("key"); err != nil {
		return err
	}
	return c.MemKeys.Put(s, k)
}

func (c crashKeys) Delete(s string) error {
	if err := c.m.write("key"); err != nil {
		return err
	}
	return c.MemKeys.Delete(s)
}

type crashStore struct {
	*kernel.MemContent
	m *machine
}

var errStoreDown = errors.New("sim: store down")

func (c crashStore) Put(h kernel.Hash, ct []byte) error {
	if err := c.m.write("store"); err != nil {
		return err
	}
	return c.MemContent.Put(h, ct)
}

func (c crashStore) Delete(h kernel.Hash) error {
	if c.m.flaky && c.m.rng.IntN(3) == 0 {
		return errStoreDown
	}
	if err := c.m.write("store"); err != nil {
		return err
	}
	if c.m.mutant == MutantStoreKeeps {
		return nil // the mutant store says done and keeps the item
	}
	return c.MemContent.Delete(h)
}

// EraseResult is one erase run.
type EraseResult struct {
	Crashed bool           // the armed write was reached
	Hit     string         // what it fell on: log, key or store
	Erased  int            // plans the erases cancelled
	Log     []kernel.Entry // the log the run ended with
}

// RunErase runs seed with a crash at the crashAt-th write of the erase
// phase (0: none), and mutant planted, and judges the end state.
func RunErase(seed uint64, crashAt int, mutant Mutant) (EraseResult, error) {
	rng := rand.New(rand.NewPCG(seed, 0xe7a5e))
	var nseed [32]byte
	for i := range nseed {
		nseed[i] = byte(rng.IntN(256))
	}
	head := gen(rng)
	owner, spare, holder := gen(rng), gen(rng), gen(rng)
	anchors := []key.PublicKey{owner.pk, spare.pk}
	m := &machine{rng: rng, mutant: mutant}
	disk := &Disk{rng: rng}
	cfg := kernel.Config{Store: crashLog{disk, m}, Anchor: &kernel.MemAnchor{}, Pub: head.pub, Sign: head.priv, Rand: rand.NewChaCha8(nseed)}
	keys := crashKeys{kernel.NewMemKeys(), m}
	stores := map[string]kernel.ContentStore{"mail": crashStore{kernel.NewMemContent(), m}, "notes": crashStore{kernel.NewMemContent(), m}}
	names := []string{"mail", "notes"}
	var k *kernel.Kernel
	now := int64(0)
	boot := func() error {
		disk.Reboot()
		m.crashed, m.left = false, 0
		l, err := kernel.Open(cfg)
		if err == nil {
			k, err = kernel.Boot(l, anchors, nil, now)
		}
		if err == nil {
			_, err = k.OpenContent(keys, stores, now)
		}
		return err
	}
	if err := boot(); err != nil {
		return EraseResult{}, err
	}
	root := key.Issue(owner.pass, key.Root{Clerk: "mail", Verbs: []key.Verb{key.Unsubscribe}, Serial: "erase"})
	pk, err := key.ClerkKey(root, owner.pass, holder.pub, 0, 1<<40, key.LimitHold(1<<40, 1<<40)) // no step leaves its hold
	if err != nil {
		return EraseResult{}, err
	}
	if err := k.Issue(-kernel.GrantHold, approve([]key.Key{root, pk}, owner, spare), root, pk); err != nil {
		return EraseResult{}, err
	}
	nplans := 0
	submitOne := func() {
		nplans++
		l := fmt.Sprintf("lineage-%d", rng.IntN(3))
		if rng.IntN(4) == 0 {
			l += ".x" // shares a reader's prefix, not its lineage
		}
		step := kernel.PlanStep{Verb: key.Unsubscribe, Clerk: "mail", Args: map[string]string{}}
		for _, n := range key.ArgNames(key.Unsubscribe) {
			step.Args[n] = fmt.Sprintf("list-%d", nplans)
		}
		p := kernel.Plan{ID: fmt.Sprintf("%s/r%d", l, nplans), Key: pk, Steps: []kernel.PlanStep{step}}
		k.Submit(now, kernel.SignPlan(p, holder.priv)) // a crash may refuse it
	}

	subs := make([]string, 2+rng.IntN(3))
	items := map[kernel.Hash]simItem{}
	var order []kernel.Hash // items in the order sealed, for a seeded pick
	for i := range subs {
		now++
		s, err := k.OpenSubject(now)
		if err != nil {
			return EraseResult{}, err
		}
		subs[i] = s
		for j := rng.IntN(4); j >= 0; j-- {
			text := fmt.Sprintf("item %d of %d", j, i)
			store := names[rng.IntN(2)]
			h, err := k.Seal(now, s, store, "message", []byte(text))
			if err != nil {
				return EraseResult{}, err
			}
			items[h] = simItem{text, s, store}
			order = append(order, h)
		}
	}
	// firsts is each lineage's first read of a subject that returned its
	// plaintext: every one must be in the log, so ErasedReads names it.
	firsts := map[[2]string]int64{}
	readOne := func() error {
		h := order[rng.IntN(len(order))]
		l := fmt.Sprintf("lineage-%d", rng.IntN(3))
		var pt []byte
		var err error
		if mutant == MutantUnloggedRead {
			pt, err = k.Read(h) // the plaintext with no content.read entry, naming no lineage
		} else {
			pt, err = k.ReadFor(now, h, l)
		}
		if err != nil {
			return nil
		}
		if mutant == MutantReadOther {
			pt = []byte("another item's text")
		}
		if string(pt) != items[h].text {
			return errors.New("invariant: a read gave another item's text")
		}
		key := [2]string{items[h].subject, l}
		if _, ok := firsts[key]; !ok {
			firsts[key] = now
		}
		return nil
	}
	for range len(order) {
		now++
		if rng.IntN(4) == 0 {
			submitOne()
		}
		if err := readOne(); err != nil {
			return EraseResult{}, err
		}
	}
	submitOne()
	if err := k.Tick(now); err != nil { // logs each step's hold
		return EraseResult{}, err
	}
	gone := map[string]bool{}
	for _, s := range subs {
		if rng.IntN(2) == 0 {
			gone[s] = true
		}
	}
	gone[subs[0]] = true

	// The erase phase: the owner erases, the box ticks, stores flake.
	m.left, m.flaky = crashAt, true
	var res EraseResult
	// Ticks a step apart: RetryMin while the stores flake, so retries back
	// off between them; then RetryMax, so every backoff has run out.
	settle := func(step int64) error {
		for range 8 {
			now += step
			for _, s := range subs {
				if rc, _ := k.State().Recall(s); gone[s] && !rc.Erased {
					k.Erase(now, s) // the owner asks again: the first did not land
				}
			}
			if err := readOne(); err != nil {
				return err
			}
			if err := k.Tick(now); err != nil && !m.crashed { // after a crash, every write fails until the reboot
				return err
			}
			if m.crashed {
				res.Crashed, res.Hit = true, m.hit
				if err := boot(); err != nil {
					return fmt.Errorf("reboot: %w", err)
				}
			}
		}
		return nil
	}
	if err := settle(kernel.RetryMin); err != nil {
		return res, err
	}
	m.flaky = false
	if err := settle(kernel.RetryMax); err != nil {
		return res, err
	}
	res.Log = k.Log().Entries()
	if err := judgeErase(k, anchors, keys, stores, subs, gone, items); err != nil {
		return res, err
	}
	if res.Erased, err = judgePlans(k); err != nil {
		return res, err
	}
	return res, judgeReads(k, gone, firsts)
}

// judgePlans checks, from the log's entries, that no plan a reader of an
// erased subject submitted after its first read and before the erase is
// live, and that every plan cancelled for an erase is one of those
// (LOG-4, D-169). It returns how many the erases cancelled.
func judgePlans(k *kernel.Kernel) (int, error) {
	subjectOf := map[kernel.Hash]string{}
	firstRead := map[[2]string]uint64{} // subject, lineage: the seq of its first read
	erasedAt := map[string]uint64{}
	for _, e := range k.Log().Entries() {
		var b struct {
			Subject, Lineage string
			Hash             kernel.Hash
		}
		json.Unmarshal(e.Body, &b)
		switch e.Type {
		case kernel.TContentStored:
			subjectOf[b.Hash] = b.Subject
		case kernel.TContentRead:
			if c := [2]string{subjectOf[b.Hash], b.Lineage}; firstRead[c] == 0 {
				firstRead[c] = e.Seq
			}
		case kernel.TSubjectErased:
			erasedAt[b.Subject] = e.Seq
		}
	}
	n := 0
	for id, p := range k.State().Plans {
		owed := false
		for c, r := range firstRead {
			if at := erasedAt[c[0]]; at != 0 && r < p.Seq && p.Seq < at && strings.HasPrefix(id, c[1]+"/") {
				owed = true
			}
		}
		switch {
		case owed && (p.Status == kernel.SPending || p.Status == kernel.SActive):
			return n, fmt.Errorf("invariant: plan %s, submitted after its lineage read an erased subject, is %s", id, p.Status)
		case p.Cancel == kernel.CErased && !owed:
			return n, fmt.Errorf("invariant: plan %s was cancelled for an erase it did not follow", id)
		case p.Cancel == kernel.CErased:
			n++
		}
	}
	return n, nil
}

// judgeReads checks that ErasedReads names each lineage that read an
// erased subject exactly once, at its first read, and nothing else.
func judgeReads(k *kernel.Kernel, gone map[string]bool, firsts map[[2]string]int64) error {
	var want []kernel.ErasedRead
	for c, at := range firsts {
		if gone[c[0]] {
			want = append(want, kernel.ErasedRead{Subject: c[0], Lineage: c[1], First: at})
		}
	}
	slices.SortFunc(want, func(a, b kernel.ErasedRead) int {
		return cmp.Or(strings.Compare(a.Subject, b.Subject), strings.Compare(a.Lineage, b.Lineage))
	})
	if got := k.State().ErasedReads(); !reflect.DeepEqual(got, want) {
		return fmt.Errorf("invariant: erased reads %+v, want %+v", got, want)
	}
	return nil
}

// judgeErase checks the end state against the log and the stores, without
// trusting the kernel's account of them.
func judgeErase(k *kernel.Kernel, anchors []key.PublicKey, keys crashKeys, stores map[string]kernel.ContentStore,
	subs []string, gone map[string]bool, items map[kernel.Hash]simItem) error {
	es := k.Log().Entries()
	if err := stopsHold(anchors, es); err != nil {
		return err
	}
	re, err := kernel.Replay(anchors, es)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(re, k.State()) {
		return errors.New("invariant: replay differs from the live state")
	}
	erased := map[string]int{}
	confirmed := map[[2]string]int{}
	for _, e := range es {
		var b struct{ Subject, Store string }
		switch e.Type {
		case kernel.TSubjectErased:
			json.Unmarshal(e.Body, &b)
			erased[b.Subject]++
		case kernel.TEraseConfirmed:
			json.Unmarshal(e.Body, &b)
			confirmed[[2]string{b.Subject, b.Store}]++
		}
	}
	if u := k.State().Unerased(); u != nil {
		return fmt.Errorf("invariant: still unerased %+v", u)
	}
	for _, s := range subs {
		_, has, _ := keys.Get(s)
		rc, _ := k.State().Recall(s)
		switch {
		case gone[s] && erased[s] != 1:
			return fmt.Errorf("invariant: %d subject.erased for one erase", erased[s])
		case !gone[s] && erased[s] != 0:
			return errors.New("invariant: a subject the owner kept was erased")
		case gone[s] && has:
			return errors.New("invariant: an erased subject's key is in the table")
		case !gone[s] && !has:
			return errors.New("invariant: a kept subject lost its key")
		case gone[s] && !rc.Erased:
			return errors.New("invariant: recall does not show the erase")
		}
	}
	for c, n := range confirmed {
		if n != 1 || !gone[c[0]] {
			return fmt.Errorf("invariant: %d erase.confirmed for one store", n)
		}
	}
	held := map[[2]string]bool{}
	for s := range gone {
		held[[2]string{s, kernel.KeyTable}] = true
	}
	for h, it := range items {
		s, text := it.subject, it.text
		held[[2]string{s, it.store}] = true
		pt, rerr := k.Read(h)
		inStore := false
		for _, cs := range stores {
			if _, err := cs.Get(h); err == nil {
				inStore = true
			}
		}
		switch {
		case gone[s] && (rerr == nil || inStore):
			return errors.New("invariant: an erased item is still readable or stored")
		case !gone[s] && (rerr != nil || string(pt) != text):
			return fmt.Errorf("invariant: a kept item does not read: %v", rerr)
		}
	}
	for c := range held {
		if gone[c[0]] && confirmed[c] != 1 {
			return errors.New("invariant: a store that held an erased item never confirmed")
		}
	}
	for s := range gone {
		if rc, _ := k.State().Recall(s); len(rc.Unconfirmed) != 0 {
			return errors.New("invariant: recall lists an unconfirmed store at the end")
		}
	}
	return nil
}

type simItem struct{ text, subject, store string }
