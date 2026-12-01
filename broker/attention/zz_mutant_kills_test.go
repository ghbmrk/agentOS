package attention_test

// Mutant kills for #6862 (KEY-5-silent-clock): touching the package made
// every line its tests run a mutation target, and these statements had no
// test that failed when they changed. Each test names the lines it pins
// (at 95665527).

import (
	"errors"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ghbmrk/agentos/broker/attention"
	"github.com/ghbmrk/agentos/broker/kernel/key"
)

// REQ: KEY-5, A10

var gateHead = h0.Add(30 * 24 * time.Hour)

// gated is an optimizer whose clerks' silent-failure gates are open: 300
// clean effects each, settled by the first decision at h0.
func gated(t *testing.T, st attention.Store, mod func(*attention.Config), clerks ...string) *attention.Optimizer {
	t.Helper()
	cfg := attention.Config{Store: st, UserContent: func(string) bool { return false },
		Head: func() time.Time { return gateHead }}
	if mod != nil {
		mod(&cfg)
	}
	o, err := attention.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range clerks {
		if err := o.Record(effects(c, c+"-", h0.Add(-60*24*time.Hour), 300, false)...); err != nil {
			t.Fatal(err)
		}
	}
	return o
}

// send is the i-th verified, templated send on clerk, i minutes after h0.
func send(clerk string, i int) attention.Decision {
	return attention.Decision{Clerk: clerk, Verb: key.Send, Approved: true, Verified: true, Content: "template:t",
		Recipients: []string{"a@x.test"}, At: h0.Add(time.Duration(i) * time.Minute)}
}

// reply is the i-th approved thread reply on clerk.
func reply(clerk string, i int, edited bool) attention.Decision {
	d := send(clerk, i)
	d.Thread, d.Content, d.Recipients, d.Edited = true, "thread:t", nil, edited
	return d
}

func see(t *testing.T, o *attention.Optimizer, ds ...attention.Decision) {
	t.Helper()
	for _, d := range ds {
		if err := o.Observe(d); err != nil {
			t.Fatal(err)
		}
	}
}

func suggest(t *testing.T, o *attention.Optimizer) []attention.Suggestion {
	t.Helper()
	sg, err := o.Suggestions()
	if err != nil {
		t.Fatal(err)
	}
	return sg
}

type failLoad struct{ mem }

func (failLoad) Load() ([]byte, error) { return nil, errors.New("disk") }

// attention.go:177, 180-181, 197.
func TestNewRefusesMissingParts(t *testing.T) {
	uc := func(string) bool { return false }
	head := func() time.Time { return h0 }
	for name, cfg := range map[string]attention.Config{
		"no Store":       {UserContent: uc, Head: head},
		"no UserContent": {Store: &mem{}, Head: head},
		"Load fails":     {Store: &failLoad{}, UserContent: uc, Head: head},
	} {
		if _, err := attention.New(cfg); err == nil {
			t.Fatalf("%s: no error", name)
		}
	}
}

// attention.go:204: a saved state with no classes still takes decisions.
func TestLoadedStateWithoutClasses(t *testing.T) {
	o := gated(t, &mem{b: []byte(`{"classes":null}`)}, func(c *attention.Config) { c.Threshold = 1 }, "mail")
	see(t, o, send("mail", 0))
	if sg := suggest(t, o); len(sg) != 1 {
		t.Fatalf("suggestions: %+v", sg)
	}
}

// attention.go:186, 189: a threshold of 1 is kept, not read as unset.
func TestThresholdOfOne(t *testing.T) {
	o := gated(t, &mem{}, func(c *attention.Config) { c.Threshold, c.ReplyThreshold = 1, 1 }, "mail", "chat")
	see(t, o, send("mail", 0), reply("chat", 1, false))
	if sg := suggest(t, o); len(sg) != 2 {
		t.Fatalf("one approval each at threshold 1: %+v", sg)
	}
}

// attention.go:274-275: the edit rate covers only the last EditWindow
// replies, so early edits age out.
func TestEditRateWindowAgesOut(t *testing.T) {
	o := gated(t, &mem{}, nil, "chat")
	for i := range 10 {
		see(t, o, reply("chat", i, true))
	}
	if sg := suggest(t, o); len(sg) != 0 {
		t.Fatalf("edited replies alone: %+v", sg)
	}
	for i := range attention.EditWindow {
		see(t, o, reply("chat", 10+i, false))
	}
	if sg := suggest(t, o); len(sg) != 1 {
		t.Fatalf("the last %d replies unedited: %+v", attention.EditWindow, sg)
	}
}

// attention.go:316: exactly ReplyEditPercent edited is still within it.
func TestEditRateAtItsLimit(t *testing.T) {
	o := gated(t, &mem{}, nil, "chat")
	for i := range 3 {
		see(t, o, reply("chat", i, true))
	}
	for i := range 27 {
		see(t, o, reply("chat", 3+i, false))
	}
	if sg := suggest(t, o); len(sg) != 1 {
		t.Fatalf("3 of 30 edited (10%%): %+v", sg)
	}
}

// attention.go:327: a reset clears the offer, so a class that earns its
// suggestion again is offered again at once.
func TestResetClearsOffer(t *testing.T) {
	o := gated(t, &mem{}, func(c *attention.Config) { c.Threshold = 1 }, "mail")
	see(t, o, send("mail", 0))
	if due, err := o.Due(h0.Add(time.Hour)); err != nil || len(due) != 1 {
		t.Fatalf("first offer: %+v %v", due, err)
	}
	no := send("mail", 120)
	no.Approved = false
	see(t, o, no, send("mail", 180))
	if due, err := o.Due(h0.Add(4 * time.Hour)); err != nil || len(due) != 1 {
		t.Fatalf("offer after a reset and a new run: %+v %v", due, err)
	}
}

func argBound(cs []key.Caveat, name string) *key.ArgBound {
	for _, c := range cs {
		if c.Kind == key.KArg && c.Arg != nil && c.Arg.Name == name {
			return c.Arg
		}
	}
	return nil
}

// attention.go:345: the run's recipients are kept as one set, so
// alternating recipients do not grow the saved state.
func TestRecipientsSavedOnce(t *testing.T) {
	st := &mem{}
	o := gated(t, st, nil, "mail")
	for i := range 20 {
		d := send("mail", i)
		d.Recipients = []string{[]string{"b@x.test", "a@x.test"}[i%2]}
		see(t, o, d)
	}
	if n := strings.Count(string(st.b), `"a@x.test"`); n != 1 {
		t.Fatalf("a@x.test saved %d times:\n%s", n, st.b)
	}
}

// The drafted recipients are one sorted set.
func TestRecipientsSorted(t *testing.T) {
	o := gated(t, &mem{}, func(c *attention.Config) { c.Threshold = 3 }, "mail")
	for i, r := range []string{"c@x.test", "a@x.test", "b@x.test"} {
		d := send("mail", i)
		d.Recipients = []string{r}
		see(t, o, d)
	}
	sg := suggest(t, o)
	if len(sg) != 1 {
		t.Fatalf("suggestions: %+v", sg)
	}
	if b := argBound(sg[0].Caveats, key.RecipientArg(key.Send)); b == nil || !slices.Equal(b.OneOf, []string{"a@x.test", "b@x.test", "c@x.test"}) {
		t.Fatalf("recipients: %+v", b)
	}
}

// attention.go:406: no money approved, no amount bound.
func TestNoAmountBoundWithoutMoney(t *testing.T) {
	o := gated(t, &mem{}, func(c *attention.Config) { c.Threshold = 1 }, "shop")
	d := send("shop", 0)
	d.Verb, d.Content, d.Args, d.Recipients = key.Buy, "template:order", map[string]string{"item": "toner"}, []string{"store.test"}
	see(t, o, d)
	sg := suggest(t, o)
	if len(sg) != 1 {
		t.Fatalf("suggestions: %+v", sg)
	}
	if b := argBound(sg[0].Caveats, key.ArgAmount); b != nil {
		t.Fatalf("an amount bound with no money approved: %+v", b)
	}
}

// attention.go:419, 446: caveats and suggestions come in a stable order.
func TestStableOrder(t *testing.T) {
	clerks := []string{"d", "a", "c", "b", "e"}
	o := gated(t, &mem{}, func(c *attention.Config) { c.Threshold = 1 }, clerks...)
	args := map[string]string{}
	for i, n := range []string{"q", "m", "z", "b", "k", "f"} {
		args[n] = strconv.Itoa(i)
	}
	for i, c := range clerks {
		d := send(c, i)
		d.Args = args
		see(t, o, d)
	}
	for range 5 {
		sg := suggest(t, o)
		var got []string
		for _, s := range sg {
			got = append(got, s.Clerk)
		}
		if !sort.StringsAreSorted(got) || len(got) != len(clerks) {
			t.Fatalf("suggestion order: %v", got)
		}
		var names []string
		for _, c := range sg[0].Caveats {
			if c.Kind == key.KArg && c.Arg != nil && args[c.Arg.Name] != "" {
				names = append(names, c.Arg.Name)
			}
		}
		if !sort.StringsAreSorted(names) || len(names) != len(args) {
			t.Fatalf("argument order: %v", names)
		}
	}
}

// attention.go:456, 609, 665: the wiring's allocator gives the ID, and
// its failure is returned, never a suggestion without an ID.
func TestShortIDAllocator(t *testing.T) {
	o := gated(t, &mem{}, func(c *attention.Config) {
		c.Threshold, c.ShortID = 1, func(func(string) bool) (string, error) { return "Q7", nil }
	}, "mail")
	see(t, o, send("mail", 0))
	if sg := suggest(t, o); len(sg) != 1 || sg[0].Short != "Q7" {
		t.Fatalf("allocator ID: %+v", sg)
	}
	bad := gated(t, &mem{}, func(c *attention.Config) {
		c.Threshold, c.ShortID = 1, func(func(string) bool) (string, error) { return "", errors.New("full") }
	}, "mail")
	see(t, bad, send("mail", 0))
	if _, err := bad.Suggestions(); err == nil {
		t.Fatal("Suggestions: allocator failure not returned")
	}
	if _, err := bad.Due(h0.Add(time.Hour)); err == nil {
		t.Fatal("Due: allocator failure not returned")
	}
}

// attention.go:471-472: a newly given ID is saved, so a restart keeps it.
func TestShortIDSaved(t *testing.T) {
	n := 0
	mod := func(c *attention.Config) {
		c.Threshold = 1
		c.ShortID = func(func(string) bool) (string, error) { n++; return "A" + strconv.Itoa(n), nil }
	}
	st := &mem{}
	o := gated(t, st, mod, "mail")
	see(t, o, send("mail", 0))
	if sg := suggest(t, o); len(sg) != 1 || sg[0].Short != "A1" {
		t.Fatalf("first: %+v", sg)
	}
	o2 := gated(t, st, mod)
	if sg := suggest(t, o2); len(sg) != 1 || sg[0].Short != "A1" {
		t.Fatalf("after a restart: %+v", sg)
	}
}

// attention.go:524, 533, 547, 560, 585-586: Describe's fixed wording.
func TestDescribeWording(t *testing.T) {
	ts := attention.Describe("shop", false, []key.Caveat{
		key.LimitVerbs(key.Buy),
		key.LimitContent(),
		{Kind: key.KArg},
		key.LimitArg(key.ArgBound{Name: "item"}),
		key.LimitRate(1),
	})
	want := []attention.Term{
		{Label: "Clerk", Value: "shop"},
		{Label: "Runs", Value: "buy, without asking or notifying you"},
		{Label: "Content", Value: "none"},
		{Label: "Argument", Value: "malformed"},
		{Label: "Argument item", Value: "any"},
		{Label: "Per day", Value: "at most 1 run"},
		{Label: "Argument amount", Value: "any"},
		{Label: "Argument to", Value: "any"},
	}
	if !reflect.DeepEqual(ts, want) {
		t.Fatalf("terms:\n got %+v\nwant %+v", ts, want)
	}
}

// attention.go:713: Split releases its lock.
func TestSplitReleasesLock(t *testing.T) {
	o := gated(t, &mem{}, nil)
	o.Split()
	done := make(chan struct{})
	go func() { o.Split(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Split held the lock")
	}
}

// attention.go:351: a state json.Marshal refuses (a time outside years
// 0 to 9999, which the head check does not stop) is an error, and the
// saved state is left as it was, never overwritten with nothing.
func TestSaveRefusesUnmarshalableState(t *testing.T) {
	st := &mem{}
	o := gated(t, st, nil, "mail")
	before := append([]byte(nil), st.b...)
	d := send("mail", 0) // a run's first approval saves its time
	d.At = time.Date(-1, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := o.Observe(d); err == nil {
		t.Fatal("Observe of an unsavable state: no error")
	}
	if string(st.b) != string(before) {
		t.Fatalf("saved state changed:\n%s", st.b)
	}
}
