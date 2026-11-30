package kernel_test

// REQ: KEY-9, LOG-7, KEY-4

import (
	"testing"

	"github.com/ghbmrk/agentos/broker/kernel"
	"github.com/ghbmrk/agentos/broker/kernel/key"
)

// resets declares clerk's node as resetting a bank account, so every verb of
// its keys reaching data reaches identity and money too: a `read` key grows
// and its narrowing keeps no verb.
func resets(clerk string) kernel.DeclReach {
	return kernel.DeclReach{
		Nodes: []kernel.ReachNode{{ID: clerk + "-node", Clerk: clerk, Classes: []key.Asset{key.AssetData}},
			{ID: clerk + "-bank", Classes: []key.Asset{key.AssetMoney, key.AssetIdentity}}},
		Edges: []kernel.ReachEdge{{Kind: "reset", From: []string{clerk + "-node"}, To: clerk + "-bank"}},
	}
}

// grownRefusal fails unless rf is a grown refusal with detail.
func grownRefusal(t *testing.T, what string, rf *key.Refusal, detail string) {
	t.Helper()
	if rf == nil || rf.Code != kernel.CGrown || rf.Detail != detail {
		t.Fatalf("%s: %v, want %s (%s)", what, rf, kernel.CGrown, detail)
	}
}

const (
	waits   = "the key's reach grew; it waits for its narrowing"
	outside = "outside the key's narrowing: "
)

// A plan's metered calls are refused under its grown key, before the
// narrowing is logged and under a narrowing that keeps none of its verbs,
// and nothing is reserved (KEY-9).
func TestSpendUnderAGrownCitedKeyIsRefused(t *testing.T) {
	r := newRig(t)
	modelPlan(r, "t1", modelKey(r, "m1", key.LimitSpendTask(100)))
	if rf := r.admit(1, "t1", 1); rf != nil {
		t.Fatalf("before the growth: %v", rf)
	}
	must(t, kernel.Emit(r.k, 2, kernel.TDeclReach, resets("model")))
	n := entries(r)
	_, rf := r.k.AdmitSpend(3, "t1", 1)
	grownRefusal(t, "before the narrowing", rf, waits)
	if entries(r) != n {
		t.Fatal("a refused admission logged")
	}
	must(t, r.k.DeclareReach(4, kernel.DeclReach{})) // logs the narrowing owed
	n = entries(r)
	_, rf = r.k.AdmitSpend(5, "t1", 1)
	grownRefusal(t, "under a narrowing that keeps no verb", rf, outside+string(key.Read))
	if entries(r) != n {
		t.Fatal("a refused admission logged")
	}
	r.replays()
}

// The rule is the plan's: a narrowing that keeps the verbs of the steps the
// plan has yet to take leaves its spend alone, and one that drops a later
// step's verb refuses it now, as Admit would refuse that plan.
func TestSpendFollowsTheStepsStillToTake(t *testing.T) {
	r := newRig(t)
	r.plan("keeps", r.ck, st(key.Organize, "m1"))
	r.plan("drops", r.ck, st(key.Organize, "m2"), st(key.Trash, "m2"))
	must(t, r.k.DeclareReach(1, bankReset()))
	if rf := r.admit(2, "keeps", 1); rf != nil {
		t.Fatalf("the narrowing keeps organize: %v", rf)
	}
	_, rf := r.k.AdmitSpend(2, "drops", 1)
	grownRefusal(t, "a later step's verb dropped", rf, outside+string(key.Trash))
	r.replays()
}

// spendEnvelope is an owner spend envelope rooted on its own clerk, so a
// declaration can grow it apart from the plan's key.
func spendEnvelope(r *rig, clerk string) key.Key {
	return r.grant(key.Issue(r.owner.pass, key.Root{Clerk: clerk, Verbs: []key.Verb{key.Read}, Serial: clerk}), 800,
		key.LimitSpendTask(500))
}

// An extension under a grown envelope neither releases a hold nor funds
// calls, and a grown cited key stops an extended plan's spend: each key a
// metered call is checked under is checked for growth (KEY-9, LOG-7).
func TestEveryKeyASpendIsCheckedUnderIsCheckedForGrowth(t *testing.T) {
	t.Run("extension grown after it funds", func(t *testing.T) {
		r := newRig(t)
		env := spendEnvelope(r, "envl")
		modelPlan(r, "t1", modelKey(r, "m1", key.LimitSpendTask(10)))
		exhaust(r, "t1", 10)
		must(t, r.k.Extend(3, extension(r, env, key.LimitSpendTask(50)), "t1"))
		if rf := r.admit(4, "t1", 1); rf != nil {
			t.Fatalf("the extended plan spends: %v", rf)
		}
		must(t, r.k.DeclareReach(5, resets("envl")))
		_, rf := r.k.AdmitSpend(6, "t1", 1)
		grownRefusal(t, "under a grown extension", rf, outside+string(key.Read))
	})
	t.Run("extension grown before it is given", func(t *testing.T) {
		r := newRig(t)
		env := spendEnvelope(r, "envl")
		modelPlan(r, "t1", modelKey(r, "m1", key.LimitSpendTask(10)))
		exhaust(r, "t1", 10)
		must(t, kernel.Emit(r.k, 3, kernel.TDeclReach, resets("envl")))
		err := r.k.Extend(4, extension(r, env, key.LimitSpendTask(50)), "t1")
		rf, _ := err.(*key.Refusal)
		grownRefusal(t, "an extension before its narrowing", rf, waits)
		if _, held := r.k.State().SpendHeld["t1"]; !held {
			t.Fatal("a grown extension released the hold")
		}
	})
	t.Run("cited key grown under an extension", func(t *testing.T) {
		r := newRig(t)
		env := spendEnvelope(r, "envl")
		modelPlan(r, "t1", modelKey(r, "m1", key.LimitSpendTask(10)))
		exhaust(r, "t1", 10)
		must(t, r.k.Extend(3, extension(r, env, key.LimitSpendTask(50)), "t1"))
		must(t, r.k.DeclareReach(4, resets("model")))
		_, rf := r.k.AdmitSpend(5, "t1", 1)
		grownRefusal(t, "an extended plan whose cited key grew", rf, outside+string(key.Read))
	})
	t.Run("cited key grown while held", func(t *testing.T) {
		r := newRig(t)
		env := spendEnvelope(r, "envl")
		modelPlan(r, "t1", modelKey(r, "m1", key.LimitSpendTask(10)))
		exhaust(r, "t1", 10)
		must(t, r.k.DeclareReach(3, resets("model")))
		err := r.k.Extend(4, extension(r, env, key.LimitSpendTask(50)), "t1")
		rf, _ := err.(*key.Refusal)
		grownRefusal(t, "extending a plan whose cited key grew", rf, outside+string(key.Read))
	})
}
