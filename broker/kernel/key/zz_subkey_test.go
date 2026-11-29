package key_test

// REQ: KEY-3, CLK-2
//
// KEY-3-subkey a (#6778): an owner-endorsed narrow-only sub-key signs a
// narrowing for the key's own holder, a third kind of link signer.

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"slices"
	"testing"

	"github.com/ghbmrk/agentos/broker/kernel/key"
)

type sp struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func sparty(seed byte) sp {
	s := make([]byte, ed25519.SeedSize)
	s[0] = seed
	p := ed25519.NewKeyFromSeed(s)
	return sp{p.Public().(ed25519.PublicKey), p}
}

// subRig is a passkey, its clerk key to holder, and the kernel's sub-key
// with the passkey's endorsement.
type subRig struct {
	owner, holder, sub, stranger sp
	pk                           key.PublicKey
	pass                         key.Signer
	grant                        key.Key
	end                          key.SubKey
}

func newSubRig(t *testing.T) subRig {
	t.Helper()
	r := subRig{owner: sparty(1), holder: sparty(2), sub: sparty(3), stranger: sparty(4)}
	r.pk, r.pass = key.Ed25519(r.owner.pub), key.Ed25519Signer(r.owner.priv)
	root := key.Issue(r.pass, key.Root{Clerk: "mail", Verbs: []key.Verb{key.Organize, key.Trash, key.Unsubscribe}, Serial: "r1"})
	g, err := key.ClerkKey(root, r.pass, r.holder.pub, 0, 1<<40)
	if err != nil {
		t.Fatal(err)
	}
	r.grant, r.end = g, key.Endorse(r.pass, r.sub.pub)
	return r
}

func (r subRig) owners() []key.PublicKey { return []key.PublicKey{r.pk} }

func (r subRig) use(k key.Key) (*key.Verified, error) {
	u := []byte("use")
	return key.Verify(k, r.owners(), u, key.Sign(k, r.holder.priv, u))
}

// signAs appends l to k, signed by priv over its link message.
func signAs(k key.Key, priv ed25519.PrivateKey, l key.Link) key.Key {
	l.Sig = nil
	l.Sig = ed25519.Sign(priv, key.LinkMsg(k, l))
	return key.Key{Root: k.Root, Links: append(slices.Clone(k.Links), l)}
}

func TestASubKeyLinkNarrows(t *testing.T) {
	r := newSubRig(t)
	k, err := key.SubNarrow(r.grant, r.sub.priv, r.end, key.LimitVerbs(key.Organize))
	if err != nil {
		t.Fatal(err)
	}
	v, err := r.use(k)
	if err != nil {
		t.Fatalf("an endorsed sub-key's narrowing: %v", err)
	}
	if v.ByOwner || !slices.Equal(v.Narrowers, []key.PublicKey{r.pk}) {
		t.Fatalf("ByOwner %v, Narrowers %v; want false and the endorser", v.ByOwner, v.Narrowers)
	}
	if !slices.Equal(v.Limits.Verbs, []string{string(key.Organize)}) {
		t.Fatalf("verbs %v", v.Limits.Verbs)
	}
	// The holder still holds it, and derives from it.
	d, err := key.Derive(k, r.holder.priv, r.stranger.pub, key.LimitUses(3))
	if err != nil {
		t.Fatal(err)
	}
	u := []byte("use")
	dv, err := key.Verify(d, r.owners(), u, key.Sign(d, r.stranger.priv, u))
	if err != nil || dv.ByOwner || !slices.Equal(dv.Narrowers, []key.PublicKey{r.pk}) {
		t.Fatalf("a key derived below the sub-key's link: %v %+v", err, dv)
	}
	// A second sub-key link narrows again.
	k2, err := key.SubNarrow(k, r.sub.priv, r.end, key.LimitVerbs())
	if err != nil {
		t.Fatal(err)
	}
	if v, err := r.use(k2); err != nil || len(v.Limits.Verbs) != 0 {
		t.Fatalf("a second narrowing: %v", err)
	}
}

func TestASubKeyLinkIsRefused(t *testing.T) {
	r := newSubRig(t)
	g := r.grant
	ok := key.Link{Caveats: []key.Caveat{key.LimitVerbs(key.Organize)}, Holder: r.holder.pub, Sub: &r.end}
	shortSub := key.SubKey{Key: r.sub.pub[:31], Sig: r.end.Sig}
	strangerEnd := key.Endorse(key.Ed25519Signer(r.stranger.priv), r.sub.pub)
	otherSub := sparty(5)
	root := key.Key{Root: g.Root}
	swapped := signAs(g, r.sub.priv, ok)
	other := key.Endorse(r.pass, otherSub.pub)
	swapped.Links[1].Sub = &other
	for name, c := range map[string]struct {
		k    key.Key
		want error
	}{
		"first link":          {signAs(root, r.sub.priv, key.Link{Caveats: g.Links[0].Caveats, Holder: r.holder.pub, Sub: &r.end}), key.ErrBadSig},
		"short sub-key":       {signAs(g, r.sub.priv, key.Link{Caveats: ok.Caveats, Holder: r.holder.pub, Sub: &shortSub}), key.ErrMalformed},
		"changed holder":      {signAs(g, r.sub.priv, key.Link{Caveats: ok.Caveats, Holder: r.stranger.pub, Sub: &r.end}), key.ErrBadSig},
		"unendorsed":          {signAs(g, r.sub.priv, key.Link{Caveats: ok.Caveats, Holder: r.holder.pub, Sub: &key.SubKey{Key: r.sub.pub}}), key.ErrBadSig},
		"stranger-endorsed":   {signAs(g, r.sub.priv, key.Link{Caveats: ok.Caveats, Holder: r.holder.pub, Sub: &strangerEnd}), key.ErrBadSig},
		"signed by another":   {signAs(g, otherSub.priv, ok), key.ErrBadSig},
		"signed by holder":    {signAs(g, r.holder.priv, ok), key.ErrBadSig},
		"signed by passkey":   {signAs(g, r.owner.priv, ok), key.ErrBadSig},
		"loosens":             {signAs(signAs(g, r.sub.priv, ok), r.sub.priv, key.Link{Caveats: []key.Caveat{key.LimitVerbs(key.Organize, key.Trash)}, Holder: r.holder.pub, Sub: &r.end}), key.ErrLoosens},
		"endorsement swapped": {swapped, key.ErrBadSig},
	} {
		if _, err := r.use(c.k); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if _, err := key.SubNarrow(root, r.sub.priv, r.end); err == nil {
		t.Error("SubNarrow of a bare root: no error")
	}
	if _, err := key.SubNarrow(g, r.sub.priv, r.end, key.LimitVerbs(key.Send)); !errors.Is(err, key.ErrLoosens) {
		t.Errorf("SubNarrow to a verb the key lacks: %v", err)
	}
}

// A link with no Sub has the bytes and the ID it had before Sub existed,
// so no key already issued changes.
func TestALinkWithoutSubKeepsItsID(t *testing.T) {
	r := newSubRig(t)
	k, err := key.Derive(r.grant, r.holder.priv, r.stranger.pub, key.LimitUses(2))
	if err != nil {
		t.Fatal(err)
	}
	const want = "d50930924547708b57062aa57eedfc7325c5c0e358f91ee469596c05a09196e3"
	if got := k.Tip().String(); got != want {
		t.Fatalf("tip %s, want %s", got, want)
	}
	const msg = "6167656e746f732e6b65792e6c696e6b2e76310050370c95c22b9f4d3256e4407934b6b0ba22fc195077bf8a7813fc9d3188546d7b2263617665617473223a5b7b226b696e64223a2275736573222c22736574223a6e756c6c2c22617267223a6e756c6c2c226e223a322c226d223a307d5d2c22686f6c646572223a226d2b4d6f6435575165416c41666852446e2f475931622f48334f62357648513873326b556232454c5341453d227d"
	if got := hex.EncodeToString(key.LinkMsg(r.grant, key.Link{Caveats: []key.Caveat{key.LimitUses(2)}, Holder: r.stranger.pub})); got != msg {
		t.Fatalf("link message %s", got)
	}
}
