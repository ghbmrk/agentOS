package inbox

// REQ: VRB-2

import (
	"bytes"
	"strconv"
	"strings"
	"testing"
)

// countBodyHashes swaps bodyHash for one that counts its calls, until the
// test ends.
func countBodyHashes(t *testing.T) *int {
	t.Helper()
	n, orig := new(int), bodyHash
	bodyHash = func(body []byte, limit int) [32]byte {
		*n++
		return orig(body, limit)
	}
	t.Cleanup(func() { bodyHash = orig })
	return n
}

// repeatSig is raw with its first line, the DKIM-Signature, written n times.
func repeatSig(raw []byte, n int) []byte {
	sig, rest, _ := bytes.Cut(raw, []byte("\r\n"))
	return []byte(strings.Repeat(string(sig)+"\r\n", n) + string(rest))
}

// #6422: the work VerifyDKIM does for one message is bounded by the message,
// not by its DKIM-Signature count. Signatures that share l= (the only
// canonicalization verified is relaxed/relaxed) hash the body once, and
// each still verifies.
func TestVerifyDKIMHashesTheBodyOncePerL(t *testing.T) {
	const tags = "v=1; a=rsa-sha256; c=relaxed/relaxed; d=sig.test; s=s1; h=from:subject"
	good, key := killSigned(t, tags)
	keys := map[string]string{"s1._domainkey.sig.test": key}
	n := countBodyHashes(t)
	sigs := VerifyDKIM(repeatSig(good, dkimSigMax), keys)
	if len(sigs) != dkimSigMax {
		t.Fatalf("VerifyDKIM gave %d results, want %d", len(sigs), dkimSigMax)
	}
	for i, s := range sigs {
		if !s.Pass {
			t.Errorf("signature %d of %d identical ones does not pass", i+1, dkimSigMax)
		}
	}
	if *n != 1 {
		t.Errorf("%d identical signatures hashed the body %d times, want 1", dkimSigMax, *n)
	}
	// A different l= is a different body hash: one more, then none for its copy.
	withL, _ := killSigned(t, tags+"; l=3")
	sig, _, _ := bytes.Cut(withL, []byte("\r\n"))
	*n = 0
	two := append([]byte(strings.Repeat(string(sig)+"\r\n", 2)), repeatSig(good, 2)...)
	if sigs := VerifyDKIM(two, keys); len(sigs) != 4 || !sigs[2].Pass || !sigs[3].Pass {
		t.Errorf("VerifyDKIM with two l= values = %+v, want 4 results, the last two passing", sigs)
	}
	if *n != 2 {
		t.Errorf("two l= values hashed the body %d times, want 2", *n)
	}
}

// unevaluated reports whether s is a signature VerifyDKIM did not evaluate:
// no tags read and no pass.
func unevaluated(s Sig) bool {
	return !s.Pass && s.D == "" && s.H == nil && !s.L && s.T == -1 && s.X == -1
}

// junkSig is a DKIM-Signature line that gets as far as the body hash and
// fails there; its l= makes each one a distinct body hash.
func junkSig(l int) string {
	return "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=junk.test; s=s1; h=from; l=" +
		strconv.Itoa(l) + "; bh=AAAA; b=AAAA\r\n"
}

// #6422, #6940: past dkimSigMax, the first dkimSigMax signatures in header
// order are evaluated and each later one fails unevaluated, though alone it
// would verify. The subtests keep one test in the run list.
func TestVerifyDKIMPastTheBoundFailsClosed(t *testing.T) {
	// Identical signatures: the first dkimSigMax pass, the rest are
	// unevaluated, and the body is hashed once.
	t.Run("evaluates the first", func(t *testing.T) {
		good, key := killSigned(t, "v=1; a=rsa-sha256; c=relaxed/relaxed; d=sig.test; s=s1; h=from:subject")
		keys := map[string]string{"s1._domainkey.sig.test": key}
		n := countBodyHashes(t)
		sigs := VerifyDKIM(repeatSig(good, dkimSigMax+1), keys)
		if len(sigs) != dkimSigMax+1 {
			t.Fatalf("VerifyDKIM gave %d results, want %d", len(sigs), dkimSigMax+1)
		}
		for i, s := range sigs[:dkimSigMax] {
			if !s.Pass || s.D != "sig.test" {
				t.Errorf("signature %d, within the bound = %+v, want a pass from sig.test", i+1, s)
			}
		}
		if s := sigs[dkimSigMax]; !unevaluated(s) {
			t.Errorf("signature %d, past the bound = %+v, want unevaluated", dkimSigMax+1, s)
		}
		if *n != 1 {
			t.Errorf("%d identical signatures hashed the body %d times, want 1", dkimSigMax+1, *n)
		}
	})
	// A valid first signature passes however many follow it, and the work
	// stays bounded: signatures with distinct l= values hash the body only for
	// the first dkimSigMax, so adding signatures buys no more than dkimSigMax
	// body hashes and RSA checks.
	t.Run("a valid first signature passes", func(t *testing.T) {
		good, key := killSigned(t, "v=1; a=rsa-sha256; c=relaxed/relaxed; d=sig.test; s=s1; h=from:subject")
		keys := map[string]string{"s1._domainkey.sig.test": key}
		sig, rest, _ := bytes.Cut(good, []byte("\r\n"))
		var junk string
		for l := 1; l <= 2*dkimSigMax; l++ {
			junk += junkSig(l)
		}
		n := countBodyHashes(t)
		sigs := VerifyDKIM([]byte(string(sig)+"\r\n"+junk+string(rest)), keys)
		if len(sigs) != 2*dkimSigMax+1 {
			t.Fatalf("VerifyDKIM gave %d results, want %d", len(sigs), 2*dkimSigMax+1)
		}
		if !sigs[0].Pass {
			t.Errorf("the first signature, valid, = %+v, want a pass", sigs[0])
		}
		for i, s := range sigs[1:dkimSigMax] {
			if s.Pass || s.D != "junk.test" {
				t.Errorf("signature %d, junk within the bound = %+v, want evaluated and failing", i+2, s)
			}
		}
		for i, s := range sigs[dkimSigMax:] {
			if !unevaluated(s) {
				t.Errorf("signature %d, past the bound = %+v, want unevaluated", dkimSigMax+i+1, s)
			}
		}
		if *n != dkimSigMax {
			t.Errorf("%d signatures with distinct l= hashed the body %d times, want %d", len(sigs), *n, dkimSigMax)
		}
	})
	// No signature past the bound passes, so a valid signature behind
	// dkimSigMax others never verifies the message.
	t.Run("a valid signature past the bound fails", func(t *testing.T) {
		good, key := killSigned(t, "v=1; a=rsa-sha256; c=relaxed/relaxed; d=sig.test; s=s1; h=from:subject")
		keys := map[string]string{"s1._domainkey.sig.test": key}
		var junk string
		for l := 1; l <= dkimSigMax; l++ {
			junk += junkSig(l)
		}
		sigs := VerifyDKIM(append([]byte(junk), good...), keys)
		if len(sigs) != dkimSigMax+1 {
			t.Fatalf("VerifyDKIM gave %d results, want %d", len(sigs), dkimSigMax+1)
		}
		for i, s := range sigs {
			if s.Pass {
				t.Errorf("signature %d = %+v passes, want none to", i+1, s)
			}
		}
		if s := sigs[dkimSigMax]; !unevaluated(s) {
			t.Errorf("the valid signature, past the bound = %+v, want unevaluated", s)
		}
	})
}
