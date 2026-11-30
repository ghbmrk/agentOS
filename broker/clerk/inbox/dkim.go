package inbox

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"regexp"
	"strconv"
	"strings"
)

// header is one message header: its name and its raw value with folding kept.
type header struct{ name, value []byte }

func (h header) key() string { return strings.ToLower(strings.TrimSpace(string(h.name))) }

// splitMessage returns a message's headers in order and its body.
func splitMessage(raw []byte) ([]header, []byte) {
	// With no blank line, Cut gives the whole message as head and a nil body.
	head, body, _ := bytes.Cut(raw, []byte("\r\n\r\n"))
	var hs []header
	for _, line := range bytes.Split(head, []byte("\r\n")) {
		switch {
		case len(line) > 0 && (line[0] == ' ' || line[0] == '\t') && len(hs) > 0:
			last := &hs[len(hs)-1]
			last.value = append(append(append([]byte(nil), last.value...), "\r\n"...), line...)
		case len(line) > 0:
			n, v, _ := bytes.Cut(line, []byte(":"))
			hs = append(hs, header{n, v})
		}
	}
	return hs, body
}

var wsp = regexp.MustCompile(`[ \t]+`)

// relaxedHeader is RFC 6376 section 3.4.2.
func relaxedHeader(name string, value []byte) []byte {
	v := bytes.ReplaceAll(value, []byte("\r\n"), nil)
	v = bytes.Trim(wsp.ReplaceAll(v, []byte(" ")), " ")
	return append(append([]byte(strings.ToLower(strings.TrimSpace(name))+":"), v...), "\r\n"...)
}

// relaxedBody is RFC 6376 section 3.4.4, cut to limit bytes when limit >= 0.
func relaxedBody(body []byte, limit int) []byte {
	lines := bytes.Split(body, []byte("\r\n"))
	for i, l := range lines {
		lines[i] = bytes.TrimRight(wsp.ReplaceAll(l, []byte(" ")), " ")
	}
	for n := len(lines); n > 0 && len(lines[n-1]) == 0; n-- {
		lines = lines[:n-1]
	}
	var out []byte
	for _, l := range lines {
		out = append(append(out, l...), "\r\n"...)
	}
	if limit >= 0 && limit < len(out) {
		out = out[:limit]
	}
	return out
}

// sigTags parses a DKIM-Signature's tag list, nil when a tag repeats: a nil
// list has no v=, d= or s=, so its signature fails and names no key.
func sigTags(value []byte) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(strings.Join(strings.Fields(string(value)), ""), ";") {
		if part == "" {
			continue
		}
		k, v, _ := strings.Cut(part, "=")
		if _, dup := out[k]; dup {
			return nil
		}
		out[k] = v
	}
	return out
}

// signedHeaders picks the instances h= names, bottom-up per name. A name listed
// more times than it occurs signs as empty, which is what over-signing relies on.
func signedHeaders(hs []header, names []string) []header {
	used := map[string]int{}
	var picked []header
	for _, n := range names {
		k := strings.ToLower(strings.TrimSpace(n))
		var inst []header
		for _, h := range hs {
			if h.key() == k {
				inst = append(inst, h)
			}
		}
		if seen := used[k]; seen < len(inst) {
			picked = append(picked, inst[len(inst)-1-seen])
		}
		used[k]++
	}
	return picked
}

var bTag = regexp.MustCompile(`\bb=[^;]*`)

// Sig is one DKIM-Signature's result.
type Sig struct {
	D    string   // the d= domain, "" when absent
	H    []string // the h= names, lower case
	L    bool     // the signature carries l=
	T, X int64    // t= (signed at) and x= (expires), Unix seconds; -1 when absent
	Pass bool
}

// dkimSigMax bounds the DKIM-Signatures VerifyDKIM evaluates for one message
// (#6422, #6940); a var for tests.
var dkimSigMax = 4

// bodyHash is the SHA-256 of body's relaxed form cut to limit; a var so tests
// count its calls.
var bodyHash = func(body []byte, limit int) [32]byte { return sha256.Sum256(relaxedBody(body, limit)) }

// VerifyDKIM checks every DKIM-Signature of raw (RFC 6376: rsa-sha256,
// relaxed/relaxed). keys maps "<s>._domainkey.<d>", d in A-labels, to a key
// record's base64 p=. Only the first dkimSigMax signatures in header order
// are evaluated; each later one reads as an absent, failing signature. The
// body is hashed once per l= value, so the work is at most dkimSigMax body
// hashes and RSA checks however many signatures the message carries.
func VerifyDKIM(raw []byte, keys map[string]string) []Sig {
	hs, body := splitMessage(raw)
	var vs [][]byte
	for _, h := range hs {
		if h.key() == "dkim-signature" {
			vs = append(vs, h.value)
		}
	}
	out := make([]Sig, len(vs))
	bhs := map[int]string{}
	for i, v := range vs {
		if i < dkimSigMax {
			out[i] = verifyOne(hs, body, v, keys, bhs)
		} else {
			out[i] = Sig{T: -1, X: -1}
		}
	}
	return out
}

// verifyOne checks one signature's tags value. bhs holds the base64 body
// hashes this message has computed, keyed by limit; the canonicalization is
// always relaxed, so limit alone is the (canonicalization, l=) pair.
func verifyOne(hs []header, body, value []byte, keys map[string]string, bhs map[int]string) Sig {
	r := Sig{T: -1, X: -1}
	t := sigTags(value)
	r.D = strings.ToLower(t["d"])
	for _, x := range strings.Split(t["h"], ":") {
		if x = strings.ToLower(strings.TrimSpace(x)); x != "" {
			r.H = append(r.H, x)
		}
	}
	l, hasL := t["l"]
	r.L = hasL
	if t["v"] != "1" || t["a"] != "rsa-sha256" || t["c"] != "relaxed/relaxed" {
		return r
	}
	if !contains(r.H, "from") {
		return r
	}
	// RFC 6376 section 3.5: t= and x= are at most 12 digits, and x= is later
	// than t=. A malformed one fails the signature; whether it is current is
	// judged against the day by Evaluate, so verifying needs no clock.
	var ok bool
	if r.T, ok = unixTag(t, "t"); !ok {
		return r
	}
	if r.X, ok = unixTag(t, "x"); !ok || (r.T >= 0 && r.X >= 0 && r.X <= r.T) {
		return r
	}
	name := dkimName(t)
	if name == "" {
		return r
	}
	limit := -1
	if n, err := strconv.Atoi(l); hasL && err == nil && n >= 0 {
		limit = n
	}
	bh, done := bhs[limit]
	if !done {
		sum := bodyHash(body, limit)
		bh = base64.StdEncoding.EncodeToString(sum[:])
		bhs[limit] = bh
	}
	if bh != t["bh"] {
		return r
	}
	// An absent key reads as "", which parses as no key.
	der, err := base64.StdEncoding.DecodeString(keys[name])
	if err != nil {
		return r
	}
	pk, err := x509.ParsePKIXPublicKey(der)
	pub, isRSA := pk.(*rsa.PublicKey)
	if err != nil || !isRSA {
		return r
	}
	sig, err := base64.StdEncoding.DecodeString(t["b"])
	if err != nil {
		return r
	}
	var in []byte
	for _, p := range signedHeaders(hs, strings.Split(t["h"], ":")) {
		in = append(in, relaxedHeader(string(p.name), p.value)...)
	}
	unsigned := bTag.ReplaceAllLiteral(value, []byte("b="))
	in = append(in, bytes.TrimRight(relaxedHeader("DKIM-Signature", unsigned), "\r\n")...)
	sum := sha256.Sum256(in)
	r.Pass = rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) == nil
	return r
}

// dkimName is the key record name a signature's tags t look up,
// "<s>._domainkey.<d>" with d in A-labels (RFC 8616 section 4), or "" when
// either is missing. verifyOne and DKIMNames both use it, so the name looked
// up in DNS is the name the key is read under.
func dkimName(t map[string]string) string {
	s, d := t["s"], alabel(strings.ToLower(t["d"]))
	if s == "" || d == "" {
		return ""
	}
	return s + "._domainkey." + d
}

// DKIMNames is the key record name of each DKIM-Signature of raw that parses,
// in header order, each once: the keys VerifyDKIM reads for raw.
func DKIMNames(raw []byte) []string {
	hs, _ := splitMessage(raw)
	var out []string
	for _, h := range hs {
		if h.key() != "dkim-signature" {
			continue
		}
		if n := dkimName(sigTags(h.value)); n != "" && !contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

var digits = regexp.MustCompile(`^[0-9]{1,12}$`)

// unixTag is tag k of t as Unix seconds, -1 when absent; ok is false when it
// is not 1 to 12 digits.
func unixTag(t map[string]string, k string) (n int64, ok bool) {
	v, has := t[k]
	if !has {
		return -1, true
	}
	if !digits.MatchString(v) {
		return -1, false
	}
	n, err := strconv.ParseInt(v, 10, 64)
	return n, err == nil
}

func contains(s []string, x string) bool {
	for _, y := range s {
		if y == x {
			return true
		}
	}
	return false
}
