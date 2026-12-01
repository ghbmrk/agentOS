package page

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/ghbmrk/agentos/broker/enforcer/enrol"
	"github.com/ghbmrk/agentos/broker/enforcer/pairseal"
	"github.com/ghbmrk/agentos/broker/enforcer/policy"
	"github.com/ghbmrk/agentos/broker/kernel/key"
)

// Limits on what anyone on the Owner network can make the page hold or
// draw: proposal links per LinkWindow, live challenges, and how long each
// challenge lasts.
const (
	LinkLimit  = 10
	LinkWindow = time.Minute
	MaxLive    = 16
	ChalLife   = 5 * time.Minute
	maxLink    = 64 << 10
	maxBody    = 16 << 10
)

// DomainAct prefixes what the passkey signs to cancel a pending loosening
// or resume the channel: the action, its target and the challenge's own
// ID, so one tap does one named action once.
const DomainAct = "agentos.enforcer.page.act.v1\x00"

// Page actions besides approving a proposal.
const (
	ActCancel = "cancel"
	ActResume = "resume"
)

// challenge is one tap the page asked for: what it signs and what it does.
type challenge struct {
	kind    string // "propose", ActCancel or ActResume
	target  string // ActCancel: the pending loosening's ID
	prop    policy.Proposal
	class   policy.Class
	base    string // propose: the hash of the policy the diff was drawn against
	secret  *sealedRef
	msg     []byte
	expires int64
}

// sealedRef is the sealed device secret an add-device link names: the
// device and the envelope's hash. The envelope itself arrives with the
// assertion and must hash to it.
type sealedRef struct {
	device, hash string
}

// syncState is what the last verified assertion said about the passkey
// (WebAuthn authenticator-data flags BE and BS).
type syncState struct {
	Known, Eligible, Backed bool
}

var (
	errMalformed = errors.New("this link is malformed")
	errLimited   = errors.New("too many links or pending approvals; wait a minute")
	errGone      = errors.New("this approval has expired or was already used; open the link again")
	errRefused   = errors.New("the passkey did not approve this change")
	errMoved     = errors.New("the policy changed since this page was drawn; open the link again")
	errSealed    = errors.New("the device's sealed secret is missing or not the one this change names; nothing was added; pair the device again")
	errStuck     = errors.New("the device's secret was refused but this change could not be withdrawn; cancel it on the home page")
)

func newID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// put stores c under a new ID, unless MaxLive challenges are still live.
func (s *Server) put(c *challenge) (string, error) {
	now := s.nowMS()
	for id, o := range s.chals {
		if o.expires <= now {
			delete(s.chals, id)
		}
	}
	if len(s.chals) >= MaxLive {
		return "", errLimited
	}
	c.expires = now + ChalLife.Milliseconds()
	id := newID()
	s.chals[id] = c
	return id, nil
}

// take removes and returns the live challenge id: each works once, whether
// or not the tap it gets verifies.
func (s *Server) take(id, kind string) (*challenge, error) {
	c, ok := s.chals[id]
	delete(s.chals, id)
	if !ok || c.kind != kind || c.expires <= s.nowMS() {
		return nil, errGone
	}
	return c, nil
}

// limit counts one link against LinkLimit on times, its kind's own count
// (s.links for proposal links, s.acts for action links), so a flood of one
// kind cannot delay the other. s.mu is held.
func (s *Server) limit(times *[]int64) bool {
	now := s.nowMS()
	*times = slices.DeleteFunc(*times, func(t int64) bool { return t <= now-LinkWindow.Milliseconds() })
	if len(*times) >= LinkLimit {
		return false
	}
	*times = append(*times, now)
	return true
}

// draft is the proposal a link asks for, drawn by the enforcer: its next
// document from the link with a version the page picks, its diff rendered
// from the policy in force. The link's version and any summary text it
// carries are never used. A link that carries a safety-list device's
// sealed secret names the device and the envelope's hash (pairseal's
// ParamDevice and ParamHash); the change must add that device to the
// safety list, and the diff gets pairseal.Statement's line naming both.
func (s *Server) draft(r *http.Request) (*challenge, []string, error) {
	q := r.URL.Query()
	for k := range q {
		if k != "d" && k != "s" && k != pairseal.ParamDevice && k != pairseal.ParamHash {
			return nil, nil, errMalformed
		}
	}
	if len(q["d"]) != 1 || len(q["d"][0]) > maxLink || len(q["s"]) > 1 ||
		len(q[pairseal.ParamDevice]) > 1 || len(q[pairseal.ParamDevice]) != len(q[pairseal.ParamHash]) {
		return nil, nil, errMalformed
	}
	raw, err := base64.RawURLEncoding.DecodeString(q["d"][0])
	if err != nil {
		return nil, nil, errMalformed
	}
	next, err := policy.Decode(raw)
	if errors.Is(err, policy.ErrNameHeld) || errors.Is(err, policy.ErrTooManyNames) {
		return nil, nil, err // the screen names the conflict (#4144) or the count (#4601)
	}
	if err != nil {
		return nil, nil, errMalformed
	}
	var ref *sealedRef
	if len(q[pairseal.ParamDevice]) == 1 {
		ref = &sealedRef{device: q[pairseal.ParamDevice][0], hash: q[pairseal.ParamHash][0]}
	}
	s.cfg.Lock.Lock()
	cur, pend := s.cfg.Policy.Current(), s.cfg.Policy.Pending()
	s.cfg.Lock.Unlock()
	return s.drawn(cur, pend, next, ref, nil)
}

// drawn is the challenge for next against the policy in force, cur, and
// the lines its card shows: next as the enforcer fills it from what it
// heard (heard), at a version the page picks, its diff drawn from cur,
// then the lines notes and heard add, then, with ref, the sealed
// secret's line. s.mu is held.
func (s *Server) drawn(cur policy.Document, pend []policy.Pending, next policy.Document, ref *sealedRef, notes []string) (*challenge, []string, error) {
	next, left, err := s.heard(cur, next)
	if err != nil {
		return nil, nil, err
	}
	next.Version = s.version(cur, pend)
	base, err := policy.Hash(cur)
	if err != nil {
		return nil, nil, err
	}
	class := policy.Classify(cur, next)
	lines := Describe(cur, next, s.cfg.Zone)
	if lines[0] == noChange {
		return nil, nil, errMalformed
	}
	lines = slices.Concat(lines, notes, left)
	if ref != nil {
		dev := next.Device(ref.device)
		if s.cfg.Secrets == nil || !pairseal.Device(ref.device) || !hexHash(ref.hash) ||
			dev == nil || dev.Everyday || cur.Device(ref.device) != nil {
			return nil, nil, errMalformed
		}
		lines = append(lines, pairseal.Statement(ref.device, ref.hash))
	}
	prop := policy.Proposal{Doc: next, Diff: diffText(class, lines)}
	root, err := prop.Root(s.cfg.Owner)
	if err != nil {
		return nil, nil, errMalformed
	}
	return &challenge{kind: "propose", prop: prop, class: class, base: base, secret: ref, msg: key.RootMsg(root)}, lines, nil
}

// errUnheard: a link pins a name on a Devices-network device that the
// enforcer never heard it prove its own (D-266). The confirm screen says
// which.
var errUnheard = errors.New("the enforcer never heard")

// heard is next with the mDNS names the enforcer heard proved their own
// (Config.Heard, D-266, #4411), and a line for each device whose names
// did not all fit. On a pair that gains its path with this link (the
// pair is new, or its path returns), a Devices-network device that pins
// no names is given the names heard on its VLAN, and an Owner or
// Household device is given the names heard on its network as holds, so
// no device may announce them. Either gets what fill gives it, and the
// card lists each before the passkey. A name next pins on a Devices-network device
// must have been heard there unless cur already pinned it on that device
// on the Devices network, so the untrusted core never introduces one.
// Only the link that opens the path fills, so what a device announces
// later never touches an unrelated link, and a name another device holds
// can block no link (Security on #4531); the home page offers what is
// heard later (offers).
func (s *Server) heard(cur, next policy.Document) (policy.Document, []string, error) {
	next = clone(next)
	for _, d := range next.Devices {
		if d.Network != policy.NetDevices {
			continue
		}
		var was [][]string
		if o := cur.Device(d.ID); o != nil && o.Network == policy.NetDevices {
			was = o.MDNS
		}
		heard := s.heardOn(cur, d, nil)
		for _, n := range d.MDNS {
			if !listed(was, n) && !listed(heard, n) {
				return policy.Document{}, nil, fmt.Errorf("%w %s announce the name %s on its own address, so it cannot be pinned for %s: decline this link", errUnheard, ascii(d.ID), strconv.QuoteToASCII(policy.MDNSName(n)), ascii(d.ID))
			}
		}
	}
	// Devices first, then holds: a name both could take (which the relay's
	// claims rule out) goes to the device that announces it. A person's
	// network's names are the network's, so each network is filled once a
	// card, on the first of its devices whose pair opens and that holds
	// fewer than policy.MaxMDNS (Security on #4596), and the left-out
	// line counts them once.
	var left []string
	held := map[string]bool{}
	for _, devices := range []bool{true, false} {
		for i := range next.Devices {
			d := &next.Devices[i]
			opens := slices.ContainsFunc(next.Pairs, func(p policy.Pair) bool {
				return (p.A == d.ID || p.B == d.ID) && next.Linked(p.A) && next.Linked(p.B) &&
					!(slices.Contains(cur.Pairs, p) && cur.Linked(p.A) && cur.Linked(p.B))
			})
			if !opens || (d.Network == policy.NetDevices) != devices || devices && len(d.MDNS) > 0 ||
				held[d.Network] || len(d.MDNS) >= policy.MaxMDNS {
				continue
			}
			if !devices {
				held[d.Network] = true
			}
			ns, more := s.fill(cur, next, *d)
			d.MDNS = append(d.MDNS, ns...)
			if more > 0 {
				left = append(left, leftLine(*d, more))
			}
		}
	}
	b, err := policy.Encode(next)
	if err != nil {
		return policy.Document{}, nil, err
	}
	next, err = policy.Decode(b)
	return next, left, err
}

// heardOn is the names the enforcer heard proved their own where it
// hears d: a Devices-network device's own VLAN, by its Wi-Fi identity in
// cur, so a device added or given another identity has none yet; or the
// Owner or Household network, one network each. Any other device has
// none. taken is mdns.Filter.Heard's.
func (s *Server) heardOn(cur policy.Document, d policy.Device, taken func([]string) bool) [][]string {
	if s.cfg.Heard == nil {
		return nil
	}
	switch d.Network {
	case policy.NetDevices:
		o := cur.Device(d.ID)
		if o == nil || o.Network != policy.NetDevices || o.WiFi != d.WiFi || d.WiFi == "" {
			return nil
		}
		return s.cfg.Heard(d.Network, d.WiFi, taken)
	case policy.NetOwner, policy.NetHousehold:
		return s.cfg.Heard(d.Network, "", taken)
	}
	return nil
}

// fill is the names heard for d (heardOn) that no device in doc pins or
// holds, hosts before instances so an instance's host comes first, as
// many as d has room for under policy.MaxMDNS, and how many more there
// were (#4565, #4601). For a Devices-network device, an instance whose
// host another device pins or holds is left out with that host, since
// the relay would pass its SRV nowhere (Security on #4596). Holds are
// never announced, so a person's network's instance is held whoever
// holds its host (L3 on #4631).
func (s *Server) fill(cur, doc policy.Document, d policy.Device) ([][]string, int) {
	other := func(n []string) bool {
		return slices.ContainsFunc(doc.Devices, func(o policy.Device) bool { return o.ID != d.ID && listed(o.MDNS, n) })
	}
	var taken func([]string) bool
	if d.Network == policy.NetDevices {
		taken = other
	}
	var out [][]string
	for _, n := range s.heardOn(cur, d, taken) {
		if !listed(out, n) && !listed(d.MDNS, n) && !other(n) {
			out = append(out, slices.Clone(n))
		}
	}
	slices.SortStableFunc(out, func(a, b []string) int { return len(a) - len(b) })
	if room := max(policy.MaxMDNS-len(d.MDNS), 0); len(out) > room {
		return out[:room], len(out) - room
	}
	return out, 0
}

// leftLine is the card's line for the more names heard for d than it has
// room for (policy.MaxMDNS, #4601).
func leftLine(d policy.Device, more int) string {
	if d.Network == policy.NetDevices {
		return fmt.Sprintf("%d more names %s announces are left out of this change, since one device pins at most %d names.", more, ascii(d.ID), policy.MaxMDNS)
	}
	return fmt.Sprintf("%d more names heard on the %s network are left out of this change, since one device holds at most %d names; the home page offers to hold them for another %s device with a pair.", more, d.Network, policy.MaxMDNS, d.Network)
}

// listed: ns holds n, as mDNS compares names (policy.MDNSKey).
func listed(ns [][]string, n []string) bool {
	return slices.ContainsFunc(ns, func(m []string) bool { return policy.MDNSKey(m) == policy.MDNSKey(n) })
}

// version picks the next version a challenge signs: above the policy in
// force, the loosening waiting and the last version the page drew, and at
// least the clock's milliseconds (ENF-b-2). s.mu is held.
func (s *Server) version(cur policy.Document, pend []policy.Pending) uint64 {
	floor := max(cur.Version, s.last)
	for _, p := range pend {
		if d, err := policy.Decode(p.Doc); err == nil {
			floor = max(floor, d.Version)
		}
	}
	s.last = max(floor+1, uint64(max(s.nowMS(), 0)))
	return s.last
}

// hexHash is a SHA-256 in lowercase hex, as pairseal.HashHex writes it.
func hexHash(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == pairseal.HashLen && hex.EncodeToString(b) == s
}

// assertion is a WebAuthn get() result as the page's script posts it,
// base64url without padding.
type assertion struct {
	ID                string `json:"id"`
	AuthenticatorData string `json:"authenticator_data"`
	ClientDataJSON    string `json:"client_data_json"`
	Signature         string `json:"signature"`
}

// signature is a's one accepted encoding (key.AssertionSig), checked
// against the owner's passkey over msg: origin, RP ID, user presence and
// verification, challenge (STO-4, NET-4 Passkey rules). On success it
// records whether the passkey is synced.
func (s *Server) signature(a assertion, msg []byte) ([]byte, error) {
	sig, flags, err := parseAssertion(a)
	if err != nil || !s.cfg.Owner.Verify(msg, sig) {
		return nil, errRefused
	}
	s.synced(flags)
	return sig, nil
}

// parseAssertion is a in key.AssertionSig's encoding, and its
// authenticator-data flags.
func parseAssertion(a assertion) ([]byte, byte, error) {
	var ka key.Assertion
	var err1, err2, err3 error
	ka.AuthenticatorData, err1 = base64.RawURLEncoding.DecodeString(a.AuthenticatorData)
	ka.ClientDataJSON, err2 = base64.RawURLEncoding.DecodeString(a.ClientDataJSON)
	ka.Signature, err3 = base64.RawURLEncoding.DecodeString(a.Signature)
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, 0, errRefused
	}
	sig, err := key.AssertionSig(ka)
	if err != nil || len(ka.AuthenticatorData) < 37 { // rpIdHash, flags, counter
		return nil, 0, errRefused
	}
	return sig, ka.AuthenticatorData[32], nil
}

// synced records the BE and BS flags of a verified assertion.
func (s *Server) synced(f byte) {
	s.sync = syncState{Known: true, Eligible: f&0x08 != 0, Backed: f&0x10 != 0}
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil || dec.More() {
		return errMalformed
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

// approve takes the owner's tap on a drawn proposal and hands it to the
// policy, which verifies it again and classifies it against the policy in
// force: a tightening applies now, a loosening waits 10 minutes. An
// add-device change that names a sealed secret needs the envelope posted
// with the tap, hashing to the hash the diff named; the store then admits
// it, and if it refuses, the change is cancelled, so no device is added
// without the secret the owner approved.
func (s *Server) approve(w http.ResponseWriter, r *http.Request) {
	var a struct {
		assertion
		Sealed string `json:"sealed"`
	}
	if err := readJSON(r, &a); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.take(a.ID, "propose")
	if err != nil {
		fail(w, http.StatusGone, err)
		return
	}
	sig, err := s.signature(a.assertion, c.msg)
	if err != nil {
		fail(w, http.StatusForbidden, err)
		return
	}
	var sealed []byte
	if c.secret != nil {
		sealed, err = base64.RawURLEncoding.DecodeString(a.Sealed)
		if err != nil || pairseal.HashHex(sealed) != c.secret.hash {
			fail(w, http.StatusBadRequest, errSealed)
			return
		}
	} else if a.Sealed != "" {
		fail(w, http.StatusBadRequest, errMalformed)
		return
	}
	s.cfg.Lock.Lock()
	defer s.cfg.Lock.Unlock()
	if h, err := policy.Hash(s.cfg.Policy.Current()); err != nil || h != c.base {
		fail(w, http.StatusConflict, errMoved)
		return
	}
	out, err := s.cfg.Policy.Propose(c.prop, sig, s.nowMS())
	if err != nil {
		fail(w, http.StatusConflict, err)
		return
	}
	if c.secret != nil {
		if err := s.cfg.Secrets.Admit(c.secret.device, sealed, c.prop, sig); err != nil {
			if out.Pending == "" || s.cfg.Policy.Cancel(out.Pending) != nil {
				fail(w, http.StatusInternalServerError, errStuck)
				return
			}
			s.cfg.Secrets.Prune() // fails closed: an unsaved erase still holds in memory
			fail(w, http.StatusConflict, errSealed)
			return
		}
	}
	if s.cfg.Secrets != nil {
		s.cfg.Secrets.Prune() // fails closed, as above
	}
	res := map[string]any{"applied": out.Applied}
	if out.Pending != "" {
		res["pending"] = out.Pending
		res["due"] = s.when(out.DueMS)
	}
	writeJSON(w, http.StatusOK, res)
}

// challenge draws a tap for a page action: cancelling a pending loosening,
// resuming the paused channel (NET-4, NET-6), the enrolment state's
// actions (enrol.go) or the enforcer state's (status.go).
func (s *Server) challenge(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
		Target string `json:"target"`
	}
	if err := readJSON(r, &req); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	switch req.Action {
	case ActCancel:
		s.cfg.Lock.Lock()
		ok := slices.ContainsFunc(s.cfg.Policy.Pending(), func(p policy.Pending) bool { return p.ID == req.Target })
		s.cfg.Lock.Unlock()
		if !ok {
			fail(w, http.StatusNotFound, policy.ErrNoPending)
			return
		}
	case ActResume:
		if s.cfg.Channel == nil || req.Target != "" {
			fail(w, http.StatusNotFound, errMalformed)
			return
		}
	case ActCancelRecovery:
		if s.cfg.Enrol == nil || req.Target != "" {
			fail(w, http.StatusNotFound, errMalformed)
			return
		}
		if _, ok := s.cfg.Enrol.Recovery(); !ok {
			fail(w, http.StatusNotFound, enrol.ErrPhase)
			return
		}
	case ActNewRecovery:
		if s.cfg.Enrol == nil || req.Target != "" {
			fail(w, http.StatusNotFound, errMalformed)
			return
		}
		// No phase check: with no passkey in force live() answers 403 first.
		if _, waiting := s.cfg.Enrol.Recovery(); waiting {
			fail(w, http.StatusNotFound, enrol.ErrPhase)
			return
		}
	case ActKeep:
		if s.cfg.Enrol == nil || req.Target != "" {
			fail(w, http.StatusNotFound, errMalformed)
			return
		}
	default:
		known, code, err := s.stateChallenge(req.Action, req.Target)
		if !known {
			code, err = http.StatusBadRequest, errMalformed
		}
		if err != nil {
			fail(w, code, err)
			return
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := &challenge{kind: req.Action, target: req.Target}
	if req.Action == ActRevokeCore {
		c.msg = s.cfg.Core.RevokeMsg(s.cfg.Owner) // heads.SubKeyRoot's, which the heads store checks again
	}
	if req.Action == ActKeep {
		s.cfg.Lock.Lock()
		cur, pend := s.cfg.Policy.Current(), s.cfg.Policy.Pending()
		s.cfg.Lock.Unlock()
		p, root, err := s.cfg.Enrol.KeepProposal(s.version(cur, pend))
		if err != nil {
			fail(w, http.StatusConflict, plainErr(err))
			return
		}
		c.prop, c.msg = p, key.RootMsg(root)
	}
	id, err := s.put(c)
	if err != nil {
		fail(w, http.StatusTooManyRequests, err)
		return
	}
	if c.msg == nil {
		c.msg = actMsg(req.Action, req.Target, id)
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": id, "challenge": chal(c.msg), "rp_id": s.cfg.Name})
}

func actMsg(action, target, id string) []byte {
	return []byte(DomainAct + action + "\x00" + target + "\x00" + id)
}

func chal(msg []byte) string {
	c := key.Challenge(msg)
	return base64.RawURLEncoding.EncodeToString(c[:])
}

// act does a page action after the owner's tap on its challenge.
func (s *Server) act(w http.ResponseWriter, r *http.Request) {
	var a struct {
		assertion
		Action string `json:"action"`
	}
	if err := readJSON(r, &a); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.take(a.ID, a.Action)
	if err != nil {
		fail(w, http.StatusGone, err)
		return
	}
	sig, err := s.signature(a.assertion, c.msg)
	if err != nil {
		fail(w, http.StatusForbidden, err)
		return
	}
	switch c.kind {
	case ActKeep:
		err = s.cfg.Enrol.Keep(c.prop, sig)
	case ActCancelRecovery:
		var code string
		if code, err = s.cfg.Enrol.Cancel(); err == nil {
			writeJSON(w, http.StatusOK, map[string]any{"done": true, "recovery": grouped(code)})
			return
		}
	case ActNewRecovery:
		var code string
		if code, err = s.cfg.Enrol.Rotate(); err == nil {
			writeJSON(w, http.StatusOK, map[string]any{"done": true, "recovery": grouped(code), "rotated": true})
			return
		}
	case ActCancel:
		s.cfg.Lock.Lock()
		err = s.cfg.Policy.Cancel(c.target)
		if err == nil && s.cfg.Secrets != nil {
			err = s.cfg.Secrets.Prune() // a cancelled add-device change takes its secret with it
		}
		s.cfg.Lock.Unlock()
	case ActResume:
		err = s.cfg.Channel.Resume()
	case ActClear, ActRevokeCore, ActFreshDay, ActCancelFresh, ActLiftEdge, ActWiFiEntered:
		var res map[string]any
		if res, err = s.stateAct(c, sig); err == nil && res != nil {
			res["done"] = true
			writeJSON(w, http.StatusOK, res)
			return
		}
	}
	if err != nil {
		fail(w, http.StatusConflict, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"done": true})
}
