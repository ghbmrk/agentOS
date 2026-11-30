package page

import (
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ghbmrk/agentos/broker/kernel/key"
)

// Alerts is the enforcer's alert log as the page shows and clears it
// (alert.Alerts, slice h): every open alert, a silent core and the
// light's colour, and the owner's clear of one alert after a tap. The
// page is the record the core cannot drop or forge (NET-2 Texts and
// calls, KRN-12 Silence).
type Alerts interface {
	Status() Status
	Resolve(id uint64) error
}

// Status is what the page shows of the alerts (alert.Status).
type Status struct {
	Open     []Alert
	CoreDown bool
	Red      bool // the light: a trip at the enforcer is unresolved (D-254)
}

// Alert is one open alert: its fixed wording, when it was first raised,
// how often since, and whether the core took its text. Fixed is an alert
// only another step clears (a paused channel clears when it resumes).
// Revoke is one whose choice is to keep the core or revoke its key (the
// core's log forked from the copies: it may have been rolled back), so
// its card names that choice and leads to the revoke step.
type Alert struct {
	ID     uint64
	Text   string
	At     time.Time
	Count  int
	Sent   bool
	Fixed  bool
	Revoke bool
}

// Core is the core's channel sub-key as the page revokes it (heads
// ASSUMPTIONS ENF-h-1, KEY-7, STO-4's stolen core): the revocation
// reaches the enforcer at home, without the core.
type Core interface {
	// RevokeMsg is what owner's passkey signs to revoke the core's
	// sub-key: key.RootMsg(heads.SubKeyRoot(owner, sub)).
	RevokeMsg(owner key.PublicKey) []byte
	// Revoke revokes it on that signature; an error after which it is
	// revoked for this run only says so.
	Revoke(sig []byte) error
	// Revoked is whether the revocation is in force, and whether the
	// disk keeps it: one in force but not saved lasts only until the
	// enforcer restarts, so the page offers it again.
	Revoked() (revoked, saved bool)
}

// Caps is the byte caps' day when it does not read back (traffic
// ErrState, NET-2 Byte caps): every cap counts as spent, so nothing
// capped is reached, until the owner starts the day afresh. That forgets
// today's bytes, a loosening, so it waits policy.Wait like one and can be
// cancelled meanwhile (D-255).
type Caps interface {
	Day() CapsDay
	// Fresh approves a fresh day that starts policy.Wait after nowMS and
	// returns when; CancelFresh cancels one waiting. saved is false for a
	// step in force for this run that the disk has not yet confirmed: the
	// enforcer keeps saving it.
	Fresh(nowMS int64) (dueMS int64, saved bool, err error)
	CancelFresh() (saved bool, err error)
}

// CapsDay is the byte caps' day as the page shows it.
type CapsDay struct {
	Spent    bool  // the saved day did not read back: every cap counts as spent
	Unread   bool  // the firewall's table did not read at the last load: every cap is held spent until it does (#5445)
	DueMS    int64 // a fresh day waits until then; 0: none waits
	Starting bool  // the wait is over: the fresh day is being saved and taken up
	Retrying bool  // the start's save failed and is tried again every second
	Unsaved  bool  // the owner's last approval or cancel is in force but not yet confirmed on disk
}

// Resolver is why the enforcer's resolver, its DNS and DHCP on every
// served network, is stopped: a served interface not as set up
// (ASSUMPTIONS ENF-l-21 at the daemon) or a policy in force it cannot
// serve (ENF-l-11). Every instance stops while either lasts, so home
// shows it (#5164 R1); the log alone would leave the owner a house
// without names or new addresses and no reason.
type Resolver interface {
	Stopped() ResolverStop
}

// ResolverStop is the resolver's state as the page shows it; the zero
// value is a resolver that runs and stays up.
type ResolverStop struct {
	// Stopped is whether no instance runs. The causes below are shown
	// only while it is, since a cause that has gone does not start the
	// instances: the load that does can still be refused.
	Stopped bool
	// Strays are the addresses on a served interface outside its
	// network, each with the interface: the resolver starts again at the
	// enforcer's next check after the last is gone.
	Strays []Stray
	// Unset is every other way the served interfaces are not as set up:
	// a setting that did not take, or addresses that could not be read.
	Unset []Unset
	// Policy is every reason the policy in force cannot be served; none
	// when it can.
	Policy []PolicyCause
	// Load is the step that refused the last load, shown when no cause
	// above is: the instances stay as they were until a load is taken
	// (#5164 R5 d). LoadTaken when none was refused since one was taken.
	Load LoadStep
	// Restarting is each instance in force that keeps exiting or failing
	// to start, shown while Stopped is false: a process that is up between
	// exits does not make it a resolver that runs (#5164 R5 b).
	Restarting []Restart
	// Unseeded is whether the last load could not read the address
	// service's lease file, while a host it held may not have renewed
	// since (#5394): until it does, the firewall passes nothing of it.
	// It shows whether or not the instances run.
	Unseeded bool
	// Held is whether, within a lease (12 hours), the firewall kept the
	// address service from giving a host an address it ended early for
	// another host, which may still use it (nft ASSUMPTIONS
	// ENF-shared-src-1, #5528): the host asking gets no address until that
	// address is free. It shows whether or not the instances run.
	Held bool
}

// LoadStep is the step of a load that refused it.
type LoadStep int

const (
	LoadTaken    LoadStep = iota // no load refused since the last taken
	LoadUntyped                  // a failure the load did not type
	LoadCompile                  // the enforcer could not make a ruleset of the policy
	LoadFirewall                 // the kernel's firewall refused the ruleset
)

// PolicyCause is why the policy in force cannot be served, as the
// daemon typed it (#5307): the page words each kind, so the owner never
// reads a resolver error's text.
type PolicyCause struct {
	Kind PolicyKind
	// Name is what the policy names that cannot be served: the device
	// (PolicyVLAN) or the name to look up (PolicyName).
	Name string
	// WiFi is the device's Wi-Fi network (PolicyVLAN).
	WiFi string
}

// PolicyKind is how the policy in force cannot be served.
type PolicyKind int

const (
	PolicyUntyped PolicyKind = iota // a refusal the daemon did not type
	PolicyVLAN                      // a device on a Wi-Fi network the setup serves no names on
	PolicyName                      // a name to look up that is not a DNS host name
	PolicySetup                     // the enforcer's own network setup, refused
)

// PolicyShown is how many reasons the policy in force cannot be served
// home lists; one line after them counts the rest (#5431), so the page
// stays bounded however many the policy holds.
const PolicyShown = 20

// PolicyNameMax is the most bytes of a name a reason shows (#5431): a
// longer one shows its first PolicyNameMax bytes, cut at a character's
// start, then "...". It is the longest DNS name, and the longest name a
// signed policy holds (policy's name check), so a name the policy can
// hold is never cut; the page bounds its own lines whatever it is handed.
const PolicyNameMax = 253

// clip is s cut to PolicyNameMax bytes as above.
func clip(s string) string {
	if len(s) <= PolicyNameMax {
		return s
	}
	n := PolicyNameMax
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}

// Restart is one resolver instance that has exited on its own Exits
// times in a row and has not stayed up since.
type Restart struct {
	Part  ResolverPart
	Iface string // PartListed: the one interface it answers on
	Exits int
}

// ResolverPart is what one resolver instance serves.
type ResolverPart int

const (
	PartUntyped ResolverPart = iota // an instance the daemon did not type
	PartListed                      // the listed names of the network on Iface
	PartPeople                      // any name on Owner, Household, Guests and admin
	PartDHCP                        // addresses on the networks set up for them
)

// Unset is one served-check failure other than a stray address, as the
// daemon's check typed it (#5284): the page words each kind, so a
// reworded log line cannot change what the owner reads. The zero value
// is a failure the check did not type, shown as one generic line.
type Unset struct {
	Kind UnsetKind
	// Iface is the interface: a served one, or for UnsetSetting also
	// "all" or "default"; for UnsetName, the setup's name that is not one.
	Iface string
	// Setting is the setting that was not turned off (UnsetSetting).
	Setting Setting
}

// UnsetKind is how a served interface is not as set up.
type UnsetKind int

const (
	UnsetUntyped UnsetKind = iota // a failure the check did not type
	UnsetSetting                  // a setting not turned off
	UnsetName                     // a setup name that is no interface name
	UnsetAddrs                    // addresses that could not be read
	UnsetChanged                  // addresses that changed while read
	UnsetIPv6                     // whether the kernel has IPv6 settings could not be read
)

// Setting is a kernel setting the served check turns off.
type Setting int

const (
	SettingUntyped Setting = iota
	Redirects4             // ipv4 accept_redirects
	Redirects6             // ipv6 accept_redirects
	RouterAds              // ipv6 accept_ra
)

// Stray is one address on a served interface outside its network.
type Stray struct {
	Iface string
	Addr  netip.Prefix // the address, with its prefix length
	Nets  string       // the network's prefixes it must lie in
}

// Edge is the edge box's cut (#5014, KRN-12): the edge past its daily
// byte cap reaches nothing through the enforcer until the owner lifts the
// cut here, after a tap.
type Edge interface {
	// Cut is whether the edge is cut, and why: the card's text after
	// "cut off: ", whole sentences that end with what to check before
	// the lift (#5399), since that depends on the cause.
	Cut() (cut bool, reason string)
	// LiftEdge lifts it; an error leaves it cut.
	LiftEdge() error
}

// AccessPoints is the Wi-Fi access points as home shows them: each one's
// last push (#4569) and the Wi-Fi cards the owner joins and pairs with
// (ap ASSUMPTIONS ENF-g-6). The enforcer's page is the only place a Wi-Fi
// password is shown (NET-3).
type AccessPoints interface {
	Points() []APState
	Cards() []WiFiCard
	// Fresh is the mark of the device passwords not yet confirmed as
	// entered, the cards Cards marks New (#6019): 0 when there are none.
	// It grows each time another device gets a password.
	Fresh() uint64
	// Entered confirms the device passwords waiting at mark as entered,
	// so their cards are no longer marked. It refuses a mark that is not
	// Fresh's: another device got a password since home showed it.
	Entered(mark uint64) error
}

// APState is one access point's last push, as the daemon's push.Watch
// reported it.
type APState struct {
	Addr string // its admin address
	// Stalled is a push refused with push.ErrStalled: Abandoned session
	// opens wait on connections the access point ended, and the pusher
	// opens no more until the enforcer restarts. The access point keeps
	// the settings it had, a revoked Wi-Fi password included.
	Stalled   bool
	Abandoned int
	// Failing is a last push that failed for another reason (#6016): the
	// access point unplugged, its host key changed, its login refused. It
	// too keeps the settings it had until a push gets through.
	Failing bool
}

// WiFiCard is one network's or one device's Wi-Fi card (ap.Card): Shown
// is the password in groups of four, QR the Wi-Fi QR code's text, and
// Note a sentence printed under it.
type WiFiCard struct {
	Network               string // ap.NetSetup, policy.NetOwner, NetHousehold or NetGuests; "" for a device
	Device                string // the device's id, for a device's card
	SSID, Shown, Note, QR string
	// New marks a device's card whose password the owner has not yet
	// confirmed as entered (#6019).
	New bool
}

// plainCard is a Wi-Fi card as home draws it: a device's id in printable
// ASCII and the QR code as an SVG path.
type plainCard struct {
	Title, SSID, Shown, Note string
	New                      bool
	QR                       *qrPath
}

// qrPath is a QR code's dark modules as one SVG path in a Size-square
// view box, so home draws it with no script.
type qrPath struct {
	Size int
	Path string
}

func plainCards(cs []WiFiCard) []plainCard {
	out := make([]plainCard, 0, len(cs))
	for _, c := range cs {
		title := "Device " + ascii(clip(c.Device))
		// The setup network has no card here: home is served only once
		// enrolment handed over (pageAPs.Cards).
		if c.Network != "" {
			title = labelNet(c.Network) + " network"
		}
		// The SSIDs come from the enforcer's setup and the password and
		// note from ap, so only a device's id, which the core may have
		// proposed, is quoted; the template escapes them all.
		pc := plainCard{Title: title, SSID: c.SSID, Shown: c.Shown, Note: c.Note, New: c.New && c.Network == ""}
		if code, err := qrOf(c.QR); err == nil {
			// One rectangle per run of dark modules in a row.
			var b strings.Builder
			for y := 0; y < code.Size; y++ {
				row := code.Modules[y*code.Size : (y+1)*code.Size]
				for x := 0; x < code.Size; {
					n := len(row[x:]) - len(strings.TrimLeft(row[x:], "1"))
					if n == 0 {
						x++
						continue
					}
					b.WriteString("M" + strconv.Itoa(x) + " " + strconv.Itoa(y) + "h" + strconv.Itoa(n) + "v1h-" + strconv.Itoa(n) + "z")
					x += n
				}
			}
			pc.QR = &qrPath{Size: code.Size, Path: b.String()}
		}
		out = append(out, pc)
	}
	return out
}

// labelNet is a network's name, never empty, as the owner reads it.
func labelNet(n string) string {
	return strings.ToUpper(n[:1]) + n[1:]
}

// Page actions on the enforcer's own state, each after a tap of the
// passkey in force.
const (
	ActClear       = "clear"        // resolve one open alert (target: its ID)
	ActRevokeCore  = "revoke-core"  // revoke the core's channel sub-key
	ActFreshDay    = "fresh-day"    // approve a fresh byte-cap day, after the wait
	ActCancelFresh = "cancel-fresh" // cancel a fresh day waiting
	ActLiftEdge    = "lift-edge"    // lift the edge's cut
	ActWiFiEntered = "wifi-entered" // confirm the new device Wi-Fi passwords entered (target: AccessPoints.Fresh)
)

var (
	errNoAlert    = errors.New("no open alert with that number; open the home page again")
	errFixed      = errors.New("this alert clears when you lift the edge's cut or resume the core's channel, whichever it came from; it has no clear of its own")
	errRevoked    = errors.New("the core's key is already revoked")
	errNotSpent   = errors.New("the byte caps' day reads back; there is nothing to start afresh")
	errFreshWaits = errors.New("a fresh day is already waiting")
	errNoFresh    = errors.New("no fresh day is waiting")
	errStarting   = errors.New("the fresh day is starting, so it can no longer be cancelled")
	errNotCut     = errors.New("the edge is not cut")
	errNoNewCards = errors.New("no new device Wi-Fi password is waiting to be entered")
	errCardsMoved = errors.New("a device got a new Wi-Fi password since this page was drawn; open the home page again")
)

// stateChallenge checks that action can be drawn on the enforcer's state
// as it is now; ok is false for an action that is not one of these.
func (s *Server) stateChallenge(action, target string) (ok bool, code int, err error) {
	switch action {
	case ActClear:
		if s.cfg.Alerts == nil {
			return true, http.StatusNotFound, errMalformed
		}
		id, err := strconv.ParseUint(target, 10, 64)
		if err != nil {
			return true, http.StatusBadRequest, errMalformed
		}
		for _, a := range s.cfg.Alerts.Status().Open {
			if a.ID == id && a.Fixed {
				return true, http.StatusConflict, errFixed
			}
			if a.ID == id {
				return true, http.StatusOK, nil
			}
		}
		return true, http.StatusNotFound, errNoAlert
	case ActRevokeCore:
		if s.cfg.Core == nil || target != "" {
			return true, http.StatusNotFound, errMalformed
		}
		if revoked, saved := s.cfg.Core.Revoked(); revoked && saved {
			return true, http.StatusConflict, errRevoked
		}
		return true, http.StatusOK, nil
	case ActFreshDay, ActCancelFresh:
		if s.cfg.Caps == nil || target != "" {
			return true, http.StatusNotFound, errMalformed
		}
		day := s.cfg.Caps.Day()
		switch {
		case !day.Spent:
			return true, http.StatusConflict, errNotSpent
		case day.Starting:
			return true, http.StatusConflict, errStarting
		case action == ActFreshDay && day.DueMS != 0:
			return true, http.StatusConflict, errFreshWaits
		case action == ActCancelFresh && day.DueMS == 0:
			return true, http.StatusNotFound, errNoFresh
		}
		return true, http.StatusOK, nil
	case ActLiftEdge:
		if s.cfg.Edge == nil || target != "" {
			return true, http.StatusNotFound, errMalformed
		}
		if cut, _ := s.cfg.Edge.Cut(); !cut {
			return true, http.StatusConflict, errNotCut
		}
		return true, http.StatusOK, nil
	case ActWiFiEntered:
		if s.cfg.AccessPoints == nil {
			return true, http.StatusNotFound, errMalformed
		}
		mark, err := strconv.ParseUint(target, 10, 64)
		if err != nil {
			return true, http.StatusBadRequest, errMalformed
		}
		switch now := s.cfg.AccessPoints.Fresh(); {
		case now == 0:
			return true, http.StatusNotFound, errNoNewCards
		case now != mark:
			return true, http.StatusConflict, errCardsMoved
		}
		return true, http.StatusOK, nil
	}
	return false, 0, nil
}

// stateAct does action after the owner's tap; res is the answer's extra
// fields.
func (s *Server) stateAct(c *challenge, sig []byte) (res map[string]any, err error) {
	switch c.kind {
	case ActClear:
		id, _ := strconv.ParseUint(c.target, 10, 64) // checked when drawn
		err = s.cfg.Alerts.Resolve(id)
	case ActRevokeCore:
		err = s.cfg.Core.Revoke(sig)
	case ActFreshDay:
		due, saved, ferr := s.cfg.Caps.Fresh(s.nowMS())
		if err = ferr; err == nil {
			res = map[string]any{"due": s.when(due), "saved": saved}
		}
	case ActCancelFresh:
		saved, cerr := s.cfg.Caps.CancelFresh()
		if err = cerr; err == nil {
			res = map[string]any{"saved": saved}
		}
	case ActLiftEdge:
		err = s.cfg.Edge.LiftEdge()
	case ActWiFiEntered:
		mark, _ := strconv.ParseUint(c.target, 10, 64) // checked when drawn
		err = s.cfg.AccessPoints.Entered(mark)
	}
	return res, err
}

// status is the home page's view of the enforcer's own state.
func (s *Server) status() map[string]any {
	out := map[string]any{}
	if s.cfg.Alerts != nil {
		st := s.cfg.Alerts.Status()
		out["Alerts"], out["CoreDown"], out["Red"], out["Shown"] = st.Open, st.CoreDown, st.Red, true
		out["Fork"] = slices.ContainsFunc(st.Open, func(a Alert) bool { return a.Revoke })
	}
	if s.cfg.Core != nil {
		revoked, saved := s.cfg.Core.Revoked()
		out["Core"], out["Revoked"], out["RevokeUnsaved"] = true, revoked && saved, revoked && !saved
	}
	if s.cfg.Edge != nil {
		if cut, why := s.cfg.Edge.Cut(); cut {
			out["EdgeCut"] = why
		}
	}
	if s.cfg.Caps != nil {
		day := s.cfg.Caps.Day()
		out["CapsUnread"] = day.Unread
		if day.Spent {
			out["Caps"] = day
			if day.DueMS != 0 {
				out["FreshDue"] = s.when(day.DueMS)
			}
		}
	}
	if s.cfg.AccessPoints != nil {
		var stalled []APState
		var failing []string
		for _, p := range s.cfg.AccessPoints.Points() {
			switch {
			case p.Stalled:
				p.Addr = ascii(p.Addr)
				stalled = append(stalled, p)
			case p.Failing:
				failing = append(failing, ascii(p.Addr))
			}
		}
		cards := plainCards(s.cfg.AccessPoints.Cards())
		mark := s.cfg.AccessPoints.Fresh()
		if mark == 0 {
			// No confirm can be drawn, so no card is marked for one.
			for i := range cards {
				cards[i].New = false
			}
		}
		out["APStalled"], out["APFailing"], out["Cards"] = stalled, failing, cards
		if mark != 0 {
			var titles []string
			for _, c := range cards {
				if c.New {
					titles = append(titles, c.Title)
				}
			}
			if titles != nil {
				out["NewCards"], out["WiFiMark"] = strings.Join(titles, ", "), strconv.FormatUint(mark, 10)
			}
		}
	}
	if s.cfg.Resolver != nil {
		r := s.cfg.Resolver.Stopped()
		out["Unseeded"], out["Held"] = r.Unseeded, r.Held
		if r.Stopped {
			out["Resolver"] = plainStop(r)
		} else if len(r.Restarting) > 0 {
			var lines []string
			for _, x := range r.Restarting {
				lines = append(lines, plainRestart(x))
			}
			out["Restarting"] = lines
		}
	}
	return out
}

// plainResolver is a stopped resolver as home shows it: every cause in
// the owner's words, with each name in printable ASCII.
type plainResolver struct {
	Strays []Stray
	Unset  []string
	Policy []string
	Load   string // "" for none
}

// plainStop is r in the owner's words: a policy can name what the core
// chose, so no name reaches the page outside printable ASCII.
func plainStop(r ResolverStop) plainResolver {
	out := plainResolver{Load: plainLoad(r.Load)}
	// The first PolicyShown reasons, each once, then how many more there
	// are, counted once each too (#5431).
	seen, more := map[string]bool{}, 0
	for _, p := range r.Policy {
		switch p := plainPolicy(p); {
		case seen[p]:
		case len(seen) < PolicyShown:
			seen[p] = true
			out.Policy = append(out.Policy, p)
		default:
			seen[p] = true
			more++
		}
	}
	// The log names as many as home (dns.RefusedShown, held equal at the
	// daemon), so neither says the rest are anywhere.
	rest := "This page and the enforcer's log name only the first " + strconv.Itoa(PolicyShown) + "; the rest are named once those are fixed."
	switch {
	case more == 1:
		out.Policy = append(out.Policy, "There is 1 more reason the policy in force cannot be served. "+rest)
	case more > 1:
		out.Policy = append(out.Policy, "There are "+strconv.Itoa(more)+" more reasons the policy in force cannot be served. "+rest)
	}
	for _, x := range r.Strays {
		out.Strays = append(out.Strays, Stray{Iface: ascii(x.Iface), Addr: x.Addr, Nets: sentence(x.Nets)})
	}
	for _, u := range r.Unset {
		if p := plainUnset(u); !slices.Contains(out.Unset, p) {
			out.Unset = append(out.Unset, p)
		}
	}
	return out
}

// unsetSettings names each setting the served check turns off as the
// owner reads it.
var unsetSettings = map[Setting]string{
	Redirects4: "IPv4 redirects",
	Redirects6: "IPv6 redirects",
	RouterAds:  "router advertisements",
}

// plainUnset is one served-check failure in the owner's words: what did
// not happen, what it leaves open, and when it is tried again (#5280),
// from its typed cause (#5284). Every name passes through ascii, or is
// quoted in ASCII, so none can read backwards or hide a word. A failure
// with no words (untyped, or a setting the page does not know) is one
// generic line pointing at the log.
func plainUnset(u Unset) string {
	// An interface with no name is said without one (#5307).
	iface := "interface " + ascii(u.Iface)
	if u.Iface == "" {
		iface = "a home network's interface"
	}
	// A redirect sets a route; a router advertisement can also give an
	// address (#5307).
	takes := "route"
	if u.Setting == RouterAds {
		takes = "route or address"
	}
	switch what := unsetSettings[u.Setting]; {
	case u.Kind == UnsetSetting && what != "" && u.Iface == "all":
		return "The enforcer could not turn off " + what + " for all interfaces at once, so a device on a home network could set a route the enforcer did not check. It tries again every 10 seconds."
	case u.Kind == UnsetSetting && what != "" && u.Iface == "default":
		return "The enforcer could not turn off " + what + " for interfaces made from now on, so a home network's interface made again could take a " + takes + " the enforcer did not check. It tries again every 10 seconds."
	case u.Kind == UnsetSetting && what != "":
		return "The enforcer could not turn off " + what + " on " + iface + ", so a device on that network could set a " + takes + " the enforcer did not check. It tries again every 10 seconds."
	case u.Kind == UnsetName:
		return "The enforcer's setup names " + strconv.QuoteToASCII(u.Iface) + " as a home network's interface, and that is not an interface name. Names and addresses stay stopped until the setup is corrected."
	case u.Kind == UnsetChanged:
		return "The addresses on " + iface + " changed while the enforcer read them. It reads them again within 10 seconds."
	case u.Kind == UnsetAddrs:
		return "The enforcer could not read the addresses on " + iface + ", so it cannot check that each lies in that network. It tries again every 10 seconds."
	case u.Kind == UnsetIPv6:
		return "The enforcer could not read whether the kernel has IPv6 settings, so it could not check that redirects and router advertisements are off on the home networks' interfaces: a device on a home network could set a route or address the enforcer did not check. It tries again every 10 seconds."
	}
	return "A home network's interface is not as set up, in a way this page has no words for; the enforcer's log has the detail. It checks again every 10 seconds."
}

// plainPolicy is one reason the policy in force cannot be served in the
// owner's words, from its typed cause (#5307). A refusal with no words is
// one generic line pointing at the log, never its text.
func plainPolicy(p PolicyCause) string {
	p.Name, p.WiFi = clip(p.Name), clip(p.WiFi)
	switch p.Kind {
	case PolicyVLAN:
		return "The policy in force puts device " + ascii(p.Name) + " on Wi-Fi network " + ascii(p.WiFi) + ", and the enforcer's setup serves no names or addresses there."
	case PolicyName:
		return "The policy in force lists " + strconv.QuoteToASCII(p.Name) + ", which is not a name the enforcer can look up."
	case PolicySetup:
		return "The network setup could not be applied: the enforcer's own setup of its names and addresses is not one it can serve. The enforcer's log has the detail."
	}
	return "The policy in force names something the enforcer cannot serve; the enforcer's log has the detail."
}

// plainLoad is the step that refused the last load in the owner's words
// (#5164 R5 d, #5307); "" when none was. An untyped failure is one
// generic line pointing at the log, never its text.
func plainLoad(l LoadStep) string {
	switch l {
	case LoadTaken:
		return ""
	case LoadCompile:
		return "The enforcer could not make firewall rules of the policy in force, so it loaded nothing; its log has the detail. The firewall keeps the rules it had, and names and addresses come back only with a policy it can load. The enforcer keeps trying."
	case LoadFirewall:
		return "The firewall refused the enforcer's last load of your rules; the enforcer's log has the detail. Names and addresses come back only with a load it takes. The enforcer keeps trying."
	}
	return "The enforcer's last load of your rules failed; its log has the detail. Names and addresses come back only with a load that works. The enforcer keeps trying."
}

// plainRestart is one instance that keeps exiting or failing to start in
// the owner's words: what goes missing while it is down, how many times
// in a row, and that it is started again (dns/run backs off up to 30
// seconds).
func plainRestart(r Restart) string {
	what := "Part of the enforcer's name and address service"
	switch r.Part {
	case PartListed:
		what = "The enforcer's name answers on interface " + ascii(r.Iface) + ", which only a listed name gets,"
	case PartPeople:
		what = "The enforcer's name answers on the Owner, Household and Guests networks"
	case PartDHCP:
		what = "The enforcer's address service, which hands out addresses on the home networks,"
	}
	times := ""
	if r.Exits > 1 {
		times = " " + strconv.Itoa(r.Exits) + " times in a row"
	}
	return what + " stopped or could not start" + times + " and has not stayed up since. While it is down, that part of the house gets nothing from it. The enforcer starts it again each time, waiting longer after each try, up to 30 seconds; its log has the detail."
}

// sentence is s with every character outside printable ASCII and the
// space escaped (U+202E reads \u202e), so no line it is in can read
// backwards or hide a word.
func sentence(s string) string {
	var b strings.Builder
	for _, c := range s {
		if c < 0x20 || c > 0x7e {
			q := strconv.QuoteRuneToASCII(c)
			b.WriteString(q[1 : len(q)-1])
			continue
		}
		b.WriteRune(c)
	}
	return b.String()
}
