package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/ghbmrk/agentos/broker/checker"
	"github.com/ghbmrk/agentos/broker/durable"
	"github.com/ghbmrk/agentos/broker/egress"
	"github.com/ghbmrk/agentos/broker/modelroute"
	"github.com/ghbmrk/agentos/broker/netguard"
	"github.com/ghbmrk/agentos/broker/owner"
	"github.com/ghbmrk/agentos/broker/smsapi"
	"github.com/ghbmrk/agentos/broker/tpmseal"
	"github.com/ghbmrk/agentos/broker/vault"
	"github.com/google/go-tpm/tpm2"
)

// SeedName is the vault entry holding the owner's code-generator seed.
const SeedName = "owner-totp-seed"

// Unlock limits. MaxWrongCodes wrong codes within WrongWindow refuse
// further unlocks until the oldest ages out; the count survives restarts.
// MinAttemptGap spaces passphrase attempts, each of which costs an Argon2id
// derivation (256 MiB); a refused attempt is not counted as wrong.
const (
	MaxWrongCodes = 3
	WrongWindow   = 24 * time.Hour
	MinAttemptGap = 2 * time.Second
)

// Wrong verifies from the broker are bounded here on their own (K7), so a
// taken-over agentosd cannot grind codes. There are two buckets, each over
// a sliding VerifyWindow. Counted checks (the owner's deliberate codes)
// may be wrong MaxWrongCounted times, above the channel's own
// WrongToChallenge (10), after which each attempt needs a texted
// challenge. Silent checks of codes in chat (O5) may be wrong
// MaxWrongSilent times; a full silent bucket refuses silent checks only,
// so a spoofer's flood never refuses the owner's counted code.
const (
	MaxWrongCounted = 20
	MaxWrongSilent  = 10
	VerifyWindow    = 10 * time.Minute
)

// pausedError refuses a verify until the oldest wrong one in its bucket
// ages out.
type pausedError struct{ until time.Time }

func (e *pausedError) Error() string { return "too many wrong codes; checks are paused" }

// unlockErr is an error safe to show on the unlock socket, with its HTTP
// status. reason, when set, is a stable word the page acts on, so it never
// routes on a status that several refusals share.
type unlockErr struct {
	msg    string
	status int
	reason string
}

func (e *unlockErr) Error() string { return e.msg }

func uerr(status int, msg string) *unlockErr { return &unlockErr{msg: msg, status: status} }

var (
	errBusy            = uerr(http.StatusConflict, "an unlock is already in progress or the vault is open")
	errTooSoon         = uerr(http.StatusTooManyRequests, "wait a moment before trying again")
	errWrongPassphrase = uerr(http.StatusForbidden, "the passphrase does not open this vault")
	// errChangeInterrupted: a passphrase change is staged beside the keys
	// file and may have taken effect (vault.ErrChangeInterrupted, P2-4g).
	// It reveals only that an interrupted change exists.
	errChangeInterrupted = uerr(http.StatusForbidden, "a passphrase change was interrupted; try your new passphrase")
	errNoCodeGenerator   = uerr(http.StatusForbidden, "no code generator is enrolled in this vault")
	errNotPending        = uerr(http.StatusConflict, "no unlock is waiting for a code")
	errExpired           = uerr(http.StatusForbidden, "the code did not arrive in time; unlock again")
	errLocked            = uerr(http.StatusConflict, "the vault is locked")
	errUnlockCancelled   = uerr(http.StatusConflict, "the unlock was cancelled")
	errBadCredential     = uerr(http.StatusBadRequest, "credential name or value refused")
	errInternal          = uerr(http.StatusInternalServerError, "internal error")

	// Trusted hosts (CRED-8, CRED-9).
	errNoTPM        = uerr(http.StatusConflict, "this PC has no TPM, so it cannot be a trusted host")
	errBadPIN       = uerr(http.StatusBadRequest, "a boot PIN has 6 to 64 characters")
	errWrongPIN     = uerr(http.StatusForbidden, "wrong PIN; this PC's TPM limits how many tries it allows")
	errPINLockout   = uerr(http.StatusTooManyRequests, "Too many wrong PINs. Unlock with your passphrase and a code instead.")
	errNotTrusted   = uerr(http.StatusConflict, "this PC is not a trusted host; unlock with the vault passphrase and a code")
	errBootChanged  = uerr(http.StatusConflict, "This PC started me in a way it hasn't before. Unlock with your passphrase and a code.")
	errNoSuchHost   = uerr(http.StatusNotFound, "no trusted host with that id")
	errHostNotSaved = uerr(http.StatusInternalServerError, "could not make this PC trusted; nothing was changed")
	// A boot tpmseal.SignBoot refuses (#6908): fixed reasons (CH-12), never
	// the log's text, which the drive's writer may have chosen.
	errSecureBootOff  = uerr(http.StatusConflict, noteSecureBootOff)
	errStartupNotOurs = uerr(http.StatusConflict, noteStartupNotOurs)
	// errHostNotDurable: a directory sync failed before the slot change
	// was decided, so the PC is not trusted (#1558). It comes from either
	// the vault's sync before the TPM takes the lockout authorization (PIN
	// trust only) or the staged keys file's sync in AddSlot (every trust;
	// on a PIN trust that runs after the TPM took it, and giveBack hands it
	// back). The text therefore names -pin only for an owner who set a PIN.
	errHostNotDurable = uerr(http.StatusInternalServerError, "I could not make sure the vault is saved on the drive, so I did not finish making this PC trusted. Check the drive, then run trust again (with -pin if you set a boot PIN).")
	// errHostSlotDecided: the slot change was decided before it failed, so
	// the PC is trusted (VAULT-slot-decided, #1557).
	errHostSlotDecided    = uerr(http.StatusInternalServerError, "This PC is trusted, but I could not finish saving that. It finishes the next time I start; to finish it now, run trust again. Until then it may not show in hosts, the list of trusted PCs.")
	errHostSlotDecidedPIN = uerr(http.StatusInternalServerError, "This PC is trusted and its boot PIN is now needed at power-on, but I could not finish saving that. It finishes the next time I start; to finish it now, run trust -pin again and enter the same PIN. Until then it may not show in hosts, the list of trusted PCs.")
	// errHostRemovedDecided: a trusted PC's removal was decided before
	// the slot change failed, so the PC is no longer trusted
	// (VAULT-slot-decided-2, #1741). Untrust again would find no such
	// host once the change finishes, so the step is the next unlock, which
	// is unattended on a PC still trusted.
	errHostRemovedDecided = uerr(http.StatusInternalServerError, "That PC is no longer trusted, but I could not finish saving that. It finishes the next time the vault is unlocked; until then it may still show in hosts, the list of trusted PCs.")
	errLockoutOwned       = uerr(http.StatusConflict, "Another system on this PC controls the TPM, so I can't protect a boot PIN here. Trust this PC without a PIN instead.")

	// Rollback (V6): the drive's vault is older than this PC's counter.
	errRolledBack = uerr(http.StatusConflict, "this drive's vault is older than this PC has seen, so it may be an old copy put back; nothing was unlocked. If you did not restore it, keep the drive and restore from your backup with the recovery key")
)

// noteChangeUnfinished is the owner's notice when the vault opens beside
// a passphrase change that never took effect (vault ChangeUnfinished,
// P2-4h), once per unlock: the old passphrase still opens it.
const noteChangeUnfinished = "Your passphrase change did not finish, so your old passphrase still works. Change it again the same way you started it."

// noteCounterReset is the owner's notice, once, when this PC's rollback
// counter for the vault is gone (vault.ErrCounterMissing; arbitrator
// ruling on #45, B3). Wording fixed by that ruling.
const noteCounterReset = "This PC's copy check was reset. If you cleared this PC's security chip, that's expected: unlock with your card to trust it again. If you didn't, an older copy of your drive may have been opened."

// noteAnchorElsewhere is the owner's notice, once, when the vault records
// an update counter and this PC has no TPM to read it (SR3-6-f5c): the
// counter is intact and trust answers errNoTPM here, so the steps are a
// restart (a chip not found at start) and the PC the drive was set up on.
const noteAnchorElsewhere = "This PC has no security chip I can use, so I can't check updates. Restart the PC; if it still happens, move the drive back to the PC you set it up on."

// noteTPMSilent is the owner's notice when this PC's TPM does not answer
// the rollback check; the detail goes to the log only (UX-45-3).
const noteTPMSilent = "This PC's security chip didn't respond, so I stayed locked. Restart the PC. If it happens again, move the drive to another PC and unlock there with your passphrase and a code."

// noteKeepTrustedFailed is the owner's notice when "Keep this PC
// trusted" could not approve the new boot path; the detail goes to the
// log only (CH-12).
const (
	noteSecureBootOff  = "This PC started with Secure Boot off, so I won't trust it to start without your card. Turn Secure Boot back on in its firmware settings, restart, and trust it again."
	noteStartupNotOurs = "This PC's start-up isn't the one I installed, so I won't trust it to start without your card. If you didn't change it, someone else may have: keep unlocking with your card, and restore my drive from the recovery stick."
)

// bootRefusal is the owner's fixed reason for a boot SignBoot refused, or
// nil for any other error.
func bootRefusal(err error) error {
	switch {
	case errors.Is(err, tpmseal.ErrSecureBootOff):
		return errSecureBootOff
	case errors.Is(err, tpmseal.ErrBootPath):
		return errStartupNotOurs
	}
	return nil
}

const noteKeepTrustedFailed = "I couldn't keep this PC trusted after its start-up changed. I'm unlocked; to restart without your card, trust this PC again on my Wi-Fi page."

// noteRolledBack is the owner's notice for an old copy of the drive (V6).
const noteRolledBack = "the vault on this drive is older than this PC has seen: it may be an old copy of the drive put back, so it stayed locked. If you did not restore it, the drive was out of your hands; restore from your backup with the recovery key."

func errWrongCode(left int) error {
	if left == 1 {
		return uerr(http.StatusForbidden, "wrong code; 1 try left")
	}
	return uerr(http.StatusForbidden, fmt.Sprintf("wrong code; %d tries left", left))
}

func errLockedOut(until time.Time) error {
	return uerr(http.StatusTooManyRequests, "Too many wrong codes. Unlock again after "+until.Local().Format("Mon 15:04")+".")
}

func errClockSkew(seconds int64) error {
	return uerr(http.StatusForbidden, fmt.Sprintf("that code is for another time: my clock and your phone differ by about %d s; this try was not counted", seconds))
}

type phase int

const (
	locked  phase = iota
	opening       // the passphrase is being checked (Argon2id)
	pending       // decrypted, waiting for the code-generator code
	open          // serving the model route
)

func (p phase) String() string { return [...]string{"locked", "opening", "pending", "open"}[p] }

// unlockState is what must survive a restart: recent wrong codes (CH-18)
// and the last code-generator step accepted (O6), so neither a crash nor a
// restart resets the cap or lets a code be used twice.
type unlockState struct {
	Wrong    []int64 `json:"wrong"`
	LastStep int64   `json:"last_step"`
	// Sealed is set before finish seals the code generator, and never
	// cleared: the Owner Card's reset reads it while the vault is locked
	// (cardvault.go).
	Sealed bool `json:"sealed,omitempty"`
	// Provisioned is set while the vault on disk was made from an Owner
	// Card (cardvault.go).
	Provisioned bool `json:"provisioned,omitempty"`
	// Setup is set by `init -setup` and never cleared: the box was made in
	// setup mode, so until Sealed the vault process opens or remakes the
	// setup vault (setupopen.go).
	Setup bool `json:"setup,omitempty"`
	// Keyed is set while the vault last opened held a model provider's
	// API key, never the key (syncKeyedLocked): the model state reads it
	// while the vault is locked, and nothing routes on it.
	Keyed bool `json:"keyed,omitempty"`
}

// loadState reads the state file. A missing file is a fresh start; an
// unreadable one fails closed.
func loadState(path string) (unlockState, error) {
	var st unlockState
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return st, fmt.Errorf("unlock state %s is unreadable; refusing to start", path)
	}
	return st, nil
}

// custody is the unknown-host unlock (CRED-8): the vault passphrase
// decrypts the vault, and a code from the owner's code generator, checked
// against the seed inside the vault, authorizes it. Until the code arrives
// the vault is held but nothing is served. No right code within ttl, or a
// lock, discards the key. Only an open vault serves the model route.
type custody struct {
	// guard is the process's home-network address policy (DEV-2): the
	// model proxy, the texting provider and the mail servers dial through
	// it. Nil only in tests, where each dial falls back to the registries.
	guard *netguard.Policy
	// keysPath, if set, is the keys file; while it exists the state file
	// must too.
	keysPath string
	// vaultPath is the sealed vault file, for Owner Card rotation
	// (rotation.go); empty serves no rotation.
	vaultPath string
	// afterFunc arms the pending rotation's timer; nil is time.AfterFunc.
	// Only tests set it.
	afterFunc func(time.Duration, func()) func() bool
	// rot is the pending Owner Card rotation (rotation.go).
	rot rotation
	// open decrypts the vault with a passphrase (vault.OpenSealed).
	open func(passphrase string) (*vault.Vault, error)
	// build makes the egress proxy over an open vault.
	build func(*vault.Vault) (*egress.Proxy, error)
	ttl   time.Duration
	now   func() time.Time
	// notify reports unlock events for the owner (CRED-8 visibility).
	notify func(string)
	// statePath holds unlockState; written before each reply that
	// changes it.
	statePath string
	// host is this PC's TPM (trusted.go); nil without one.
	host trustedHost
	// owner is the owner's number, which the second line never texts or
	// calls (security C1 on the #142 design read).
	owner string
	// smsHTTP is the texting provider's client; nil is
	// smsapi.NewHTTPClient(). Only tests set it.
	smsHTTP *http.Client
	// mailPlain lets the mail account reach the loopback test server
	// without TLS (imapsmtp.Plain refuses any other host). Only tests set
	// it.
	mailPlain bool
	// budget is the second line's sending budget, shared by SIP MESSAGE
	// and the HTTP account (security Q2).
	budget smsapi.Budget
	// granted: some machine has a model provider granted (modelGranted),
	// for the broker's model state (OP-9 C2). Set before serving.
	granted bool
	// agent is the agent machine a stored key grants its provider to
	// (storedGrant, -agent-machine); "" grants by -grant only.
	agent string
	// flagGrants are the model providers a -grant flag grants on some
	// machine, and privateFlags those -private-ok allows private data,
	// for the model state's private (privateGrantedNow). Set before
	// serving.
	flagGrants, privateFlags map[string]bool
	// modelTransport is the proxy's upstream transport; nil outside
	// tests.
	modelTransport http.RoundTripper
	// keyCheck sends setup's key checks (setupKey); nil outside tests,
	// where each check gets the proxy's default transport over guard.
	keyCheck http.RoundTripper
	// holders are the -holder socket directories by adapter; empty keeps
	// every key in this process. keepEvery is the keepers' round, zero
	// their default; only tests set it (SIM-split-wire).
	holders   holderDirs
	keepEvery time.Duration
	// checker is the -checker socket directory: the checker then holds the
	// seed while the vault is open and checks every code (checkerwire.go).
	checker string
	// keys is the open vault as the keepers read it, nil while locked;
	// keyVer counts key stores, so a keeper hands a replaced key again.
	keys   atomic.Pointer[vault.Vault]
	keyVer atomic.Uint64
	// view hands the keyless proxy process its view of the vault (-proxy,
	// viewKeeper); nil when this process serves the model socket itself.
	// epoch moves at every unlock and lock, naming the view with the
	// vault's change count (viewVersion). keyed mirrors st.Keyed for the
	// view, which never takes mu. handFails counts the changes handView
	// could not hand, so a change made under mu can tell its own failed.
	view      *viewKeeper
	epoch     atomic.Uint64
	keyed     atomic.Bool
	handFails atomic.Uint64
	// keep are the keepers running while the vault is open. Guarded by mu.
	keep *keepers

	mu sync.Mutex
	// smsFailSince is when the texting account's polls started failing
	// at the provider, zero while they get through; smsFail is how the
	// latest failed (UX-159-1).
	smsFailSince time.Time
	smsFail      modelroute.TextsState
	// smsMissedAt is when the owner was last told texts may have been
	// missed.
	smsMissedAt time.Time
	// smsGen counts texting account setups and removals; a poll's mark
	// from an earlier one is not kept.
	smsGen      uint64
	st          unlockState
	ph          phase
	gen         int // bumped by lock, so an unlock in flight is cancelled
	v           *vault.Vault
	proxy       *egress.Proxy
	ticket      string // binds a confirm to its unlock
	expires     time.Time
	timer       *time.Timer
	lastAttempt time.Time
	// needPIN: this PC is trusted with a boot PIN and waits for it.
	needPIN bool
	// counterReset: the owner was told this PC's rollback counter is
	// gone (noteCounterReset); cleared when the PC is trusted again.
	counterReset bool
	// anchorElsewhere: the owner was told the update counter is on a chip
	// this PC lacks (noteAnchorElsewhere); cleared with counterReset.
	anchorElsewhere bool
	// bootChanged: this PC is trusted but booted a path the box never
	// approved; bootUpdated: and it runs another release than last time.
	// The fallback unlock may then keep the PC trusted (confirmKeep).
	bootChanged, bootUpdated bool
	// bootSecure: only the Secure Boot state (PCR 7) changed.
	bootSecure bool
	// deriving: an Argon2id derivation is running. With phase opening it
	// is a first unlock; with phase pending, a new passphrase that will
	// supersede the pending unlock if it opens the vault.
	deriving bool
	// proof is the hash of the ticket of the last confirmed unlock and the
	// step its code spent, redeemable once on the verify socket until
	// proofUntil, so the phone that unlocked signs in (P2-4f).
	proof      [32]byte
	proofStep  int64
	proofUntil time.Time
	// wrongPassAt is when the owner was last told of a wrong passphrase;
	// wrongPassQuiet counts those since, untold (WrongPassNoteEvery).
	wrongPassAt    time.Time
	wrongPassQuiet int
	// supersedeAt and supersedeQuiet do the same for restarted unlocks.
	supersedeAt    time.Time
	supersedeQuiet int
	// wrongCounted and wrongSilent are the wrong verifies per bucket.
	wrongCounted []time.Time
	wrongSilent  []time.Time
}

// newCustody loads the durable unlock state into c.
func newCustody(c *custody) (*custody, error) {
	if c.keysPath != "" {
		if _, err := os.Lstat(c.keysPath); err == nil {
			if _, err := os.Lstat(c.statePath); errors.Is(err, os.ErrNotExist) {
				// init writes the state with the keys; losing it would
				// reset the wrong-code cap and allow a code replay.
				return nil, fmt.Errorf("unlock state %s is missing although %s exists; refusing to start (restore it from the same backup as the keys)", c.statePath, c.keysPath)
			}
		}
	}
	st, err := loadState(c.statePath)
	if err != nil {
		return nil, err
	}
	c.st = st
	c.keyed.Store(st.Keyed)
	return c, nil
}

// status reports the phase and, while pending, when the code is due.
func (c *custody) status() (phase, time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ph, c.expires
}

// changeUnfinished reports that the held vault opened beside a passphrase
// change that never took effect, so the page asks the owner to change it
// again (vault ChangeUnfinished, P2-4g).
func (c *custody) changeUnfinished() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return (c.ph == pending || c.ph == open) && c.v != nil && c.v.ChangeUnfinished()
}

// WrongPassNoteEvery bounds how often the owner is told of wrong vault
// passphrases. They are not counted toward any lockout (nobody without the
// card can lock the owner out), but repeated ones may be someone on the
// box's Wi-Fi starving the owner's unlock, so the owner hears of them.
const WrongPassNoteEvery = 10 * time.Minute

// times words a count for the owner: "once", "twice", "3 times".
func times(n int) string {
	switch n {
	case 1:
		return "once"
	case 2:
		return "twice"
	}
	return fmt.Sprintf("%d times", n)
}

// ProofTTL is how long the proof of a confirmed unlock can sign the
// unlocking phone in (P2-4f).
const ProofTTL = time.Minute

// noteWrongPassLocked tells the owner of a wrong passphrase, at most once
// per WrongPassNoteEvery, with the count of those not told.
func (c *custody) noteWrongPassLocked(now time.Time) {
	if !c.wrongPassAt.IsZero() && now.Sub(c.wrongPassAt) < WrongPassNoteEvery {
		c.wrongPassQuiet++
		return
	}
	msg := "wrong vault passphrase tried on my Wi-Fi"
	if c.wrongPassQuiet > 0 {
		msg += fmt.Sprintf(" (%d more since the last notice)", c.wrongPassQuiet)
	}
	c.wrongPassAt, c.wrongPassQuiet = now, 0
	c.notify(msg)
}

// noteSupersedeLocked tells the owner that a pending unlock was started
// over, at most once per WrongPassNoteEvery with the count of those not
// told, so someone on the Wi-Fi holding the card cannot turn restarts into
// a stream of texts (#65 security R1).
func (c *custody) noteSupersedeLocked(now time.Time) {
	if !c.supersedeAt.IsZero() && now.Sub(c.supersedeAt) < WrongPassNoteEvery {
		c.supersedeQuiet++
		return
	}
	msg := "The unlock was started over with your card; the earlier one was cancelled."
	if c.supersedeQuiet > 0 {
		msg += " It was started over " + times(c.supersedeQuiet) + " more since the last notice."
	}
	c.supersedeAt, c.supersedeQuiet = now, 0
	c.notify(msg)
}

// unlock checks the passphrase and, if it opens the vault, returns the
// ticket its confirm must carry. A passphrase alone never opens the model
// route. One derivation runs at a time: the phase stays opening until it
// returns, even if lock cancels it meanwhile.
func (c *custody) unlock(passphrase string) (string, error) {
	c.mu.Lock()
	// A pending unlock can be superseded by a new correct passphrase, so a
	// phone that lost its ticket (a closed page, a local UI restart) does
	// not wait out the expiry. The pending unlock stays answerable while
	// the new passphrase is checked; this is atomic here, so it cannot
	// race a confirm (#50 potency PU1).
	if c.ph == open || c.ph == opening || c.deriving {
		c.mu.Unlock()
		return "", errBusy
	}
	now := c.now()
	if until, out := c.lockedOut(now); out {
		c.mu.Unlock()
		return "", errLockedOut(until)
	}
	if !c.lastAttempt.IsZero() && now.Sub(c.lastAttempt) < MinAttemptGap {
		c.mu.Unlock()
		return "", errTooSoon
	}
	c.lastAttempt = now
	c.deriving = true
	if c.ph == locked {
		c.ph = opening
	}
	gen := c.gen
	c.mu.Unlock()

	v, err := c.open(passphrase)
	if err == nil && c.host != nil {
		// V6: before the seed in it is trusted for the code check.
		err = c.host.bind(v)
		switch {
		case err == nil:
		case errors.Is(err, vault.ErrCounterMissing):
			// Nothing here can tell whether the file is current; the
			// owner unlocks in person (passphrase and code), warned.
			err = nil
			c.noteCounterReset()
		default:
			v.Close()
			v = nil
			if !errors.Is(err, vault.ErrRolledBack) {
				log.Printf("rollback check on unlock: %v", err)
				c.notify(noteTPMSilent)
			}
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	c.deriving = false
	if c.ph == opening {
		c.ph = locked
	}
	if c.gen != gen || c.ph == open {
		// Locked meanwhile, or the pending unlock was confirmed.
		if v != nil {
			v.Close()
		}
		if c.gen != gen {
			return "", errUnlockCancelled
		}
		return "", errBusy
	}
	if err != nil {
		if errors.Is(err, vault.ErrNoSlotOpens) {
			c.noteWrongPassLocked(now)
			if errors.Is(err, vault.ErrChangeInterrupted) {
				return "", errChangeInterrupted
			}
			return "", errWrongPassphrase
		}
		if errors.Is(err, vault.ErrRolledBack) {
			c.notify(noteRolledBack)
			return "", errRolledBack
		}
		return "", errInternal
	}
	if until, out := c.lockedOut(c.now()); out {
		// Wrong codes on the pending unlock reached the cap during the
		// derivation (#65 L3 follow-up 2).
		v.Close()
		return "", errLockedOut(until)
	}
	if !hasKind(v, SeedName, vault.KindTOTPSeed) {
		v.Close()
		return "", errNoCodeGenerator
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		v.Close()
		return "", errInternal
	}
	superseded := c.ph == pending
	if superseded {
		c.timer.Stop()
		c.v.Close()
		c.noteSupersedeLocked(now)
	}
	c.ph, c.v, c.ticket = pending, v, hex.EncodeToString(b)
	c.expires = now.Add(c.ttl)
	c.timer = time.AfterFunc(c.ttl, c.expire)
	if c.wrongPassQuiet > 0 {
		// A burst that stopped still reports its total.
		c.notify(fmt.Sprintf("%d more wrong vault passphrases were tried on my Wi-Fi since the last notice", c.wrongPassQuiet))
		c.wrongPassQuiet = 0
	}
	if !superseded {
		c.notify("vault passphrase accepted; waiting for a code-generator code")
	}
	return c.ticket, nil
}

// confirm checks a code-generator code against the seed inside the vault.
// A wrong code counts toward the durable cap and leaves the unlock pending
// until its expiry, unless the cap is reached; then the key is discarded.
func (c *custody) confirm(ticket, code string) error {
	_, err := c.confirmKeep(ticket, code, false)
	return err
}

// confirmKeep is confirm with "Keep this PC trusted": when this trusted PC
// booted a path the box never approved, keep approves the running path
// with the same proof (passphrase, code, local page; CRED-9 tier 4), so
// the next restart is unattended again. It reports whether it did.
func (c *custody) confirmKeep(ticket, code string, keep bool) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ph != pending || subtle.ConstantTimeCompare([]byte(ticket), []byte(c.ticket)) != 1 {
		return false, errNotPending
	}
	now := c.now()
	if !now.Before(c.expires) {
		c.discard()
		c.notify("vault unlock expired without a code; key discarded")
		return false, errExpired
	}
	if err := c.checkCode(code, now); err != nil {
		var ue *unlockErr
		switch {
		case !errors.As(err, &ue) || ue == errInternal:
			c.discard()
			return false, errInternal
		case ue.status == http.StatusTooManyRequests:
			c.discard()
			c.notify("too many wrong codes for a vault unlock; key discarded")
		case strings.HasPrefix(ue.msg, "wrong code"):
			c.notify("wrong code for a vault unlock")
		}
		return false, err
	}
	keep = keep && c.bootChanged && c.host != nil
	c.proof, c.proofStep, c.proofUntil = sha256.Sum256([]byte(ticket)), c.st.LastStep, now.Add(ProofTTL)
	if err := c.serve(c.v); err != nil {
		c.discard()
		return false, err
	}
	if c.supersedeQuiet > 0 {
		// Restarts that stopped still report their total.
		c.notify("The unlock was started over " + times(c.supersedeQuiet) + " more before it was unlocked.")
		c.supersedeQuiet = 0
	}
	c.notify("vault unlocked")
	c.noteChangeUnfinishedLocked()
	if !keep {
		return false, nil
	}
	if err := c.host.approve(c.v); err != nil {
		// The error goes to the log only; the owner's text has a fixed
		// reason (CH-12).
		log.Printf("keep this PC trusted: %v", err)
		if r := bootRefusal(err); r != nil {
			c.notify(r.Error())
		} else {
			c.notify(noteKeepTrustedFailed)
		}
		return false, nil
	}
	c.notify("this PC stays trusted on the boot path it started with now")
	return true, nil
}

// checkCode checks a code-generator code against the seed in the open or
// pending vault (CH-4, O6): each 30 s step once, wrong codes counted
// toward the durable cap (CH-18). With -checker the checker matches it,
// after its own last step and this one. Caller holds mu and has c.v.
func (c *custody) checkCode(code string, now time.Time) error {
	if until, out := c.lockedOut(now); out {
		return errLockedOut(until)
	}
	sec, ok := c.v.Secret(SeedName)
	if !ok {
		return errNoCodeGenerator
	}
	seed := []byte(sec.Reveal())
	var step int64
	if c.checker != "" {
		var err error
		if step, ok, err = c.matchOnChecker(seed, code); err != nil {
			clear(seed)
			if pe := (*checker.PausedError)(nil); errors.As(err, &pe) {
				return errLockedOut(pe.Until)
			}
			log.Printf("checker: %v", err)
			return errInternal
		}
	} else {
		step, ok = owner.MatchTOTP(seed, code, now, c.st.LastStep)
	}
	var skew int64
	near := false
	if !ok {
		skew, near = c.nearMatch(seed, code, now)
	}
	clear(seed)
	if ok {
		next := c.st
		next.LastStep = step
		if err := c.persist(next); err != nil {
			return errInternal
		}
		return nil
	}
	if near {
		return errClockSkew(skew)
	}
	next := c.st
	next.Wrong = append(c.recent(now), now.Unix())
	if err := c.persist(next); err != nil {
		return errInternal
	}
	if until, out := c.lockedOut(now); out {
		return errLockedOut(until)
	}
	return errWrongCode(MaxWrongCodes - len(c.st.Wrong))
}

// serve opens the model route over v. Caller holds mu.
func (c *custody) serve(v *vault.Vault) error {
	p, err := c.build(v)
	if err != nil {
		return errInternal
	}
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	v.OnWarn(c.notify)
	c.applyPins(v)
	c.syncMarksLocked(v)
	c.syncKeyedLocked(v)
	c.startKeepersLocked(v)
	c.ph, c.v, c.proxy, c.expires, c.ticket, c.needPIN = open, v, p, time.Time{}, "", false
	c.bootChanged, c.bootUpdated, c.bootSecure = false, false, false
	return nil
}

// noteChangeUnfinishedLocked sends noteChangeUnfinished after the unlock
// notice when the open vault reports a passphrase change that never took
// effect: a trusted PC's unlock never reaches the local page (P2-4h,
// UX-104-1). Caller holds mu.
func (c *custody) noteChangeUnfinishedLocked() {
	if c.v != nil && c.v.ChangeUnfinished() {
		c.notify(noteChangeUnfinished)
	}
}

// nearMatch finds a code for a step just outside the accepted window, which
// means the box clock and the phone disagree. It returns the difference in
// seconds (positive: the phone is ahead). Caller holds mu.
func (c *custody) nearMatch(seed []byte, code string, now time.Time) (int64, bool) {
	cur := now.Unix() / 30
	for _, s := range []int64{cur + 1, cur + 2, cur - 2, cur - 3} {
		if s <= c.st.LastStep {
			continue
		}
		// With after = s-1 only step s itself can match.
		if _, ok := owner.MatchTOTP(seed, code, time.Unix(s*30, 0), s-1); ok {
			return (s - cur) * 30, true
		}
	}
	return 0, false
}

// persist writes next to the state file, fsynced, and makes it current
// only once it is on disk. Caller holds mu.
func (c *custody) persist(next unlockState) error {
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := durable.WriteFile(c.statePath, raw, 0o600); err != nil {
		return err
	}
	c.st = next
	c.keyed.Store(next.Keyed)
	return nil
}

// verify checks a code-generator code for the broker's owner channel (CH-4,
// K7), so the seed never leaves this process. It accepts the current step
// or the one before, after both the broker's last step and the durable
// last step the unlock also uses, and spends a step that matches: the step
// is on disk before the answer, so a restart cannot reset it. Only an open
// vault verifies. counted picks the bucket a wrong code is charged to.
func (c *custody) verify(code string, after int64, counted bool) (int64, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ph != open {
		return 0, false, errLocked
	}
	now := c.now()
	bucket, limit := &c.wrongSilent, MaxWrongSilent
	if counted {
		bucket, limit = &c.wrongCounted, MaxWrongCounted
	}
	*bucket = since(*bucket, now.Add(-VerifyWindow))
	if len(*bucket) >= limit {
		return 0, false, &pausedError{until: (*bucket)[0].Add(VerifyWindow)}
	}
	if t, isProof := strings.CutPrefix(code, owner.UnlockProofPrefix); isProof {
		sum := sha256.Sum256([]byte(t))
		if now.Before(c.proofUntil) && c.proofStep > after && subtle.ConstantTimeCompare(sum[:], c.proof[:]) == 1 {
			c.proof, c.proofUntil = [32]byte{}, time.Time{} // once
			return c.proofStep, true, nil
		}
		*bucket = append(*bucket, now)
		return 0, false, nil
	}
	if c.checker != "" {
		return 0, false, errOnChecker
	}
	seed, ok := c.v.Secret(SeedName)
	if !ok {
		return 0, false, errInternal
	}
	step, ok := owner.MatchTOTP([]byte(seed.Reveal()), code, now, max(after, c.st.LastStep))
	if !ok {
		*bucket = append(*bucket, now)
		return 0, false, nil
	}
	next := c.st
	next.LastStep = step
	if err := c.persist(next); err != nil {
		return 0, false, errInternal
	}
	return step, true, nil
}

// RecallKeyName is the vault entry holding the recall index's identity key
// (recall K5): source IDs are keyed hashes under it, so a copy of the index
// without the vault does not reveal low-entropy refs. It is created on first
// use and travels with the vault's backup, so IDs survive a restore.
const RecallKeyName = "broker-recall-identity"

// KindBrokerKey marks keys the vault keeps for agentosd.
const KindBrokerKey = "broker_key"

// recallKey returns the recall identity key while the vault is open,
// creating it on first use. agentosd holds the index in plaintext memory,
// so handing it this key adds nothing it could not already read.
func (c *custody) recallKey() ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ph != open {
		return nil, errLocked
	}
	if hasOtherKind(c.v, RecallKeyName, KindBrokerKey) {
		return nil, errInternal
	}
	if sec, ok := c.v.Secret(RecallKeyName); ok {
		return []byte(sec.Reveal()), nil
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, errInternal
	}
	if err := c.v.Put(RecallKeyName, KindBrokerKey, key); err != nil {
		return nil, errInternal
	}
	return key, nil
}

// UpdateAnchorName is the vault entry recording the TPM counter that
// anchors the update store's outside-attestor record (SR3-6f-2b): once it
// exists, a counter this PC cannot find is "anchor missing", never 0.
const UpdateAnchorName = "update-policy-anchor"

// KindUpdateAnchor marks that entry.
const KindUpdateAnchor = "update_anchor"

// updateAnchorID names the first update counter on every PC. Once
// defined it stays, so a PC that ever had one never looks fresh. Only the
// vault process picks counter ids; agentosd cannot.
var updateAnchorID = func() []byte { h := sha256.Sum256([]byte("agentos update policy")); return h[:] }()

// updateAnchorRecord is the entry's value. A new counter starts at the
// TPM's highest count so far, so the store sees the count less Base.
type updateAnchorRecord struct {
	Host string `json:"host"`
	// ID is the counter's id when it is not updateAnchorID: a re-anchor
	// beside a counter whose auth no vault holds (reanchorUpdate).
	ID   []byte `json:"id,omitempty"`
	Ref  []byte `json:"ref"`
	Auth []byte `json:"auth"`
	Base uint64 `json:"base"`
}

func (r updateAnchorRecord) counterID() []byte {
	if len(r.ID) > 0 {
		return r.ID
	}
	return updateAnchorID
}

// errUpdateAnchorMissing: the counter was defined on this PC and is gone
// (the TPM cleared, or the vault moved to another PC). The store fails
// closed on it until the owner trusts this PC again.
var errUpdateAnchorMissing = uerr(http.StatusConflict, "this PC's update counter is gone; unlock with your card to trust this PC again")

// errUpdateAnchorElsewhere: the vault records an update counter and this
// PC has no TPM (the vault moved here, or the TPM was not found at start).
// The store fails closed on it; "no anchor" is only for a vault that never
// had one.
var errUpdateAnchorElsewhere = uerr(http.StatusConflict, "my update check is kept in a security chip this PC doesn't have")

// updateAnchorRead returns the update counter, defining it at the first
// read on a PC with a TPM. anchored is false only on a PC with no TPM.
func (c *custody) updateAnchorRead() (anchored bool, n uint64, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.updateAnchorLocked(false)
}

// updateAnchorRaise raises the update counter to 1; it never lowers it.
func (c *custody) updateAnchorRaise() (anchored bool, n uint64, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.updateAnchorLocked(true)
}

// updateAnchorLocked reads (and with raise, raises) the update counter.
// Caller holds mu.
func (c *custody) updateAnchorLocked(raise bool) (bool, uint64, error) {
	if c.ph != open {
		return false, 0, errLocked
	}
	if hasOtherKind(c.v, UpdateAnchorName, KindUpdateAnchor) {
		return false, 0, errInternal
	}
	sec, ok := c.v.Secret(UpdateAnchorName)
	if c.host == nil {
		if ok {
			if !c.anchorElsewhere {
				c.anchorElsewhere = true
				c.notify(noteAnchorElsewhere)
			}
			return false, 0, errUpdateAnchorElsewhere
		}
		return false, 0, nil
	}
	pc, err := c.host.updateCounter()
	if err != nil {
		return false, 0, errInternal
	}
	if !ok {
		_, found, err := pc.Find(updateAnchorID)
		if err != nil {
			return false, 0, errInternal
		}
		if found {
			// A counter no vault record holds the auth of: a crash
			// between Define and the vault's Put, or a vault restored
			// onto this PC. Its count is unknown, so it is missing
			// until the owner trusts this PC again.
			c.noteCounterResetLocked()
			return false, 0, errUpdateAnchorMissing
		}
		rec, err := defineUpdateAnchor(c.v, pc, updateAnchorID)
		if err != nil {
			return false, 0, err
		}
		if raise {
			if err := pc.Increment(rec.Ref, rec.Auth); err != nil {
				return false, 0, errInternal
			}
			return true, 1, nil
		}
		return true, 0, nil
	}
	var rec updateAnchorRecord
	if err := json.Unmarshal([]byte(sec.Reveal()), &rec); err != nil {
		return false, 0, errInternal
	}
	if rec.Host != pc.Host() {
		c.noteCounterResetLocked()
		return false, 0, errUpdateAnchorMissing
	}
	_, found, err := pc.Find(rec.counterID())
	if err != nil {
		return false, 0, errInternal
	}
	if !found {
		c.noteCounterResetLocked()
		return false, 0, errUpdateAnchorMissing
	}
	n, err := pc.Read(rec.Ref, rec.Auth)
	if counterReplaced(err) {
		c.noteCounterResetLocked()
		return false, 0, errUpdateAnchorMissing
	}
	if err != nil {
		return false, 0, errInternal
	}
	if n < rec.Base {
		c.noteCounterResetLocked()
		return false, 0, errUpdateAnchorMissing
	}
	if raise && n == rec.Base {
		if err := pc.Increment(rec.Ref, rec.Auth); err != nil {
			return false, 0, errInternal
		}
		n++
	}
	return true, n - rec.Base, nil
}

// counterReplaced reports a read error showing the recorded counter is no
// longer the one at its ref: an index there under another auth, or none
// at that handle while Find sees ours elsewhere. Other errors (a busy or
// silent TPM) stay internal.
func counterReplaced(err error) bool {
	return errors.Is(err, tpm2.TPMRCAuthFail) || errors.Is(err, tpm2.TPMRCBadAuth) || errors.Is(err, tpm2.TPMRCHandle)
}

// defineUpdateAnchor makes update counter id on this PC and records it in
// v, at count 0.
func defineUpdateAnchor(v *vault.Vault, pc vault.Counter, id []byte) (updateAnchorRecord, error) {
	rec, err := newUpdateAnchor(pc, id)
	if err != nil {
		return updateAnchorRecord{}, err
	}
	return rec, recordUpdateAnchor(v, rec)
}

// newUpdateAnchor makes update counter id on this PC, with its count now
// as the base, without recording it.
func newUpdateAnchor(pc vault.Counter, id []byte) (updateAnchorRecord, error) {
	// 16 random bytes as hex: no zero byte, which go-tpm would cut the
	// auth value at (tpmseal T7), as the vault's own counter does.
	a := make([]byte, 16)
	if _, err := rand.Read(a); err != nil {
		return updateAnchorRecord{}, errInternal
	}
	auth := []byte(hex.EncodeToString(a))
	ref, err := pc.Define(id, auth)
	if err != nil {
		return updateAnchorRecord{}, errInternal
	}
	base, err := pc.Read(ref, auth)
	if err != nil {
		return updateAnchorRecord{}, errInternal
	}
	rec := updateAnchorRecord{Host: pc.Host(), Ref: ref, Auth: auth, Base: base}
	if !bytes.Equal(id, updateAnchorID) {
		rec.ID = id
	}
	return rec, nil
}

// recordUpdateAnchor keeps rec in v.
func recordUpdateAnchor(v *vault.Vault, rec updateAnchorRecord) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return errInternal
	}
	if err := v.Put(UpdateAnchorName, KindUpdateAnchor, b); err != nil {
		if errors.Is(err, vault.ErrRolledBack) {
			return errRolledBack
		}
		return errInternal
	}
	return nil
}

// reanchorUpdate gives this PC a new update counter, raised to 1, when the
// vault recorded one this PC no longer has, or this PC has one no vault
// record holds the auth of (a crash before the record, or a restored
// vault). Nothing then shows whether an outside attestor was listed, so
// the interim rule ends there; it only narrows (SR3-6f-2b). A fresh PC,
// or a healthy counter, is left as it is.
func (c *custody) reanchorUpdate(v *vault.Vault) error {
	pc, err := c.host.updateCounter()
	if err != nil {
		return err
	}
	_, first, err := pc.Find(updateAnchorID)
	if err != nil {
		return err
	}
	sec, ok := v.Secret(UpdateAnchorName)
	if !ok && !first {
		return nil
	}
	if ok {
		var rec updateAnchorRecord
		if err := json.Unmarshal([]byte(sec.Reveal()), &rec); err != nil {
			return err
		}
		if rec.Host == pc.Host() {
			_, found, err := pc.Find(rec.counterID())
			if err != nil {
				return err
			}
			if found {
				if n, err := pc.Read(rec.Ref, rec.Auth); err == nil && n >= rec.Base {
					return nil
				}
			}
		}
	}
	// Define would hand back the first counter without its auth, so a
	// PC that still has it gets a new counter id beside it.
	id := updateAnchorID
	if first {
		nonce := make([]byte, 16)
		if _, err := rand.Read(nonce); err != nil {
			return err
		}
		h := sha256.Sum256(append([]byte("agentos update policy "), nonce...))
		id = h[:]
	}
	// Raise before recording: a crash between the two leaves the vault
	// as it was, still "anchor missing", never a record of a counter at its
	// base, which would read 0 (SR3-6f-2b).
	rec, err := newUpdateAnchor(pc, id)
	if err != nil {
		return err
	}
	if err := pc.Increment(rec.Ref, rec.Auth); err != nil {
		return err
	}
	if reanchorCrash != nil {
		if err := reanchorCrash(); err != nil {
			return err
		}
	}
	return recordUpdateAnchor(v, rec)
}

// reanchorCrash, set only by tests, stops reanchorUpdate between its two
// writes, as a crash there would.
var reanchorCrash func() error

// since keeps the times after cut, in place.
func since(ts []time.Time, cut time.Time) []time.Time {
	kept := ts[:0]
	for _, t := range ts {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	return kept
}

// recent returns the wrong codes inside WrongWindow. Caller holds mu.
func (c *custody) recent(now time.Time) []int64 {
	cut := now.Add(-WrongWindow).Unix()
	var out []int64
	for _, t := range c.st.Wrong {
		if t > cut {
			out = append(out, t)
		}
	}
	return out
}

// lockedOut reports whether the cap is reached, and until when. Caller
// holds mu.
func (c *custody) lockedOut(now time.Time) (time.Time, bool) {
	r := c.recent(now)
	if len(r) < MaxWrongCodes {
		return time.Time{}, false
	}
	oldest := r[len(r)-MaxWrongCodes]
	return time.Unix(oldest, 0).Add(WrongWindow), true
}

// lock discards the key and cancels an unlock in flight. A derivation
// still running keeps the phase at opening until it returns.
func (c *custody) lock() {
	// The pending card rotation holds the typed passphrase and the open
	// vault: it goes first (lock order rotation.mu, then mu).
	c.rot.mu.Lock()
	defer c.rot.mu.Unlock()
	c.rot.drop()
	c.rot.box = nil
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	if c.ph != opening {
		c.discard()
	}
}

// expire discards a pending unlock whose code did not arrive in time.
func (c *custody) expire() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ph == pending && !c.now().Before(c.expires) {
		c.discard()
		c.notify("vault unlock expired without a code; key discarded")
	}
}

// discard closes the vault and returns to locked. Caller holds mu.
func (c *custody) discard() {
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	c.clearPins()
	c.stopKeepersLocked()
	c.handView()
	if c.v != nil {
		c.v.Close()
	}
	c.v, c.proxy, c.ph, c.expires, c.ticket = nil, nil, locked, time.Time{}, ""
	// The sign-in proof is for this unlock only (#65 security R2).
	c.proof, c.proofUntil = [32]byte{}, time.Time{}
}

// model returns the proxy while the vault is open, else nil.
func (c *custody) model() *egress.Proxy {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.proxy
}

// put stores a provider API key while the vault is open. Only a built-in
// adapter's credential name is writable, and never over an entry of
// another kind, so the seed and the recovery entries (backup key, restore
// state, Owner Card) cannot be replaced from the local UI.
func (c *custody) put(name string, value []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ph != open {
		return errLocked
	}
	return c.putKeyLocked(name, value)
}

// putKeyLocked is put's store, shared with setup's (setupKey). Caller
// holds mu with the vault open.
func (c *custody) putKeyLocked(name string, value []byte) error {
	if !adapterCredential(name) || hasOtherKind(c.v, name, vault.KindAPIKey) {
		return errBadCredential
	}
	if err := c.v.Put(name, vault.KindAPIKey, value); err != nil {
		if errors.Is(err, vault.ErrRolledBack) {
			c.notify(noteRolledBack)
			return errRolledBack
		}
		return errBadCredential
	}
	c.keyVer.Add(1)
	c.syncKeyedLocked(c.v)
	return nil
}

func adapterCredential(name string) bool {
	for _, a := range adapters() {
		if name != "" && a.Credential == name {
			return true
		}
	}
	return false
}

// hasOtherKind reports whether name exists with a kind other than kind.
func hasOtherKind(v *vault.Vault, name, kind string) bool {
	for _, e := range v.List() {
		if e.Name == name {
			return e.Kind != kind
		}
	}
	return false
}

func hasKind(v *vault.Vault, name, kind string) bool {
	for _, e := range v.List() {
		if e.Name == name {
			return e.Kind == kind
		}
	}
	return false
}

// apiKeysOnly is the vault as the proxy sees it: only provider API keys are
// injectable, so no adapter declaration can send the code-generator seed or
// any other kind upstream. The redactor still covers every value (CRED-7).
type apiKeysOnly struct{ v *vault.Vault }

func (a apiKeysOnly) Secret(name string) (vault.Secret, bool) {
	if !hasKind(a.v, name, vault.KindAPIKey) {
		return vault.Secret{}, false
	}
	return a.v.Secret(name)
}

func (a apiKeysOnly) Redactor() (*vault.Redactor, error) { return a.v.Redactor() }

// bootTrusted tries this PC's trusted-host slot once at start, so a
// trusted PC restarts unattended (CRED-8). Anything else leaves the vault
// locked for the unknown-host flow, and the owner is told why.
func (c *custody) bootTrusted() {
	if c.host == nil {
		c.notify("no TPM on this PC: unknown host; unlock with the vault passphrase and a code")
		return
	}
	c.mu.Lock()
	if c.ph != locked {
		c.mu.Unlock()
		return
	}
	c.ph = opening
	gen := c.gen
	c.mu.Unlock()

	v, err := c.host.open("")

	c.mu.Lock()
	defer c.mu.Unlock()
	c.ph = locked
	if c.gen != gen {
		if v != nil {
			v.Close()
		}
		return
	}
	switch {
	case err == nil:
		if err := c.serve(v); err != nil {
			v.Close()
			c.notify("vault opened on this trusted host but the model route failed to start")
			return
		}
		c.notify("vault unlocked on this trusted host")
		c.noteChangeUnfinishedLocked()
	case errors.Is(err, tpmseal.ErrNeedPIN):
		c.needPIN = true
		c.notify("This PC starts with a boot PIN: enter the PIN on my Wi-Fi page.")
	case errors.Is(err, vault.ErrRolledBack):
		c.notify(noteRolledBack)
	case errors.Is(err, vault.ErrCounterMissing):
		c.noteCounterResetLocked()
	case errors.Is(err, errRollbackCheck):
		log.Printf("trusted-host unlock: %v", err)
		c.notify(noteTPMSilent)
	case errors.Is(err, vault.ErrNoSlotOpens):
		c.notify("unknown host: unlock with the vault passphrase and a code")
	case errors.Is(err, tpmseal.ErrNoPolicy), errors.Is(err, tpmseal.ErrPolicy):
		// HW-5a: on a trusted PC this is either an update the box did
		// not approve or a tampered drive; the owner decides.
		c.markBootChanged()
	default:
		log.Printf("trusted-host unlock: %v", err)
		c.notify("This PC couldn't unlock me by itself. Unlock with your passphrase and a code.")
	}
}

// noteCounterReset tells the owner, once, that this PC's rollback counter
// is gone. noteCounterResetLocked is the same with mu held.
func (c *custody) noteCounterReset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.noteCounterResetLocked()
}

func (c *custody) noteCounterResetLocked() {
	if !c.counterReset {
		c.counterReset = true
		c.notify(noteCounterReset)
	}
}

// markBootChanged notes that this trusted PC booted a path the box never
// approved, and tells the owner which case it most likely is. The release
// comparison reads the drive, which an attacker could edit, so it only
// picks the wording; both cases need the same full unlock. Caller holds mu.
func (c *custody) markBootChanged() {
	c.bootChanged, c.bootUpdated = true, c.host.updated()
	c.bootSecure = c.host.secureBootChanged()
	if c.bootSecure {
		c.notify("Secure Boot settings on this PC changed. If you updated firmware, unlock with your card to keep this PC trusted.")
		return
	}
	if c.bootUpdated {
		c.notify("Box updated. Unlock once with your passphrase and a code; this PC stays trusted after that.")
		return
	}
	c.notify("This PC started me in a way it hasn't before. If you didn't change anything, the drive may have been tampered with. Unlock only if you're sure.")
}

// bootChange reports, while the vault is not open, whether this trusted
// PC booted an unapproved path, whether that looks like an update, and
// whether only its Secure Boot state changed.
func (c *custody) bootChange() (changed, updated, secureBoot bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ph == open {
		return false, false, false
	}
	return c.bootChanged, c.bootUpdated, c.bootSecure
}

// pinWanted reports whether this trusted PC waits for its boot PIN.
func (c *custody) pinWanted() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.needPIN && c.ph == locked
}

// unlockPIN opens the vault through this PC's slot with the boot PIN. The
// TPM counts wrong PINs toward its own lockout; tries are also spaced like
// passphrase tries.
func (c *custody) unlockPIN(pin string) error {
	c.mu.Lock()
	if c.ph != locked {
		c.mu.Unlock()
		return errBusy
	}
	if c.host == nil {
		c.mu.Unlock()
		return errNoTPM
	}
	now := c.now()
	if !c.lastAttempt.IsZero() && now.Sub(c.lastAttempt) < MinAttemptGap {
		c.mu.Unlock()
		return errTooSoon
	}
	c.lastAttempt = now
	c.ph = opening
	gen := c.gen
	c.mu.Unlock()

	v, err := c.host.open(pin)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.ph = locked
	if c.gen != gen {
		if v != nil {
			v.Close()
		}
		return errUnlockCancelled
	}
	switch {
	case err == nil:
	case errors.Is(err, tpmseal.ErrPIN), errors.Is(err, tpmseal.ErrNeedPIN):
		c.notify("wrong boot PIN on this trusted host")
		return errWrongPIN
	case errors.Is(err, tpmseal.ErrLockout):
		c.notify("this PC's TPM locked out after wrong boot PINs")
		return errPINLockout
	case errors.Is(err, vault.ErrNoSlotOpens):
		return errNotTrusted
	case errors.Is(err, tpmseal.ErrNoPolicy), errors.Is(err, tpmseal.ErrPolicy):
		c.markBootChanged()
		return errBootChanged
	case errors.Is(err, vault.ErrRolledBack):
		c.notify(noteRolledBack)
		return errRolledBack
	case errors.Is(err, vault.ErrCounterMissing):
		c.noteCounterResetLocked()
		return errNotTrusted
	case errors.Is(err, errRollbackCheck):
		log.Printf("trusted-host unlock: %v", err)
		c.notify(noteTPMSilent)
		return errInternal
	default:
		return errInternal
	}
	if err := c.serve(v); err != nil {
		v.Close()
		return err
	}
	c.notify("vault unlocked on this trusted host with its boot PIN")
	c.noteChangeUnfinishedLocked()
	return nil
}

// tier4 checks the approval for a trusted-host change (CRED-9, CH-3: an
// approval code plus local confirmation, which is this request arriving
// on the local UI's socket) and returns the open vault.
func (c *custody) tier4(code string) (*vault.Vault, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ph != open {
		return nil, errLocked
	}
	if c.host == nil {
		return nil, errNoTPM
	}
	if err := c.approvedLocked(code, "a trusted-host change"); err != nil {
		return nil, err
	}
	return c.v, nil
}

// approvedLocked checks a tier-4 approval code (used once; a wrong one
// counts toward the cap) and tells the owner of a wrong code for what.
// The caller holds c.mu and has checked the vault is open.
func (c *custody) approvedLocked(code, what string) error {
	if err := c.checkCode(code, c.now()); err != nil {
		if strings.HasPrefix(err.Error(), "wrong code") {
			c.notify("wrong code for " + what)
		}
		return err
	}
	return nil
}

// MinPINLen is the shortest boot PIN, in characters (arbitrator, #42).
const MinPINLen = 6

// trust makes this PC a trusted host (CRED-9): its TPM slot opens the
// vault on this boot path from now on, with the boot PIN if pin is set.
func (c *custody) trust(code, pin string) (string, error) {
	if n := utf8.RuneCountInString(pin); pin != "" && (n < MinPINLen || n > 64) {
		return "", errBadPIN
	}
	v, err := c.tier4(code)
	if err != nil {
		return "", err
	}
	return c.trustThis(v, pin)
}

// trustThis seals a slot for this PC on the open vault v, with the boot
// PIN if pin is set, once trust or setupHost has approved it.
func (c *custody) trustThis(v *vault.Vault, pin string) (string, error) {
	// The counter first: a PC is never trusted without it (V6). A PC
	// whose counter went (ErrCounterMissing) gets a new one here.
	if err := c.host.anchor(v); err != nil {
		if errors.Is(err, vault.ErrRolledBack) {
			return "", errRolledBack
		}
		return "", errHostNotSaved
	}
	if err := c.reanchorUpdate(v); err != nil {
		return "", errHostNotSaved
	}
	c.mu.Lock()
	c.counterReset, c.anchorElsewhere = false, false
	c.mu.Unlock()
	name, err := c.host.enroll(v, pin)
	if errors.Is(err, tpmseal.ErrLockoutOwned) {
		return "", errLockoutOwned
	}
	if errors.Is(err, vault.ErrSlotDecided) {
		// The PC is trusted all the same, so the owner hears of it (CRED-9).
		if pin != "" {
			c.notify("this PC is now a trusted host, with a boot PIN (saving not finished)")
			return "", errHostSlotDecidedPIN
		}
		c.notify("this PC is now a trusted host (saving not finished)")
		return "", errHostSlotDecided
	}
	if errors.Is(err, durable.ErrDirSync) {
		return "", errHostNotDurable
	}
	if r := bootRefusal(err); r != nil {
		log.Printf("trust this PC: %v", err)
		return "", r
	}
	if err != nil {
		return "", errHostNotSaved
	}
	if pin != "" {
		c.notify("this PC is now a trusted host, with a boot PIN: " + name)
	} else {
		c.notify("this PC is now a trusted host: " + name)
	}
	return name, nil
}

// setupHost saves setup's host step (§8.1): trusted makes this PC a
// trusted host, as trust does but with no code; !trusted ("this is not my
// PC") removes the slot an earlier answer saved for it. The code is not
// needed only in setup's window, after the owner confirmed the code
// generator on the box's own Wi-Fi page and before finish seals
// enrollment: that confirmation and this request arriving on the local
// UI's socket are CH-3's approval code plus local confirmation. Outside
// the window it is refused, and trust needs a code (CRED-9).
func (c *custody) setupHost(trusted bool) (string, error) {
	c.mu.Lock()
	if c.ph != open {
		c.mu.Unlock()
		return "", errLocked
	}
	if err := c.closedLocked(); err != nil {
		c.mu.Unlock()
		return "", err
	}
	if _, ok := c.v.Secret(PendingSeedName); ok || !hasKind(c.v, ConfirmedName, KindConfirmed) {
		c.mu.Unlock()
		return "", errNotConfirmed
	}
	v := c.v
	c.mu.Unlock()
	if trusted {
		if c.host == nil {
			return "", errNoTPM
		}
		return c.trustThis(v, "")
	}
	if c.host == nil {
		return "", nil
	}
	// Fail closed: a TPM that cannot name this PC leaves "not mine"
	// unsaved while any TPM slot remains, since that slot may be this PC's.
	me, err := c.host.self()
	if err != nil {
		if hosts, lerr := c.host.list(); lerr != nil || len(hosts) > 0 {
			return "", errInternal
		}
		return "", nil
	}
	n, err := c.host.remove(v, me)
	if errors.Is(err, vault.ErrSlotDecided) {
		c.notify("a trusted host was removed (saving not finished)")
		return "", errHostRemovedDecided
	}
	if err != nil {
		return "", errInternal
	}
	if n > 0 {
		c.notify("a trusted host was removed")
	}
	return "", nil
}

// untrust removes the trusted host with the given id (CRED-9).
func (c *custody) untrust(code, id string) (int, error) {
	v, err := c.tier4(code)
	if err != nil {
		return 0, err
	}
	n, err := c.host.remove(v, id)
	if errors.Is(err, vault.ErrSlotDecided) {
		// The removal took effect; only saving it is unfinished (#1741).
		c.notify("a trusted host was removed (saving not finished)")
		return n, errHostRemovedDecided
	}
	if err != nil {
		return 0, errNoSuchHost
	}
	if n == 0 {
		return 0, errNoSuchHost
	}
	c.notify("a trusted host was removed")
	return n, nil
}

// reencrypt moves the open vault to a fresh data key (vault.Reencrypt,
// recovery R10a) and, on a PC with a TPM, to a new policy key with a fresh
// slot for this PC (with pin if it has one) and for every other trusted PC
// that can be sealed while away (trustedHost.reencrypt). owner must prove
// every passphrase and recovery slot. PCs that could not be resealed are
// counted, and the owner is told to trust them again (CRED-9). The caller
// has already checked the tier-4 approval the rotation needs; P2-8's
// lost-card and removed-host commits call this (arbitrator ruling on #45).
func (c *custody) reencrypt(pin string, owner ...vault.Factor) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ph != open {
		return 0, errLocked
	}
	var n int
	var err error
	if c.host != nil {
		n, err = c.host.reencrypt(c.v, pin, owner)
	} else {
		n, err = c.v.Reencrypt(owner...)
	}
	switch {
	case err == nil:
	case errors.Is(err, vault.ErrRolledBack):
		c.notify(noteRolledBack)
		return 0, errRolledBack
	case errors.Is(err, errWrongPINReencrypt):
		return 0, errWrongPIN
	default:
		return n, err
	}
	if n > 0 {
		c.notify(fmt.Sprintf("the vault has a new key; %d other trusted PC(s) must be trusted again", n))
	}
	return n, nil
}

// hosts lists the trusted PCs. It needs no approval: names and flags only.
func (c *custody) hosts() ([]hostInfo, error) {
	if c.host == nil {
		return []hostInfo{}, nil
	}
	h, err := c.host.list()
	if err != nil {
		return nil, errInternal
	}
	return h, nil
}
