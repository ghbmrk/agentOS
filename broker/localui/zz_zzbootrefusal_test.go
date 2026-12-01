package localui

// REQ: HW-1, F10

import (
	"html"
	"net/http"
	"strings"
	"testing"

	"github.com/ghbmrk/agentos/broker/bootrefusal"
)

// IMG-boot-inputs-signed (#6908): agentos-enroll -take-factors refuses a
// boot before it takes the card's factors, and answers secureboot or
// startup. The setup page shows that word's bootrefusal sentence once, not
// the wait-and-retry line, and keeps the card; nothing reaches the vault.
func TestConfirmShowsTheBootRefusalSentence(t *testing.T) {
	for _, tc := range []struct{ word, line string }{
		{bootrefusal.WordSecureBootOff, bootrefusal.SecureBootOff},
		{bootrefusal.WordStartupNotOurs, bootrefusal.StartupNotOurs},
	} {
		kr := newKeeperRig(t)
		kr.toCard()
		kr.get("/setup/card")
		kr.keeper.set(tc.word, nil)
		res := kr.confirm()
		if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/setup" || kr.latched() || kr.step.Hold() == nil {
			t.Fatalf("%q: %d %q, latched %v", tc.word, res.StatusCode, res.Header.Get("Location"), kr.latched())
		}
		page := html.UnescapeString(kr.get("/setup"))
		if strings.Count(page, tc.line) != 1 || strings.Contains(page, keeperUnreachableLine) {
			t.Fatalf("%q: the setup page does not say the boot sentence once:\n%s", tc.word, page)
		}
		if strings.Contains(html.UnescapeString(kr.get("/setup")), tc.line) {
			t.Fatalf("%q: the sentence stayed after it was shown", tc.word)
		}
		if p := kr.get("/setup/card"); !strings.Contains(p, kr.shown.VaultPassphrase) {
			t.Fatalf("%q: the card was not kept", tc.word)
		}
		if kr.vault.body("/card/provision") != nil {
			t.Fatalf("%q: a boot refusal reached the vault", tc.word)
		}
	}
}
