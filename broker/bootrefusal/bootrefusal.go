// Package bootrefusal is the one source of the owner's fixed reasons for a
// boot the box refuses to trust (IMG-boot-inputs-signed, #6908): the words
// setup's keeper answers and the sentences every page shows for them. They
// are fixed text, never the event log's or the ESP's (CH-12).
package bootrefusal

// The keeper's hand-off words, answered by agentos-enroll -take-factors.
const (
	WordSecureBootOff  = "secureboot"
	WordStartupNotOurs = "startup"
)

// The owner's sentences, shown by setup's card step, the unlock's "Keep
// this PC trusted" and the Wi-Fi page's "Trust this PC".
const (
	SecureBootOff  = "This PC started with Secure Boot off, so I won't trust it to start without your card. Turn Secure Boot back on in its firmware settings, restart, and try again."
	StartupNotOurs = "This PC's start-up isn't the one I installed, so I won't trust it to start without your card. If you didn't change it, someone else may have: restore my drive from the recovery stick."
)
