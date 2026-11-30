package sipline

import (
	"net"
	"time"

	"github.com/emiago/sipgo/sip"
)

// Plain-function hooks for zz_sipline_test.go (MUT-kill-6679-sipline, #6913).

// E164 exposes e164.
func E164(number string) (string, error) { return e164(number) }

// NumberURI exposes numberURI for a line in domain.
func NumberURI(domain string, noPlus bool, number string) (string, error) {
	l := &Line{cfg: Config{Domain: domain, NoPlus: noPlus}}
	u, err := l.numberURI(number)
	return u.String(), err
}

// SenderName exposes name, and Phone phone.
func SenderName(s string) string { return name(s) }
func Phone(s string) bool        { return phone(s) }

// Sender exposes sender for a line in domain.
func Sender(domain string, req *sip.Request) (string, bool) {
	l := &Line{cfg: Config{Domain: domain}}
	return l.sender(req)
}

// AllowClip runs allowClip at t on a line that played clips at those
// times, with last as the per-caller record.
func AllowClip(clips []time.Time, last map[string]time.Time, caller string, t time.Time) bool {
	n := now
	now = func() time.Time { return t }
	defer func() { now = n }()
	l := &Line{clips: clips, lastClip: last}
	return l.allowClip(caller)
}

// Claim runs claim on a line with mediaIP and a contact naming host,
// with no server transaction, and returns its error.
func Claim(mediaIP net.IP, host string, req *sip.Request) error {
	l := &Line{cfg: Config{MediaIP: mediaIP}}
	_, _, err := l.claim(req, nil, sip.ContactHeader{Address: sip.Uri{Host: host}}, "caller")
	return err
}
