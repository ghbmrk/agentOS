package sipline_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/ghbmrk/agentos/broker/modem/sipline"
)

// REQ: ADP-12

// Each test below pins one media.go or g711.go behaviour that the suite left
// open to mutation (#6913, from #6679's mutgate run).

// G.711 mu-law adds the 0x84 bias before finding the segment. 100 lands in
// segment 0 either way, so only the bias picks the mantissa: 0xF2, the value
// ITU-T G.711's 14-bit reference (Sun g711.c linear2ulaw) also gives.
func TestMediaULawAddsTheBias(t *testing.T) {
	if got := sipline.ULaw([]byte{100, 0}); !bytes.Equal(got, []byte{0xF2}) {
		t.Errorf("ULaw(100) = % X, want F2", got)
	}
}

// Every offer carries a fresh random key: never all zeros, never repeated.
func TestMediaOfferKeyIsRandom(t *testing.T) {
	var keys [][]byte
	for range 2 {
		body, err := sipline.OfferSDP(net.ParseIP("203.0.113.5"), 4000)
		if err != nil {
			t.Fatal(err)
		}
		k, err := sipline.OfferKey([]byte(body))
		if err != nil || len(k) != 30 {
			t.Fatalf("offer key %x %v", k, err)
		}
		if bytes.Equal(k, make([]byte, 30)) {
			t.Fatal("offer key is all zeros")
		}
		keys = append(keys, k)
	}
	if bytes.Equal(keys[0], keys[1]) {
		t.Fatal("two offers share a key")
	}
}

// The offer names its address family and both codecs' rtpmaps.
func TestMediaOfferBody(t *testing.T) {
	for ip, fam := range map[string]string{"203.0.113.5": "IP4", "2001:db8::5": "IP6"} {
		body, err := sipline.OfferSDP(net.ParseIP(ip), 4000)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{
			"c=IN " + fam + " " + ip + "\r\n",
			"m=audio 4000 RTP/SAVP 0 8\r\n",
			"a=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\na=ptime:20\r\na=sendrecv\r\n",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("offer for %s lacks %q:\n%s", ip, want, body)
			}
		}
	}
}

// The answer to a caller names the family, the one chosen codec, the
// caller's crypto tag with the line's key, and the codec's rtpmap.
func TestMediaAnswerBody(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 30)
	inline := base64.StdEncoding.EncodeToString(key)
	for _, c := range []struct {
		ip, fam string
		pt      int
		enc     string
	}{
		{"203.0.113.5", "IP4", sipline.PCMU, "PCMU"},
		{"2001:db8::5", "IP6", sipline.PCMA, "PCMA"},
	} {
		body := sipline.AnswerSDP(net.ParseIP(c.ip), 4000, key, c.pt, "42")
		for _, want := range []string{
			"c=IN " + c.fam + " " + c.ip + "\r\n",
			fmt.Sprintf("m=audio 4000 RTP/SAVP %d\r\n", c.pt),
			"a=crypto:42 " + sipline.Suite + " inline:" + inline + "\r\n",
			fmt.Sprintf("a=rtpmap:%d %s/8000\r\na=ptime:20\r\na=sendonly\r\n", c.pt, c.enc),
		} {
			if !strings.Contains(body, want) {
				t.Errorf("answer for %s lacks %q:\n%s", c.ip, want, body)
			}
		}
	}
}

func mediaSDP(conn, media string) []byte {
	return []byte("v=0\r\no=- 0 0 IN IP4 203.0.113.5\r\ns=-\r\n" + conn + "t=0 0\r\n" + media)
}

func mediaCrypto(attr, tag string, n int) string {
	return "a=" + attr + ":" + tag + " " + sipline.Suite + " inline:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, n)) + "\r\n"
}

const mediaConn = "c=IN IP4 203.0.113.5\r\n"

// The parser skips streams that are not live audio, attributes that are not
// crypto and keys of the wrong length; takes the first good key; and refuses
// a stream with no address rather than reading through a nil one.
func TestMediaParseSDPSkipsAndStops(t *testing.T) {
	audio := "m=audio 4000 RTP/SAVP 0\r\n"
	good := mediaCrypto("crypto", "3", 30)
	for name, c := range map[string]struct {
		body []byte
		tag  string
		err  error
	}{
		"video first":     {mediaSDP(mediaConn, "m=video 5000 RTP/AVP 96\r\n"+audio+good), "3", nil},
		"dead audio":      {mediaSDP(mediaConn, "m=audio 0 RTP/AVP 0\r\n"+audio+good), "3", nil},
		"not crypto":      {mediaSDP(mediaConn, audio+mediaCrypto("x-crypto", "7", 30)+good), "3", nil},
		"first key wins":  {mediaSDP(mediaConn, audio+good+mediaCrypto("crypto", "4", 30)), "3", nil},
		"short key":       {mediaSDP(mediaConn, audio+mediaCrypto("crypto", "3", 16)), "", sipline.ErrNoSRTP},
		"short then good": {mediaSDP(mediaConn, audio+mediaCrypto("crypto", "5", 16)+good), "3", nil},
	} {
		tag, err := sipline.ParseOffer(c.body, false)
		if !errors.Is(err, c.err) || (c.err == nil && err != nil) || tag != c.tag {
			t.Errorf("%s: tag %q err %v, want %q %v", name, tag, err, c.tag, c.err)
		}
	}
	if _, err := sipline.ParseOffer(mediaSDP("", audio+good), false); err == nil {
		t.Error("offer with no address accepted")
	}
}

// A crypto tag is 1 to 9 digits, '0' and '9' included.
func TestMediaCryptoTagBounds(t *testing.T) {
	for _, tag := range []string{"0", "9", "123456789"} {
		got, err := sipline.ParseOffer(mediaSDP(mediaConn, "m=audio 4000 RTP/SAVP 0\r\n"+mediaCrypto("crypto", tag, 30)), false)
		if err != nil || got != tag {
			t.Errorf("tag %q: got %q %v", tag, got, err)
		}
	}
}

// Context refuses a key that is not 30 bytes instead of slicing past it.
func TestMediaContextKeyLength(t *testing.T) {
	for _, n := range []int{0, 10, 29, 31} {
		if _, err := sipline.Context(make([]byte, n)); err == nil {
			t.Errorf("Context accepted a %d-byte key", n)
		}
	}
	if _, err := sipline.Context(make([]byte, 30)); err != nil {
		t.Errorf("Context refused a 30-byte key: %v", err)
	}
}
