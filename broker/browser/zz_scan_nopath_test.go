package browser

// REQ: CLK-4

import (
	"os"
	"testing"
)

// CLK-4 (was CRED-10) / G5, G6 (#6168): a screenshot or download answered ok with no
// path is withheld without removing the workspace, so a later output file
// still lands there and passes.
func TestOutputWithNoPathKeepsTheWorkspace(t *testing.T) {
	for _, verb := range []string{"download", "screenshot"} {
		t.Run(verb, func(t *testing.T) {
			ok := map[string]any{"ok": true, "url": "https://shop.example.test/"}
			named := map[string]any{"ok": true, "url": "https://shop.example.test/", "path": "out.bin"}
			// The fake writes into a directory that does not exist, so the
			// workspace stays empty, as when a driver writes nothing; an
			// empty directory is the one os.Remove deletes.
			h := newHarness(t, map[string]any{verb: []any{ok, named}}, "", 0, "BROWSER_FAKE_NAME=none/out.bin")
			req := map[string]string{
				"download":   `{"v":0,"verb":"download","ref":"e2"}`,
				"screenshot": `{"v":0,"verb":"screenshot"}`,
			}[verb]
			if r := h.do(t, req); r.OK || r.Error != "withheld" || r.Path != "" {
				t.Fatalf("no-path reply: got %+v", r)
			}
			if fi, err := os.Stat(h.ws); err != nil || !fi.IsDir() {
				t.Fatalf("workspace removed by a no-path reply: %v", err)
			}
			if err := os.WriteFile(h.ws+"/out.bin", []byte("plain bytes"), 0o600); err != nil {
				t.Fatal(err)
			}
			// A download may change the page, so the gate forgets its refs;
			// seed them again as newHarness does.
			h.g.refs = map[string]link{"e1": plainLink, "e2": plainLink}
			if r := h.do(t, req); !r.OK || r.Path != "out.bin" {
				t.Fatalf("later %s: got %+v", verb, r)
			}
		})
	}
}
