package vm

// REQ: PLN-6
//
// writeSeed writes every seed file beneath the layer (#6834), and stops
// at the first it cannot write.

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteSeedWritesEveryFileAndStopsAtAFailure(t *testing.T) {
	upper := t.TempDir()
	seed := map[string][]byte{"a": []byte("1"), "b/c": []byte("2"), "b/d/e": []byte("3")}
	if err := writeSeed(upper, seed); err != nil {
		t.Fatal(err)
	}
	for p, want := range seed {
		if b, err := os.ReadFile(filepath.Join(upper, p)); err != nil || string(b) != string(want) {
			t.Errorf("%s = %q, %v; want %q", p, b, err, want)
		}
	}
	if err := writeSeed(upper, map[string][]byte{"a": nil}); err == nil {
		t.Error("writeSeed replaced a file")
	}
	if err := writeSeed(upper, map[string][]byte{"../x": nil}); err == nil {
		t.Error("writeSeed took a .. path")
	}
}
