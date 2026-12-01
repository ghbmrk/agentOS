package proc

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/ghbmrk/agentos/broker/kernel"
	"github.com/ghbmrk/agentos/broker/kernel/privfile"
)

// FileKeys is the subject-key table on disk (kernel.Keys, LOG-4,
// KRN-erase): one file per subject in a directory open to this uid only,
// each the subject's data key sealed under the log's AES-GCM key with the
// subject ID as AAD, so a file moved to another subject's name does not
// open. Put writes atomically; Delete unlinks the file and syncs the
// directory, so a deleted key does not come back after a crash. The
// directory is outside the log and is never rebuilt from it: a key in the
// log could not be destroyed. The kernel's start-up (#2682) wires it.
type FileKeys struct {
	dir  string
	aead cipher.AEAD
	stop func(i int) bool // tests: crash Put's file write after step i
}

const keyExt = ".key"

// ErrKeyFile is a key file that does not open as its subject's.
var ErrKeyFile = errors.New("run: a subject key file does not open as its subject's")

// OpenFileKeys opens the table in dir, made 0700 if missing, sealed under
// logKey. A temporary a torn write left is removed: its key was never
// logged (kernel.OpenSubject puts before it logs). A directory or file
// open to another uid is refused.
func OpenFileKeys(dir string, logKey [32]byte) (*FileKeys, error) {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	if err := privfile.Check(dir, true); err != nil {
		return nil, err
	}
	if _, err := dropTemps(dir); err != nil {
		return nil, err
	}
	return &FileKeys{dir: dir, aead: sealer(logKey)}, nil
}

// sealer is AES-256-GCM under key with a fresh random nonce put before each
// sealed value (cipher.NewGCMWithRandomNonce): the frame of the key table,
// the backup records and the kernel's log. Neither call fails for a 32-byte
// AES key; were one to, the nil AEAD panics at its first use, so nothing is
// ever sealed or opened unchecked.
func sealer(key [32]byte) cipher.AEAD {
	b, _ := aes.NewCipher(key[:])
	a, _ := cipher.NewGCMWithRandomNonce(b)
	return a
}

func keyAAD(subject string) []byte { return []byte("agentos.keytable.v1\x00" + subject) }

func (f *FileKeys) path(subject string) (string, error) {
	if !kernel.ValidSubject(subject) {
		return "", fmt.Errorf("run: %q is not a subject id", subject)
	}
	return filepath.Join(f.dir, subject+keyExt), nil
}

func (f *FileKeys) Put(subject string, k kernel.SubjectKey) error {
	if _, err := f.path(subject); err != nil {
		return err
	}
	return privfile.WriteAtomic(f.dir, subject+keyExt, f.aead.Seal(nil, nil, k[:], keyAAD(subject)), f.stop)
}

func (f *FileKeys) Get(subject string) (kernel.SubjectKey, bool, error) {
	var k kernel.SubjectKey
	p, err := f.path(subject)
	if err != nil {
		return k, false, err
	}
	fd, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return k, false, nil
	}
	if err != nil {
		return k, false, err
	}
	defer fd.Close()
	if err := privfile.CheckFile(fd); err != nil {
		return k, false, err
	}
	// A read that fails is a file that does not open, its error kept. A
	// file not a sealed key's length is refused before it is opened, so no
	// plaintext of another length is ever made; the one plaintext opened
	// is a key's length, copied into k and cleared.
	b, rerr := io.ReadAll(io.LimitReader(fd, 256))
	if rerr != nil || len(b) != len(k)+f.aead.Overhead() {
		return k, false, errors.Join(ErrKeyFile, rerr)
	}
	pt, err := f.aead.Open(nil, nil, b, keyAAD(subject))
	if err != nil {
		return k, false, ErrKeyFile
	}
	copy(k[:], pt)
	clear(pt)
	return k, true, nil
}

// Delete unlinks subject's key file and syncs the directory. On an SSD
// the unlink is logical: the blocks may survive until reused
// (ASSUMPTIONS.md KRN-erase-c).
func (f *FileKeys) Delete(subject string) error {
	p, err := f.path(subject)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return privfile.SyncDir(f.dir)
}

// List names every subject with a key file. A temporary a crash left is
// not a key.
func (f *FileKeys) List() ([]string, error) {
	des, err := os.ReadDir(f.dir)
	if err != nil {
		return nil, err
	}
	var out []string // in name order, as os.ReadDir gives them
	for _, de := range des {
		sub, ok := strings.CutSuffix(de.Name(), keyExt)
		if ok && kernel.ValidSubject(sub) {
			out = append(out, sub)
		}
	}
	return out, nil
}
