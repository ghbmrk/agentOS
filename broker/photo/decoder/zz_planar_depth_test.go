package decoder_test

// REQ: CH-23

import (
	"bytes"
	"errors"
	"image"
	"testing"

	"github.com/gen2brain/h265/heic"
)

// HEIC-planar-depth (#6726): ToYCbCr wraps the decoded planes only when
// they are 8-bit. hevc stores a picture's planes 16-bit when either depth
// is past 8, so 8-bit luma with deeper chroma has no 8-bit planes, and
// choosing by the luma depth alone returned an image over nil ones, which
// panicked on its first read. That holds for the colour picture and for
// its alpha plane; both now take the converting path, as every other deep
// picture does. That path refuses a colour picture whose depths differ
// (HEIC-chroma-depth, #6817), so the 8/10 colour picture comes back
// ErrUnsupported, never wrapped; the alpha, luma alone, converts.
func TestToYCbCrMixedDepthConverts(t *testing.T) {
	plain := encodeGrid(t)
	// The control: the 8-bit grid (the encoder gives it an alpha plane) is
	// still handed back as its own planes.
	img, err := heic.Decode(bytes.NewReader(plain), heic.Options{ToYCbCr: true})
	if err != nil {
		t.Fatalf("8-bit grid: %v", err)
	}
	if _, ok := img.(*image.NYCbCrA); !ok {
		t.Fatalf("8-bit grid decoded to %T, want *image.NYCbCrA", img)
	}
	for _, c := range []struct {
		name string
		raw  []byte
	}{
		{"8/10 colour", withTileHvcC(t, plain, deepHvcC(t, plain), func(int) bool { return true })},
		{"deep-chroma alpha", deepAlpha(t, plain)},
	} {
		for _, threads := range []int{1, 6} {
			img, err := heic.Decode(bytes.NewReader(c.raw), heic.Options{ToYCbCr: true, Threads: threads})
			if c.name == "8/10 colour" {
				if !errors.Is(err, heic.ErrUnsupported) {
					t.Fatalf("%s, %d threads: %T, %v; want ErrUnsupported", c.name, threads, img, err)
				}
				continue
			}
			if err != nil {
				t.Fatalf("%s, %d threads: %v", c.name, threads, err)
			}
			if _, ok := img.(*image.NYCbCrA); ok {
				t.Fatalf("%s, %d threads: wrapped as *image.NYCbCrA over planes it does not have", c.name, threads)
			}
			b := img.Bounds()
			if b.Dx() != 48 || b.Dy() != 32 {
				t.Fatalf("%s, %d threads: bounds %v", c.name, threads, b)
			}
			for y := b.Min.Y; y < b.Max.Y; y++ {
				for x := b.Min.X; x < b.Max.X; x++ {
					img.At(x, y).RGBA()
				}
			}
		}
	}
}

// deepAlpha is the encoder's grid with two bytes of its alpha tiles' hvcC
// changed, so that the alpha SPS codes 8-bit luma and a chroma depth past
// 8: the alpha planes are stored 16-bit while the luma depth reads 8. (The
// bytes were found by search; with planar's old luma-depth gate, decoding
// this file with ToYCbCr panicked.) The hvcC keeps its length, so the edit
// is in place.
func deepAlpha(t *testing.T, plain []byte) []byte {
	t.Helper()
	f := parseHEIF(t, plain)
	var h []byte
	for _, p := range f.props {
		if string(p[4:8]) == "hvcC" && len(p) == 100 {
			h = p
		}
	}
	const at = 82
	if h == nil || h[at] != 0x16 || h[at+1] != 0x5a {
		t.Fatal("the encoder's alpha hvcC changed: rebuild the deep alpha")
	}
	out := append([]byte{}, plain...)
	o := bytes.Index(out, h) + at
	out[o], out[o+1] = 0x14, 0xda
	return out
}
