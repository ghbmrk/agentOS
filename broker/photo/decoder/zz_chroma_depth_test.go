package decoder_test

// REQ: CH-23

import (
	"bytes"
	"errors"
	"image"
	"testing"

	"github.com/gen2brain/h265/heic"
)

// HEIC-chroma-depth (#6817): the colour conversion took its depth from
// the luma alone, so a picture with 8-bit luma and 10-bit chroma had its
// chroma clamped to 255 and scaled as 8-bit: Decode returned an image whose
// colours the file does not code. Such a picture is refused as
// ErrUnsupported (photo/decode.go refuses it as a decode failure), on the
// converting path and on the ToYCbCr path, which converts any picture it
// cannot wrap. An alpha plane carries its values in luma alone, so an alpha
// whose chroma depth differs still decodes.
func TestChromaDepthDiffersRefused(t *testing.T) {
	plain := encodeGrid(t)
	mixed := withTileHvcC(t, plain, deepHvcC(t, plain), func(int) bool { return true })
	for _, ycc := range []bool{false, true} {
		// The control: the encoder's 8-bit grid still converts.
		img, err := heic.Decode(bytes.NewReader(plain), heic.Options{ToYCbCr: ycc})
		if err != nil {
			t.Fatalf("8-bit grid, ToYCbCr %v: %v", ycc, err)
		}
		if !ycc {
			if _, ok := img.(*image.NRGBA); !ok {
				t.Fatalf("8-bit grid decoded to %T, want *image.NRGBA", img)
			}
		}
		for _, threads := range []int{1, 6} {
			img, err := heic.Decode(bytes.NewReader(mixed), heic.Options{ToYCbCr: ycc, Threads: threads})
			if !errors.Is(err, heic.ErrUnsupported) {
				t.Fatalf("8/10 grid, ToYCbCr %v, %d threads: %T, %v; want ErrUnsupported", ycc, threads, img, err)
			}
		}
		img, err = heic.Decode(bytes.NewReader(deepAlpha(t, plain)), heic.Options{ToYCbCr: ycc})
		if err != nil {
			t.Fatalf("deep-chroma alpha, ToYCbCr %v: %v", ycc, err)
		}
		if b := img.Bounds(); b.Dx() != 48 || b.Dy() != 32 {
			t.Fatalf("deep-chroma alpha, ToYCbCr %v: bounds %v", ycc, b)
		}
	}
}
