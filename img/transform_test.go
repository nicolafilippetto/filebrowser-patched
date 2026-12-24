package img

import (
	"bytes"
	"context"
	"encoding/binary"
	"image"
	"image/color"
	"image/jpeg"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/image/draw"
)

var red, blue = color.RGBA{R: 255, A: 255}, color.RGBA{B: 255, A: 255}

// marked returns a blue image whose top left corner is red.
func marked(w, h int) image.Image {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	draw.Draw(img, img.Bounds(), image.NewUniform(blue), image.Point{}, draw.Src)
	draw.Draw(img, image.Rect(0, 0, w/2, h/2), image.NewUniform(red), image.Point{}, draw.Src)
	return img
}

// TestOrientation resizes a photo saved with every orientation, and looks for
// the corner in the place each of them moves it to.
func TestOrientation(t *testing.T) {
	t.Parallel()
	const left, right, top, bottom = 10, 90, 5, 45

	for orientation, corner := range map[int]image.Point{
		0: {left, top}, 1: {left, top}, 2: {right, top}, 3: {right, bottom}, 4: {left, bottom},
		5: {top, left}, 6: {bottom, left}, 7: {bottom, right}, 8: {top, right}, 9: {left, top},
	} {
		for _, order := range []binary.AppendByteOrder{binary.LittleEndian, binary.BigEndian} {
			photo := &bytes.Buffer{}
			require.NoError(t, jpeg.Encode(photo, marked(400, 200), nil))

			exif := []byte("II\x2A\x00")
			if order == binary.AppendByteOrder(binary.BigEndian) {
				exif = []byte("MM\x00\x2A")
			}
			exif = order.AppendUint32(exif, 8)
			exif = order.AppendUint16(exif, 1)
			exif = order.AppendUint16(exif, 0x0112)
			exif = order.AppendUint16(exif, 3)
			exif = order.AppendUint32(exif, 1)
			exif = order.AppendUint16(exif, uint16(orientation))
			segment := append([]byte("Exif\x00\x00"), append(exif, 0, 0, 0, 0, 0, 0)...)

			// Preceded by a comment, to check that other segments are skipped.
			in := []byte{0xff, 0xd8, 0xff, 0xfe, 0, 4, 'h', 'i', 0xff, 0xe1}
			in = binary.BigEndian.AppendUint16(in, uint16(len(segment)+2))
			in = append(append(in, segment...), photo.Bytes()[2:]...)

			out := &bytes.Buffer{}
			require.NoError(t, New(1).Resize(context.Background(), bytes.NewReader(in), 100, 100, out))
			img, _, err := image.Decode(out)
			require.NoError(t, err)

			size := image.Pt(100, 50)
			if orientation >= 5 && orientation <= 8 {
				size = image.Pt(50, 100)
			}
			require.Equal(t, size, img.Bounds().Size(), orientation)
			r, _, b, _ := img.At(corner.X, corner.Y).RGBA()
			require.Greater(t, r, b, "orientation %d", orientation)
			r, _, b, _ = img.At(size.X-corner.X, size.Y-corner.Y).RGBA()
			require.Greater(t, b, r, "orientation %d", orientation)
		}
	}
}

func TestBrokenExif(t *testing.T) {
	t.Parallel()
	for _, in := range []string{
		"", "\xff\xd8", "\xff\xd8\xff\xe1\x00\x00", "\xff\xd8\xff\xe1\x00\x01", "\xff\xd8\xff\xe1\xff\xff",
		"\xff\xd8\xff\xe1\x00\x10Exif\x00\x00II\x2A\x00\xff\xff\xff\xff",
		"\xff\xd8\xff\xe1\x00\x12Exif\x00\x00II\x2A\x00\x08\x00\x00\x00\xff\xff",
	} {
		require.Equal(t, 1, jpegOrientation(bytes.NewReader([]byte(in))), "%q", in)
	}
}

func TestExtremeProportions(t *testing.T) {
	t.Parallel()
	for _, size := range []image.Point{{5000, 1}, {1, 5000}, {1, 1}} {
		src := image.NewGray(image.Rect(7, 9, 7+size.X, 9+size.Y))
		require.Equal(t, image.Pt(256, 256), fill(src, 256, 256, draw.BiLinear).Bounds().Size())
		got := fit(src, 256, 256, draw.BiLinear).Bounds().Size()
		require.LessOrEqual(t, max(got.X, got.Y), 256)
		require.Positive(t, min(got.X, got.Y))
	}
}

func BenchmarkPreview24MP(b *testing.B) {
	photo := &bytes.Buffer{}
	require.NoError(b, jpeg.Encode(photo, marked(6000, 4000), nil))
	for b.Loop() {
		require.NoError(b, New(1).Resize(context.Background(), bytes.NewReader(photo.Bytes()), 1080, 1080, &bytes.Buffer{}))
	}
}
