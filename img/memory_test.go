package img

import (
	"bytes"
	"context"
	"encoding/binary"
	"image"
	"image/color"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/image/tiff"
)

// A TIFF whose header points to the end of a large file must not have the whole
// of it loaded in memory, nor a JPEG with a lot to skip before the image.
// It is not parallel because it measures what the whole process allocates.
func TestDecodeDoesNotLoadWholeFile(t *testing.T) {
	const size = 256 << 20

	tiffHeader := binary.LittleEndian.AppendUint32([]byte("II\x2A\x00"), size)
	jpegHeader := []byte{0xff, 0xd8}
	segment := append([]byte{0xff, 0xfe, 0xff, 0xff}, make([]byte, 0xffff-2)...)
	for range (32 << 20) / len(segment) {
		jpegHeader = append(jpegHeader, segment...)
	}

	for name, header := range map[string][]byte{"tiff": tiffHeader, "jpeg": jpegHeader} {
		path := filepath.Join(t.TempDir(), name)
		require.NoError(t, os.WriteFile(path, header, 0600))
		if name == "tiff" {
			require.NoError(t, os.Truncate(path, size+4096))
		}
		file, err := os.Open(path)
		require.NoError(t, err)

		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		err = New(1).Resize(context.Background(), file, 100, 100, &bytes.Buffer{})
		runtime.ReadMemStats(&after)
		require.NoError(t, file.Close())

		require.Error(t, err, name)
		require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(16<<20), name)
	}
}

func TestCheckPalette(t *testing.T) {
	t.Parallel()
	img := image.NewPaletted(image.Rect(0, 0, 4, 4), color.Palette{color.Black, color.White})
	img.Pix[5] = 1
	require.NoError(t, checkPalette(img))
	img.Pix[5] = 2
	require.ErrorIs(t, checkPalette(img), ErrUnsupportedFormat)
	require.NoError(t, checkPalette(image.NewGray(image.Rect(0, 0, 4, 4))))
}

func TestResizeTIFFFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "image.tiff")
	file, err := os.Create(path)
	require.NoError(t, err)
	defer file.Close()
	require.NoError(t, tiff.Encode(file, image.NewRGBA(image.Rect(0, 0, 400, 200)), &tiff.Options{Compression: tiff.Deflate}))
	_, err = file.Seek(0, 0)
	require.NoError(t, err)

	out := &bytes.Buffer{}
	require.NoError(t, New(1).Resize(context.Background(), file, 100, 100, out))
	config, format, err := image.DecodeConfig(out)
	require.NoError(t, err)
	require.Equal(t, "tiff", format)
	require.Equal(t, []int{100, 50}, []int{config.Width, config.Height})
}
