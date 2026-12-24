//go:generate go-enum --sql --marshal --file $GOFILE
package img

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"io"

	"github.com/disintegration/imaging"
	"github.com/dsoprea/go-exif/v3"
	"github.com/marusama/semaphore/v2"
	"golang.org/x/image/tiff"

	exifcommon "github.com/dsoprea/go-exif/v3/common"
)

// ErrUnsupportedFormat means the given image format is not supported.
var ErrUnsupportedFormat = errors.New("unsupported image format")

// ErrImageTooLarge means the image is too large to create a thumbnail.
var ErrImageTooLarge = errors.New("image too large for thumbnail generation")

// Maximum dimensions for thumbnail generation to prevent server crashes
const (
	MaxImageWidth  = 10000
	MaxImageHeight = 10000
)

// largeImagePixels is the size from which images are decoded one at a time, as
// each may take over 1 GB of memory.
const largeImagePixels = 25_000_000

// Service
type Service struct {
	sem   semaphore.Semaphore
	large semaphore.Semaphore
}

func New(workers int) *Service {
	return &Service{
		sem:   semaphore.New(workers),
		large: semaphore.New(1),
	}
}

// Format is an image file format.
/*
ENUM(
jpeg
png
gif
tiff
bmp
)
*/
type Format int

func (x Format) toImaging() imaging.Format {
	switch x {
	case FormatJpeg:
		return imaging.JPEG
	case FormatPng:
		return imaging.PNG
	case FormatGif:
		return imaging.GIF
	case FormatTiff:
		return imaging.TIFF
	case FormatBmp:
		return imaging.BMP
	default:
		return imaging.JPEG
	}
}

/*
ENUM(
high
medium
low
)
*/
type Quality int

func (x Quality) resampleFilter() imaging.ResampleFilter {
	switch x {
	case QualityHigh:
		return imaging.Lanczos
	case QualityMedium:
		return imaging.Box
	case QualityLow:
		return imaging.NearestNeighbor
	default:
		return imaging.Box
	}
}

/*
ENUM(
fit
fill
)
*/
type ResizeMode int

func (s *Service) FormatFromExtension(ext string) (Format, error) {
	format, err := imaging.FormatFromExtension(ext)
	if err != nil {
		return -1, ErrUnsupportedFormat
	}
	switch format {
	case imaging.JPEG:
		return FormatJpeg, nil
	case imaging.PNG:
		return FormatPng, nil
	case imaging.GIF:
		return FormatGif, nil
	case imaging.TIFF:
		return FormatTiff, nil
	case imaging.BMP:
		return FormatBmp, nil
	}
	return -1, ErrUnsupportedFormat
}

type resizeConfig struct {
	format     Format
	resizeMode ResizeMode
	quality    Quality
}

type Option func(*resizeConfig)

func WithFormat(format Format) Option {
	return func(config *resizeConfig) {
		config.format = format
	}
}

func WithMode(mode ResizeMode) Option {
	return func(config *resizeConfig) {
		config.resizeMode = mode
	}
}

func WithQuality(quality Quality) Option {
	return func(config *resizeConfig) {
		config.quality = quality
	}
}

func (s *Service) Resize(ctx context.Context, in io.Reader, width, height int, out io.Writer, options ...Option) error {
	if err := s.sem.Acquire(ctx, 1); err != nil {
		return err
	}
	acquired := true
	defer func() {
		if acquired {
			s.sem.Release(1)
		}
	}()

	format, imgConfig, wrappedReader, err := s.detectFormat(in)
	if err != nil {
		return err
	}

	if imgConfig.Width*imgConfig.Height > largeImagePixels {
		// Wait without keeping a worker from the smaller ones.
		s.sem.Release(1)
		acquired = false
		if err := s.large.Acquire(ctx, 1); err != nil {
			return err
		}
		defer s.large.Release(1)
		if err := s.sem.Acquire(ctx, 1); err != nil {
			return err
		}
		acquired = true
	}

	config := resizeConfig{
		format:     format,
		resizeMode: ResizeModeFit,
		quality:    QualityMedium,
	}
	for _, option := range options {
		option(&config)
	}

	if config.quality == QualityLow && format == FormatJpeg {
		thm, newWrappedReader, errThm := getEmbeddedThumbnail(wrappedReader)
		wrappedReader = newWrappedReader
		if errThm == nil {
			_, err = out.Write(thm)
			if err == nil {
				return nil
			}
		}
	}

	img, err := decode(wrappedReader, format)
	if err != nil {
		return err
	}
	if err := checkPalette(img); err != nil {
		return err
	}

	switch config.resizeMode {
	case ResizeModeFill:
		img = imaging.Fill(img, width, height, imaging.Center, config.quality.resampleFilter())
	case ResizeModeFit:
		fallthrough
	default:
		img = imaging.Fit(img, width, height, config.quality.resampleFilter())
	}

	return imaging.Encode(out, img, config.format.toImaging())
}

// seekableFile is what the files of the filesystem are.
type seekableFile interface {
	io.ReadSeeker
	io.ReaderAt
}

// isTIFF reports whether f is a TIFF image. Those have to be handed to their
// decoder directly: the one of the image package hides that f can be read at any
// position, and then everything up to the requested one is loaded in memory. As
// the header can point anywhere, that may be the whole file.
func isTIFF(f io.ReaderAt) bool {
	var magic [4]byte
	if _, err := f.ReadAt(magic[:], 0); err != nil {
		return false
	}
	return string(magic[:]) == "II\x2A\x00" || string(magic[:]) == "MM\x00\x2A"
}

// DecodeConfig returns the format and size of an image, and a reader to decode
// it from the start. Unlike the function of the image package, it does not keep
// in memory what it went through when the input is a file.
func DecodeConfig(in io.Reader) (image.Config, string, io.Reader, error) {
	f, ok := in.(seekableFile)
	if !ok {
		buf := &bytes.Buffer{}
		config, format, err := image.DecodeConfig(io.TeeReader(in, buf))
		return config, format, io.MultiReader(buf, in), err
	}

	if isTIFF(f) {
		config, err := tiff.DecodeConfig(f)
		return config, "tiff", f, err
	}

	config, format, err := image.DecodeConfig(f)
	if err != nil {
		return config, format, f, err
	}
	_, err = f.Seek(0, io.SeekStart)
	return config, format, f, err
}

func decode(in io.Reader, format Format) (image.Image, error) {
	if f, ok := in.(seekableFile); ok && format == FormatTiff {
		return tiff.Decode(f)
	}
	return imaging.Decode(in, imaging.AutoOrientation(true))
}

// checkPalette refuses an image with colors that are not in its palette. The
// imaging library would panic in a goroutine of its own, which cannot be
// recovered and stops the whole program (CVE-2023-36308). The current decoders
// refuse such images already, so this is here in case one does not.
func checkPalette(img image.Image) error {
	paletted, ok := img.(*image.Paletted)
	if !ok || len(paletted.Palette) >= 256 {
		return nil
	}
	for _, index := range paletted.Pix {
		if int(index) >= len(paletted.Palette) {
			return fmt.Errorf("color out of the palette: %w", ErrUnsupportedFormat)
		}
	}
	return nil
}

func (s *Service) detectFormat(in io.Reader) (Format, image.Config, io.Reader, error) {
	imgConfig, imgFormat, r, err := DecodeConfig(in)
	if err != nil {
		return 0, imgConfig, nil, fmt.Errorf("%s: %w", err.Error(), ErrUnsupportedFormat)
	}

	// Check if image dimensions exceed maximum allowed size
	if imgConfig.Width > MaxImageWidth || imgConfig.Height > MaxImageHeight {
		return 0, imgConfig, nil, fmt.Errorf("image dimensions %dx%d exceed maximum %dx%d: %w",
			imgConfig.Width, imgConfig.Height, MaxImageWidth, MaxImageHeight, ErrImageTooLarge)
	}

	format, err := ParseFormat(imgFormat)
	if err != nil {
		return 0, imgConfig, nil, ErrUnsupportedFormat
	}

	return format, imgConfig, r, nil
}

func getEmbeddedThumbnail(in io.Reader) ([]byte, io.Reader, error) {
	buf := &bytes.Buffer{}
	r := io.TeeReader(in, buf)
	wrappedReader := io.MultiReader(buf, in)

	offset := 0
	offsets := []int{12, 30}
	head := make([]byte, 0xffff)

	_, err := r.Read(head)
	if err != nil {
		return nil, wrappedReader, err
	}

	for _, offset = range offsets {
		if _, err = exif.ParseExifHeader(head[offset:]); err == nil {
			break
		}
	}

	if err != nil {
		return nil, wrappedReader, err
	}

	im, err := exifcommon.NewIfdMappingWithStandard()
	if err != nil {
		return nil, wrappedReader, err
	}

	_, index, err := exif.Collect(im, exif.NewTagIndex(), head[offset:])
	if err != nil {
		return nil, wrappedReader, err
	}

	ifd := index.RootIfd.NextIfd()
	if ifd == nil {
		return nil, wrappedReader, exif.ErrNoThumbnail
	}

	thm, err := ifd.Thumbnail()
	return thm, wrappedReader, err
}
