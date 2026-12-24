package img

import (
	"bufio"
	"encoding/binary"
	"errors"
	"image"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"

	"golang.org/x/image/bmp"
	"golang.org/x/image/draw"
	"golang.org/x/image/tiff"
)

const jpegQuality = 95

func encode(w io.Writer, img image.Image, format Format) error {
	switch format {
	case FormatPng:
		return png.Encode(w, img)
	case FormatGif:
		return gif.Encode(w, img, nil)
	case FormatTiff:
		return tiff.Encode(w, img, &tiff.Options{Compression: tiff.Deflate, Predictor: true})
	case FormatBmp:
		return bmp.Encode(w, img)
	default:
		return jpeg.Encode(w, img, &jpeg.Options{Quality: jpegQuality})
	}
}

// fit scales src down, keeping its proportions, to be no larger than width and
// height. A smaller image is left as it is.
func fit(src image.Image, width, height int, scaler draw.Scaler) image.Image {
	w, h := src.Bounds().Dx(), src.Bounds().Dy()
	if w <= width && h <= height {
		return src
	}
	if w*height > h*width {
		height = max(1, (h*width+w/2)/w)
	} else {
		width = max(1, (w*height+h/2)/h)
	}
	return scale(src, src.Bounds(), width, height, scaler)
}

// fill scales the center of src to be exactly width by height.
func fill(src image.Image, width, height int, scaler draw.Scaler) image.Image {
	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	if w*height > h*width {
		w = max(1, h*width/height)
	} else {
		h = max(1, w*height/width)
	}
	corner := b.Min.Add(image.Pt((b.Dx()-w)/2, (b.Dy()-h)/2))
	return scale(src, image.Rectangle{Min: corner, Max: corner.Add(image.Pt(w, h))}, width, height, scaler)
}

func scale(src image.Image, area image.Rectangle, width, height int, scaler draw.Scaler) image.Image {
	if area.Empty() {
		return src
	}
	dst := image.NewRGBA(image.Rect(0, 0, width, height))
	scaler.Scale(dst, dst.Bounds(), src, area, draw.Src, nil)
	return dst
}

// orient applies an EXIF orientation, from 1 to 8. The image has to be small
// already, as it goes through every pixel of it.
func orient(src image.Image, orientation int) image.Image {
	if orientation < 2 || orientation > 8 {
		return src
	}

	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	size := image.Rect(0, 0, w, h)
	if orientation >= 5 {
		size = image.Rect(0, 0, h, w)
	}
	dst := image.NewRGBA(size)
	for y := range h {
		for x := range w {
			dx, dy := x, y
			switch orientation {
			case 2:
				dx = w - 1 - x
			case 3:
				dx, dy = w-1-x, h-1-y
			case 4:
				dy = h - 1 - y
			case 5:
				dx, dy = y, x
			case 6:
				dx, dy = h-1-y, x
			case 7:
				dx, dy = h-1-y, w-1-x
			case 8:
				dx, dy = y, w-1-x
			}
			dst.Set(dx, dy, src.At(b.Min.X+x, b.Min.Y+y))
		}
	}
	return dst
}

// maxSegments bounds how much of a JPEG is searched for its orientation. The
// EXIF data is one of the first segments.
const maxSegments = 32

var errNoOrientation = errors.New("no orientation")

// jpegOrientation reads the orientation in the EXIF data of a JPEG, or returns 1
// if there is none.
func jpegOrientation(in io.Reader) int {
	r := bufio.NewReader(in)
	var marker [2]byte
	if _, err := io.ReadFull(r, marker[:]); err != nil || marker != [2]byte{0xff, 0xd8} {
		return 1
	}

	for range maxSegments {
		var header [4]byte
		if _, err := io.ReadFull(r, header[:]); err != nil || header[0] != 0xff {
			return 1
		}
		size := int(binary.BigEndian.Uint16(header[2:])) - 2
		// The image data starts here.
		if size < 0 || header[1] == 0xda {
			return 1
		}
		if header[1] != 0xe1 {
			if _, err := r.Discard(size); err != nil {
				return 1
			}
			continue
		}

		segment := make([]byte, size)
		if _, err := io.ReadFull(r, segment); err != nil {
			return 1
		}
		if orientation, err := exifOrientation(segment); err == nil {
			return orientation
		}
	}
	return 1
}

func exifOrientation(segment []byte) (int, error) {
	const header, tagOrientation, entrySize = "Exif\x00\x00", 0x0112, 12
	if len(segment) < len(header)+8 || string(segment[:len(header)]) != header {
		return 0, errNoOrientation
	}
	data := segment[len(header):]

	var order binary.ByteOrder
	switch string(data[:4]) {
	case "II\x2A\x00":
		order = binary.LittleEndian
	case "MM\x00\x2A":
		order = binary.BigEndian
	default:
		return 0, errNoOrientation
	}

	offset := uint64(order.Uint32(data[4:]))
	if offset+2 > uint64(len(data)) {
		return 0, errNoOrientation
	}
	entries := data[offset+2:]
	for range order.Uint16(data[offset:]) {
		if len(entries) < entrySize {
			break
		}
		if order.Uint16(entries) == tagOrientation {
			if v := int(order.Uint16(entries[8:])); v >= 1 && v <= 8 {
				return v, nil
			}
			break
		}
		entries = entries[entrySize:]
	}
	return 0, errNoOrientation
}
