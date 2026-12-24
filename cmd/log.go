package cmd

import (
	"bytes"
	"fmt"
	"io"
	"unicode"
	"unicode/utf8"
)

// lineWriter keeps what was logged at once in a single line. Paths and usernames
// come from the clients, which could otherwise add lines of their own to the log,
// or escape sequences for the terminal it is read from.
type lineWriter struct {
	out io.Writer
}

func (w lineWriter) Write(p []byte) (int, error) {
	line := bytes.TrimSuffix(p, []byte("\n"))
	escaped := make([]byte, 0, len(p))
	for rest := line; len(rest) > 0; {
		r, size := utf8.DecodeRune(rest)
		switch {
		case r == utf8.RuneError && size == 1:
			escaped = fmt.Appendf(escaped, `\x%02x`, rest[0])
		case r != '\t' && unicode.IsControl(r):
			escaped = fmt.Appendf(escaped, `\x%02x`, r)
		default:
			escaped = append(escaped, rest[:size]...)
		}
		rest = rest[size:]
	}
	if len(line) < len(p) {
		escaped = append(escaped, '\n')
	}

	if _, err := w.out.Write(escaped); err != nil {
		return 0, err
	}
	return len(p), nil
}
