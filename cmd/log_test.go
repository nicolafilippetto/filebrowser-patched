package cmd

import (
	"bytes"
	"log"
	"testing"
)

func TestLineWriter(t *testing.T) {
	for in, want := range map[string]string{
		"/files/città ok.iso: 404":    "/files/città ok.iso: 404\n",
		"/x\n/api/login: 403 1.2.3.4": `/x\x0a/api/login: 403 1.2.3.4` + "\n",
		"a\r\x1b[2J\u009b\xffb\tc\n":  `a\x0d\x1b[2J\x9b\xffb` + "\tc\n",
	} {
		var out bytes.Buffer
		log.New(lineWriter{&out}, "", 0).Print(in)
		if out.String() != want {
			t.Errorf("got %q, want %q", out.String(), want)
		}
	}
}
