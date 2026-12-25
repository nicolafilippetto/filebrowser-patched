package fbhttp

import (
	"crypto/rand"
	"net/url"
	"strings"
)

// newNonce returns the value that marks the scripts of one page as ours.
func newNonce() string {
	return rand.Text()
}

// pagePolicy is the Content-Security-Policy of the pages of the interface.
//
// Being on the same host is not enough for a script to run, as the files that
// the users upload are there too: it needs the nonce, or to be loaded by a
// script that has it. Browsers that do not know strict-dynamic use 'self'.
func pagePolicy(nonce, reCaptchaHost string) string {
	var frames string
	if u, err := url.Parse(reCaptchaHost); err == nil && u.Host != "" && (u.Scheme == "https" || u.Scheme == "http") {
		frames = " " + u.Scheme + "://" + u.Host
	}

	return strings.Join([]string{
		"default-src 'none'",
		"script-src 'nonce-" + nonce + "' 'strict-dynamic' 'self'",
		"worker-src 'self'",
		"connect-src 'self' blob:" + frames,
		"style-src 'self' 'unsafe-inline' blob:",
		"img-src 'self' data: blob:",
		"font-src 'self' data: blob:",
		"media-src 'self' blob:",
		"object-src 'self'",
		"frame-src 'self' blob:" + frames,
		"manifest-src 'self' blob:",
		"base-uri 'self'",
		"form-action 'self'",
		"frame-ancestors 'self'",
	}, "; ")
}
