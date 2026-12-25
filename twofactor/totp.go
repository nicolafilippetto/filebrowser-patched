package twofactor

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // what RFC 6238 and every authenticator app use
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	period = 30
	// skew is how many periods the clock of the phone may be off by.
	skew = 1
)

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// totp is the code of a period, as defined by RFC 6238.
func totp(secret []byte, step int64) string {
	mac := hmac.New(sha1.New, secret)
	_ = binary.Write(mac, binary.BigEndian, step)
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0xf
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[offset:])&0x7fffffff%1_000_000)
}

// matchTOTP returns the period that the code belongs to. The ones up to after
// are skipped, as a code is good only once.
func matchTOTP(secret []byte, code string, now time.Time, after int64) (int64, bool) {
	current := now.Unix() / period
	for step := max(current-skew, after+1); step <= current+skew; step++ {
		if subtle.ConstantTimeCompare([]byte(totp(secret, step)), []byte(code)) == 1 {
			return step, true
		}
	}
	return 0, false
}

// URI is what the QR code of a secret contains, for the apps to read.
func URI(issuer, username, secret string) string {
	// Not url.QueryEscape, as some apps do not take "+" for a space.
	escape := func(s string) string { return strings.ReplaceAll(url.PathEscape(s), "&", "%26") }
	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s", escape(issuer), escape(username), secret, escape(issuer))
}

// Code is what the app of a user gives for a secret made by Begin.
func Code(secret string, at time.Time) (string, error) {
	raw, err := encoding.DecodeString(secret)
	if err != nil {
		return "", err
	}
	return totp(raw, at.Unix()/period), nil
}
