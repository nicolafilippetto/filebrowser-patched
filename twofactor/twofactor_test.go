package twofactor

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The values in the appendix B of RFC 6238, with the last 6 digits of each.
func TestTOTP(t *testing.T) {
	for seconds, want := range map[int64]string{
		59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130",
	} {
		require.Equal(t, want, totp([]byte("12345678901234567890"), seconds/period), seconds)
	}
}

func TestURI(t *testing.T) {
	require.Equal(t, "otpauth://totp/My%20%26%20Files:a%2Fb%3Fc?secret=ABC&issuer=My%20%26%20Files", URI("My & Files", "a/b?c", "ABC"))
}

type memory map[uint]TwoFactor

func (m memory) All() (all []*TwoFactor, err error) {
	for _, t := range m {
		all = append(all, &t)
	}
	return all, nil
}
func (m memory) Get(id uint) (*TwoFactor, error) {
	if t, ok := m[id]; ok {
		t.Recovery = append([][]byte(nil), t.Recovery...)
		return &t, nil
	}
	return nil, nil
}
func (m memory) Save(t *TwoFactor) error { m[t.UserID] = *t; return nil }
func (m memory) Delete(id uint) error    { delete(m, id); return nil }

func TestStorage(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := NewStorage(memory{})
	s.now = func() time.Time { return now }
	codeOf := func(secret string, offset time.Duration) string {
		raw, err := encoding.DecodeString(secret)
		require.NoError(t, err)
		return totp(raw, now.Add(offset).Unix()/period)
	}
	wrong := func(code string) {
		t.Helper()
		_, err := s.Verify(1, code)
		require.ErrorIs(t, err, ErrWrongCode)
	}
	session := func() string {
		id, err := s.Session(1)
		require.NoError(t, err)
		return id
	}
	status := func() Status {
		st, err := s.Status(1)
		require.NoError(t, err)
		return st
	}

	require.Equal(t, Status{}, status())
	require.Empty(t, session())
	for _, code := range []string{"", "000000"} {
		wrong(code)
		_, err := s.Confirm(1, code)
		require.ErrorIs(t, err, ErrWrongCode)
	}
	require.NoError(t, s.Require(1, true))
	require.Equal(t, Status{Required: true}, status())
	require.Equal(t, "required", session())

	// It is not in use until it is confirmed.
	secret, err := s.Begin(1)
	require.NoError(t, err)
	wrong(codeOf(secret, 0))
	require.False(t, status().Enabled)
	recovery, err := s.Confirm(1, codeOf(secret, 0)[:3]+" "+codeOf(secret, 0)[3:])
	require.NoError(t, err)
	require.Len(t, recovery, 10)
	require.Equal(t, Status{Enabled: true, Required: true, RecoveryCodes: 10}, status())
	first := session()

	// Each code works once, nor does an older one, within a period of the clock.
	wrong(codeOf(secret, 0))
	wrong(codeOf(secret, -period*time.Second))
	wrong(codeOf(secret, 2*period*time.Second))
	_, err = s.Verify(1, codeOf(secret, period*time.Second))
	require.NoError(t, err)
	wrong(codeOf(secret, period*time.Second))
	now = now.Add(time.Hour)
	wrong(codeOf(secret, -2*period*time.Second))
	_, err = s.Verify(1, codeOf(secret, -period*time.Second))
	require.NoError(t, err)

	// So do the recovery codes, however they are typed.
	used, err := s.Verify(1, " "+strings.ToUpper(strings.ReplaceAll(recovery[3], "-", " ")))
	require.NoError(t, err)
	require.True(t, used)
	wrong(recovery[3])
	require.Equal(t, 9, status().RecoveryCodes)
	for _, code := range append(recovery, secret) {
		require.NotContains(t, first, code)
	}

	// Changing the phone keeps the old one until the new one is confirmed.
	other, err := s.Begin(1)
	require.NoError(t, err)
	now = now.Add(time.Hour)
	_, err = s.Verify(1, codeOf(secret, 0))
	require.NoError(t, err)
	require.Equal(t, first, session())
	_, err = s.Confirm(1, codeOf(other, 0))
	require.NoError(t, err)
	require.NotEqual(t, first, session())
	now = now.Add(time.Hour)
	wrong(codeOf(secret, 0))
	wrong(recovery[4])

	// Only one of many at the same time.
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := s.Verify(1, codeOf(other, 0)); err == nil {
				accepted.Add(1)
			} else if !errors.Is(err, ErrWrongCode) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	require.EqualValues(t, 1, accepted.Load())

	require.NoError(t, s.Reset(1))
	require.Equal(t, Status{Required: true}, status())
	now = now.Add(time.Hour)
	wrong(codeOf(other, 0))
	all, err := s.All()
	require.NoError(t, err)
	require.Equal(t, map[uint]Status{1: {Required: true}}, all)
	require.NoError(t, s.Delete(1))
	require.Equal(t, Status{}, status())
}
