package fbhttp

import (
	"crypto/sha256"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Failed attempts at guessing a password that are allowed in attemptWindow.
const (
	attemptWindow = 15 * time.Minute

	// maxAttemptsPerPair applies to one client trying one account.
	maxAttemptsPerPair = 10
	// maxAttemptsPerClient applies to one client, whatever the account. It is
	// wider because a whole office may share the same address.
	maxAttemptsPerClient = 100
	// maxAttemptsPerAccount applies to one account, whatever the client, so that
	// changing address does not give more attempts. It does not concern clients
	// that logged into that account before: nobody can lock its owner out.
	maxAttemptsPerAccount = 100

	// knownClientTime is how long a client is remembered after logging in.
	knownClientTime = 30 * 24 * time.Hour

	// maxTrackedAttempts bounds the memory used, whatever is thrown at us.
	maxTrackedAttempts = 100_000
)

type attemptKey [sha256.Size]byte

func newAttemptKey(parts ...string) attemptKey {
	return sha256.Sum256([]byte(strings.Join(parts, "\x00")))
}

type attemptCount struct {
	n       int
	expires time.Time
}

// attemptLimiter counts the failed attempts at guessing a password. It lives in
// memory: restarting File Browser forgets them.
type attemptLimiter struct {
	// perPair and perAccount are maxAttemptsPerPair and maxAttemptsPerAccount,
	// unless what is guessed needs others.
	perPair, perAccount int

	mu     sync.Mutex
	now    func() time.Time
	counts map[attemptKey]attemptCount
	known  map[attemptKey]time.Time
}

func newAttemptLimiter() *attemptLimiter {
	return &attemptLimiter{
		perPair:    maxAttemptsPerPair,
		perAccount: maxAttemptsPerAccount,

		now:    time.Now,
		counts: map[attemptKey]attemptCount{},
		known:  map[attemptKey]time.Time{},
	}
}

// passwordAttempts is shared by everything that checks a password.
var passwordAttempts = newAttemptLimiter()

// attempt is a password check that was allowed to take place.
type attempt struct {
	limiter               *attemptLimiter
	pair, client, account attemptKey
}

// begin asks to check a password for the account, whose kind tells a user from
// a share. The attempt counts as failed until succeeded is called, so that many
// simultaneous ones cannot go past the limits. When it is refused, it returns
// how long to wait.
func (l *attemptLimiter) begin(r *http.Request, kind, name string) (*attempt, time.Duration) {
	addr := addressGroup(clientAddress(r))
	a := &attempt{
		limiter: l,
		pair:    newAttemptKey("pair", kind, name, addr),
		client:  newAttemptKey("client", addr),
		account: newAttemptKey("account", kind, name),
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()

	var wait time.Duration
	check := func(key attemptKey, limit int) {
		if c := l.counts[key]; c.n >= limit && now.Before(c.expires) {
			wait = max(wait, c.expires.Sub(now))
		}
	}
	check(a.pair, l.perPair)
	check(a.client, maxAttemptsPerClient)
	if !now.Before(l.known[a.pair]) {
		check(a.account, l.perAccount)
	}
	if wait > 0 {
		return nil, wait
	}

	for _, key := range []attemptKey{a.pair, a.client, a.account} {
		c := l.counts[key]
		if !now.Before(c.expires) {
			makeRoom(l.counts, func(c attemptCount) bool { return !now.Before(c.expires) })
			c = attemptCount{expires: now.Add(attemptWindow)}
		}
		c.n++
		l.counts[key] = c
	}
	return a, 0
}

// succeeded takes back an attempt, as the password was right.
func (a *attempt) succeeded() {
	l := a.limiter
	l.mu.Lock()
	defer l.mu.Unlock()

	delete(l.counts, a.pair)
	for _, key := range []attemptKey{a.client, a.account} {
		if c, ok := l.counts[key]; ok && c.n > 0 {
			c.n--
			l.counts[key] = c
		}
	}

	now := l.now()
	if _, ok := l.known[a.pair]; !ok {
		makeRoom(l.known, func(until time.Time) bool { return !now.Before(until) })
	}
	l.known[a.pair] = now.Add(knownClientTime)
}

// makeRoom keeps m under maxTrackedAttempts, dropping what expired first and
// then a part of the rest, so that it does not have to run every time.
func makeRoom[V any](m map[attemptKey]V, expired func(V) bool) {
	if len(m) < maxTrackedAttempts {
		return
	}
	for k, v := range m {
		if expired(v) {
			delete(m, k)
		}
	}
	for k := range m {
		if len(m) < maxTrackedAttempts*9/10 {
			return
		}
		delete(m, k)
	}
}

// tooManyAttempts answers to an attempt that was refused.
func tooManyAttempts(w http.ResponseWriter, wait time.Duration) (int, error) {
	w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
	return http.StatusTooManyRequests, nil
}

// clientAddress returns the address of the client, for the limits and the log. The headers set by a
// reverse proxy are only considered when the connection comes from a private
// address, as anyone else could make them up. For the same reason, the address
// is the last one of X-Forwarded-For, which was added by the closest proxy: the
// ones before it are whatever the client sent.
func clientAddress(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	remote, err := netip.ParseAddr(host)
	if err != nil {
		// Such as a unix socket, which only something local can connect to.
		remote = netip.IPv6Loopback()
	}

	if !isPrivateAddress(remote) {
		return remote
	}

	last := remote
	forwarded := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(forwarded) - 1; i >= 0; i-- {
		addr, err := netip.ParseAddr(strings.TrimSpace(forwarded[i]))
		if err != nil {
			break
		}
		last = addr
		if !isPrivateAddress(addr) {
			break
		}
	}
	if last == remote {
		if addr, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("X-Real-Ip"))); err == nil {
			last = addr
		}
	}
	return last
}

func isPrivateAddress(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast()
}

// addressGroup returns the IPv4 address, or the /64 network of an IPv6 one,
// since a single customer is given at least that many.
func addressGroup(addr netip.Addr) string {
	addr = addr.Unmap().WithZone("")
	if addr.Is6() {
		if prefix, err := addr.Prefix(64); err == nil {
			return prefix.String()
		}
	}
	return addr.String()
}
