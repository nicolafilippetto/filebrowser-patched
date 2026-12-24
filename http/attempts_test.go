package fbhttp

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	fbAuth "github.com/filebrowser/filebrowser/v2/auth"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/share"
	"github.com/filebrowser/filebrowser/v2/users"
)

func requestFrom(remote string, headers ...string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/", http.NoBody)
	r.RemoteAddr = remote
	for i := 0; i < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	return r
}

func TestClientAddress(t *testing.T) {
	t.Parallel()
	const xff = "X-Forwarded-For"

	for name, tc := range map[string]struct {
		req  *http.Request
		want string
	}{
		"direct":                          {requestFrom("203.0.113.5:1234"), "203.0.113.5"},
		"direct with made up headers":     {requestFrom("203.0.113.5:1234", xff, "198.51.100.1", "X-Real-Ip", "198.51.100.2"), "203.0.113.5"},
		"proxy":                           {requestFrom("172.18.0.2:1234", xff, "203.0.113.5"), "203.0.113.5"},
		"proxy with a made up address":    {requestFrom("172.18.0.2:1234", xff, "198.51.100.1, 203.0.113.5"), "203.0.113.5"},
		"proxy adding a second header":    {requestFrom("172.18.0.2:1234", xff, "198.51.100.1", xff, "203.0.113.5"), "203.0.113.5"},
		"two private proxies":             {requestFrom("127.0.0.1:1234", xff, "203.0.113.5, 10.0.0.3"), "203.0.113.5"},
		"client in the LAN":               {requestFrom("172.18.0.2:1234", xff, "192.168.1.20"), "192.168.1.20"},
		"proxy with garbage":              {requestFrom("172.18.0.2:1234", xff, "203.0.113.5, unknown"), "172.18.0.2"},
		"proxy with X-Real-Ip":            {requestFrom("172.18.0.2:1234", "X-Real-Ip", "203.0.113.5"), "203.0.113.5"},
		"unix socket":                     {requestFrom("@", xff, "203.0.113.5"), "203.0.113.5"},
		"IPv6 is grouped by network":      {requestFrom("[2001:db8:1:2:3:4:5:6]:1234"), "2001:db8:1:2::/64"},
		"IPv4 mapped in IPv6 is the same": {requestFrom("[::ffff:203.0.113.5]:1234"), "203.0.113.5"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := addressGroup(clientAddress(tc.req)); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAttemptLimiter(t *testing.T) {
	t.Parallel()

	setup := func() (*attemptLimiter, *time.Time) {
		l := newAttemptLimiter()
		now := time.Now()
		l.now = func() time.Time { return now }
		return l, &now
	}
	ip := func(i int) *http.Request {
		return requestFrom("203.0." + strconv.Itoa(i/250) + "." + strconv.Itoa(i%250) + ":1")
	}
	fail := func(t *testing.T, l *attemptLimiter, r *http.Request, name string, times int) {
		t.Helper()
		for i := range times {
			if a, _ := l.begin(r, "user", name); a == nil {
				t.Fatalf("attempt %d was refused", i+1)
			}
		}
	}
	refused := func(t *testing.T, l *attemptLimiter, r *http.Request, name string, want bool) {
		t.Helper()
		a, wait := l.begin(r, "user", name)
		if (a == nil) != want {
			t.Fatalf("refused = %v, want %v", a == nil, want)
		}
		if want && (wait <= 0 || wait > attemptWindow) {
			t.Fatalf("unexpected wait: %v", wait)
		}
	}

	t.Run("one client on one account", func(t *testing.T) {
		t.Parallel()
		l, now := setup()
		fail(t, l, ip(1), "bob", maxAttemptsPerPair)
		refused(t, l, ip(1), "bob", true)
		refused(t, l, ip(1), "ann", false)
		refused(t, l, ip(2), "bob", false)
		*now = now.Add(attemptWindow)
		refused(t, l, ip(1), "bob", false)
	})

	t.Run("success starts over", func(t *testing.T) {
		t.Parallel()
		l, _ := setup()
		for range 3 * maxAttemptsPerClient {
			a, _ := l.begin(ip(1), "user", "bob")
			if a == nil {
				t.Fatal("a good password was refused")
			}
			a.succeeded()
		}
		fail(t, l, ip(1), "bob", maxAttemptsPerPair)
		refused(t, l, ip(1), "bob", true)
	})

	t.Run("one client on many accounts", func(t *testing.T) {
		t.Parallel()
		l, _ := setup()
		for i := range maxAttemptsPerClient {
			fail(t, l, ip(1), "user"+strconv.Itoa(i), 1)
		}
		refused(t, l, ip(1), "bob", true)
		refused(t, l, ip(2), "bob", false)
	})

	t.Run("many clients cannot lock the owner out", func(t *testing.T) {
		t.Parallel()
		l, _ := setup()
		a, _ := l.begin(ip(1), "user", "bob")
		a.succeeded()
		for i := range maxAttemptsPerAccount {
			fail(t, l, ip(i+2), "bob", 1)
		}
		refused(t, l, ip(500), "bob", true)
		refused(t, l, ip(1), "bob", false)
	})

	t.Run("memory is bounded", func(t *testing.T) {
		t.Parallel()
		l, _ := setup()
		for i := range maxTrackedAttempts {
			l.begin(ip(i%50_000), "user", strconv.Itoa(i))
		}
		if n := len(l.counts); n > maxTrackedAttempts {
			t.Errorf("%d entries are kept", n)
		}
	})
}

// TestLoginLimit covers the login, the confirmation of the current password and
// the one of a share.
func TestLoginLimit(t *testing.T) {
	t.Parallel()
	perm := users.Permissions{Share: true, Download: true}
	st, server := scopedUserStorage(t, t.TempDir(), perm, testKey), &settings.Server{}
	hash, err := users.HashPwd("a good password")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Settings.Save(&settings.Settings{Key: testKey, AuthMethod: fbAuth.MethodJSONAuth, MinimumPasswordLength: 1}); err != nil {
		t.Fatal(err)
	}
	if err := st.Auth.Save(&fbAuth.JSONAuth{}); err != nil {
		t.Fatal(err)
	}
	user := &users.User{Username: "limited", Password: hash, Scope: "/", Perm: perm}
	if err := st.Users.Save(user); err != nil {
		t.Fatal(err)
	}
	if err := st.Share.Save(&share.Link{Hash: "limited", Path: "/", UserID: user.ID, PasswordHash: hash, Token: "tk"}); err != nil {
		t.Fatal(err)
	}

	send := func(fn handleFunc, prefix, path, remote, body string, headers ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.RemoteAddr = remote
		for i := 0; i < len(headers); i += 2 {
			r.Header.Set(headers[i], headers[i+1])
		}
		w := httptest.NewRecorder()
		handle(fn, prefix, st, server).ServeHTTP(w, r)
		return w
	}
	login := func(remote, password string) *httptest.ResponseRecorder {
		return send(loginHandler(time.Hour), "", "/api/login", remote, `{"username":"limited","password":"`+password+`"}`)
	}
	openShare := func(remote, password, query string) *httptest.ResponseRecorder {
		return send(publicShareHandler, "/api/public/share/", "/api/public/share/limited"+query, remote, "", "X-SHARE-PASSWORD", password)
	}
	check := func(what string, w *httptest.ResponseRecorder, want int) {
		t.Helper()
		if w.Code != want {
			t.Fatalf("%s: got %d, want %d", what, w.Code, want)
		}
		if (w.Header().Get("Retry-After") != "") != (want == http.StatusTooManyRequests) {
			t.Fatalf("%s: unexpected Retry-After %q", what, w.Header().Get("Retry-After"))
		}
	}

	for range maxAttemptsPerPair {
		check("bad login", login("192.0.2.10:1", "bad"), http.StatusForbidden)
		check("bad share password", openShare("192.0.2.10:1", "bad", ""), http.StatusUnauthorized)
	}
	check("login over the limit", login("192.0.2.10:2", "a good password"), http.StatusTooManyRequests)
	check("share over the limit", openShare("192.0.2.10:2", "a good password", ""), http.StatusTooManyRequests)
	check("asking for the share password", openShare("192.0.2.10:2", "", ""), http.StatusUnauthorized)
	check("share token", openShare("192.0.2.10:2", "", "?token=tk"), http.StatusOK)
	check("login from elsewhere", login("192.0.2.11:1", "a good password"), http.StatusOK)
	check("share from elsewhere", openShare("192.0.2.11:1", "a good password", ""), http.StatusOK)

	d := &data{user: user}
	for i := range maxAttemptsPerPair + 1 {
		want := http.StatusBadRequest
		if i == maxAttemptsPerPair {
			want = http.StatusTooManyRequests
		}
		if status, _ := checkCurrentPassword(httptest.NewRecorder(), requestFrom("192.0.2.12:1"), d, "bad"); status != want {
			t.Fatalf("confirmation %d: got %d, want %d", i+1, status, want)
		}
	}
}
