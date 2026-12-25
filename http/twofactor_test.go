package fbhttp

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/asdine/storm/v3"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	"github.com/filebrowser/filebrowser/v2/audit"
	"github.com/filebrowser/filebrowser/v2/auth"
	"github.com/filebrowser/filebrowser/v2/diskcache"
	"github.com/filebrowser/filebrowser/v2/img"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/storage"
	"github.com/filebrowser/filebrowser/v2/storage/bolt"
	"github.com/filebrowser/filebrowser/v2/twofactor"
	"github.com/filebrowser/filebrowser/v2/users"
)

type twoFactorEnv struct {
	*testing.T
	st      *storage.Storage
	handler http.Handler
	ids     map[string]string
}

const testPass = "the same password"

func newTwoFactorEnv(t *testing.T) *twoFactorEnv {
	reset := func() { passwordAttempts, codeAttempts = newAttemptLimiter(), newCodeLimiter() }
	reset()
	t.Cleanup(reset)

	db, err := storm.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	st, err := bolt.NewStorage(db)
	require.NoError(t, err)
	require.NoError(t, st.Settings.Save(&settings.Settings{Key: testKey, AuthMethod: auth.MethodJSONAuth, MinimumPasswordLength: 12}))
	require.NoError(t, st.Auth.Save(&auth.JSONAuth{}))
	require.NoError(t, st.Auth.Save(&auth.ProxyAuth{Header: "X-User"}))
	hash, err := users.HashPwd(testPass)
	require.NoError(t, err)
	e := &twoFactorEnv{T: t, st: st, ids: map[string]string{}}
	for name, user := range map[string]*users.User{
		"admin": {Perm: users.Permissions{Admin: true}}, "bob": {}, "shared": {LockPassword: true},
	} {
		user.Username, user.Password = name, hash
		require.NoError(t, st.Users.Save(user))
		e.ids[name] = strconv.FormatUint(uint64(user.ID), 10)
	}
	st.Audit, err = audit.Open(filepath.Join(t.TempDir(), "audit.db"), audit.DefaultRetention)
	require.NoError(t, err)
	t.Cleanup(func() { st.Audit.Close() })
	e.handler, err = NewHandler(img.New(1), diskcache.NewNoOp(), newMemoryUploadCache(), st, &settings.Server{Root: t.TempDir()},
		fs.FS(fstest.MapFS{"index.html": {}}))
	require.NoError(t, err)
	return e
}

type twoFactorAnswer struct {
	TwoFactor, Challenge, Secret, URI, Token string
	RecoveryCodes                            []string
	newToken, body                           string
}

func (e *twoFactorEnv) do(want int, token, method, target string, body map[string]any) (a twoFactorAnswer) {
	e.Helper()
	data, _ := json.Marshal(body)
	r := httptest.NewRequest(method, target, strings.NewReader(string(data)))
	r.Header.Set("X-Auth", token)
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, r)
	require.Equal(e, want, w.Code, "%s %s: %s", method, target, w.Body)
	_ = json.Unmarshal(w.Body.Bytes(), &a)
	a.newToken, a.body = w.Header().Get("X-New-Token"), w.Body.String()
	return a
}

func (e *twoFactorEnv) login(want int, name string) twoFactorAnswer {
	e.Helper()
	return e.do(want, "", "POST", "/api/login", map[string]any{"username": name, "password": testPass})
}

func (e *twoFactorEnv) code(want int, challenge, code string) twoFactorAnswer {
	e.Helper()
	return e.do(want, "", "POST", "/api/login/2fa", map[string]any{"challenge": challenge, "code": code})
}

func (e *twoFactorEnv) url(name string) string { return "/api/users/" + e.ids[name] + "/2fa" }

func (e *twoFactorEnv) works(token string, want int) {
	e.Helper()
	e.do(want, token, "GET", "/api/resources/", nil)
}

// app gives the code of a secret. As one is good only once, the second time has
// to be for the next period, which is accepted already.
func (e *twoFactorEnv) app(secret string, offset time.Duration) string {
	e.Helper()
	code, err := twofactor.Code(secret, time.Now().Add(offset))
	require.NoError(e, err)
	return code
}

func TestTwoFactorOfTheUser(t *testing.T) {
	e := newTwoFactorEnv(t)
	password := map[string]any{"current_password": testPass}

	bob := e.login(200, "bob").body
	elsewhere := e.login(200, "bob").body
	require.JSONEq(t, `{"enabled":false,"required":false,"recoveryCodes":0}`, e.do(200, bob, "GET", e.url("bob"), nil).body)

	// Only with the password, and not in use until a code is typed.
	e.do(400, bob, "POST", e.url("bob"), map[string]any{"current_password": "wrong"})
	setup := e.do(200, bob, "POST", e.url("bob"), password)
	require.Contains(t, setup.URI, "otpauth://totp/File%20Browser:bob?secret="+setup.Secret)
	e.login(200, "bob")
	e.do(403, bob, "POST", e.url("bob")+"/confirm", map[string]any{"code": "000000"})
	used := e.app(setup.Secret, 0)
	confirmed := e.do(200, bob, "POST", e.url("bob")+"/confirm", map[string]any{"code": used})
	require.Len(t, confirmed.RecoveryCodes, 10)

	// The other sessions end.
	e.works(confirmed.newToken, 200)
	e.works(bob, 401)
	e.works(elsewhere, 401)

	// The password is not enough, and what it gives is not a session.
	first := e.login(401, "bob")
	require.Equal(t, "code", first.TwoFactor)
	require.Empty(t, first.Secret)
	e.works(first.Challenge, 401)
	e.do(401, first.Challenge, "POST", "/api/renew", nil)
	e.code(403, first.Challenge, "")
	e.code(403, first.Challenge, used)
	next := e.app(setup.Secret, 30*time.Second)
	bob = e.code(200, first.Challenge, next).body
	e.works(bob, 200)
	e.code(403, first.Challenge, next)
	e.works(e.code(200, first.Challenge, confirmed.RecoveryCodes[0]).body, 200)
	e.code(403, first.Challenge, confirmed.RecoveryCodes[0])

	// A session cannot be made into a challenge, nor can one be made up.
	e.code(401, bob, confirmed.RecoveryCodes[1])
	e.code(401, "", confirmed.RecoveryCodes[1])
	forged, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, &challenge{UserID: 1, RegisteredClaims: jwt.RegisteredClaims{
		Issuer: challengeIssuer, ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour))}}).SignedString(testKey)
	e.code(401, forged, confirmed.RecoveryCodes[1])

	// Changing the phone or turning it off needs a code too.
	codeAttempts = newCodeLimiter()
	e.do(403, bob, "POST", e.url("bob"), password)
	e.do(403, bob, "DELETE", e.url("bob"), password)
	e.do(403, bob, "PUT", e.url("bob"), password)
	e.do(400, bob, "DELETE", e.url("bob"), map[string]any{"code": confirmed.RecoveryCodes[2]})
	off := e.do(200, bob, "DELETE", e.url("bob"), map[string]any{"current_password": testPass, "code": confirmed.RecoveryCodes[2]})
	e.works(off.newToken, 200)
	e.works(bob, 401)
	e.code(401, first.Challenge, confirmed.RecoveryCodes[3])
	e.login(200, "bob")

	var details []string
	events, _, err := e.st.Audit.Search(audit.Query{})
	require.NoError(t, err)
	for _, event := range events {
		require.Equal(t, "bob", event.User)
		details = append(details, string(event.Action)+" "+string(event.Result)+" "+event.Detail)
	}
	require.Contains(t, details, "userEdit ok twoFactorOn")
	require.Contains(t, details, "userEdit ok twoFactorOff")
	require.Contains(t, details, "login denied wrongCode")
	require.Contains(t, details, "login ok recoveryCode")
	require.NotContains(t, details, "login denied ")
}

func TestTwoFactorByTheAdmin(t *testing.T) {
	e := newTwoFactorEnv(t)
	admin, bob := e.login(200, "admin").body, e.login(200, "bob").body
	require200 := func(name string, required bool) {
		t.Helper()
		e.do(200, admin, "PUT", e.url(name), map[string]any{"current_password": testPass, "required": required})
	}
	e.do(400, admin, "PUT", e.url("bob"), map[string]any{"required": true})
	e.do(403, bob, "PUT", e.url("bob"), map[string]any{"current_password": testPass, "required": true})
	e.do(403, bob, "GET", e.url("admin"), nil)
	e.do(403, bob, "GET", "/api/users/2fa", nil)
	e.do(404, admin, "GET", "/api/users/99/2fa", nil)
	e.do(403, admin, "POST", e.url("bob"), map[string]any{"current_password": testPass})

	// Whoever does not have it is logged out, and sets it up to log in.
	require200("bob", true)
	e.works(bob, 401)
	first := e.login(401, "bob")
	require.Equal(t, "setup", first.TwoFactor)
	e.code(403, first.Challenge, "000000")
	done := e.code(200, first.Challenge, e.app(first.Secret, 0))
	require.Len(t, done.RecoveryCodes, 10)
	e.works(done.Token, 200)
	e.code(401, first.Challenge, e.app(first.Secret, 30*time.Second))
	require.Equal(t, "code", e.login(401, "bob").TwoFactor)
	require.Equal(t, `{"`+e.ids["bob"]+`":{"enabled":true,"required":true,"recoveryCodes":10}}`, e.do(200, admin, "GET", "/api/users/2fa", nil).body)

	// The user cannot turn it off, but can once it is optional.
	off := map[string]any{"current_password": testPass, "code": done.RecoveryCodes[0]}
	e.do(403, done.Token, "DELETE", e.url("bob"), off)
	require200("bob", false)
	e.works(done.Token, 200)
	e.do(200, done.Token, "DELETE", e.url("bob"), off)
	e.login(200, "bob")

	// The administrator can reset it without the code of the user.
	require200("bob", true)
	first = e.login(401, "bob")
	done = e.code(200, first.Challenge, e.app(first.Secret, 0))
	e.do(400, admin, "DELETE", e.url("bob"), nil)
	e.do(200, admin, "DELETE", e.url("bob"), map[string]any{"current_password": testPass})
	e.works(done.Token, 401)
	require.Equal(t, "setup", e.login(401, "bob").TwoFactor)

	// Nothing about it is among the users, and it goes away with them.
	list := e.do(200, admin, "GET", "/api/users", nil).body
	require.NotContains(t, strings.ToLower(list), "secret")
	require.NotContains(t, strings.ToLower(list), "recovery")
	e.do(200, admin, "DELETE", "/api/users/"+e.ids["bob"], map[string]any{"current_password": testPass})
	require.Equal(t, "{}", e.do(200, admin, "GET", "/api/users/2fa", nil).body)

	// Nobody using a shared account can lock out the others.
	shared := e.login(200, "shared").body
	e.do(403, shared, "POST", e.url("shared"), map[string]any{"current_password": testPass})
	require200("shared", true)
	e.login(401, "shared")
}

func TestTwoFactorAttemptsAreLimited(t *testing.T) {
	e := newTwoFactorEnv(t)
	bob := e.login(200, "bob").body
	setup := e.do(200, bob, "POST", e.url("bob"), map[string]any{"current_password": testPass})
	e.do(200, bob, "POST", e.url("bob")+"/confirm", map[string]any{"code": e.app(setup.Secret, 0)})
	for range 5 {
		// Logging in again does not give more.
		e.code(403, e.login(401, "bob").Challenge, "000000")
	}
	e.code(429, e.login(401, "bob").Challenge, e.app(setup.Secret, 30*time.Second))
}

// With the other methods, whoever authenticates the user is in charge of it.
func TestTwoFactorIsOnlyForPasswords(t *testing.T) {
	e := newTwoFactorEnv(t)
	id, _ := strconv.ParseUint(e.ids["bob"], 10, 0)
	require.NoError(t, e.st.TwoFactor.Require(uint(id), true))
	set, err := e.st.Settings.Get()
	require.NoError(t, err)
	set.AuthMethod = auth.MethodProxyAuth
	require.NoError(t, e.st.Settings.Save(set))

	r := httptest.NewRequest("POST", "/api/login", http.NoBody)
	r.Header.Set("X-User", "bob")
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, r)
	require.Equal(t, 200, w.Code, w.Body)
	e.works(w.Body.String(), 200)
	e.do(404, w.Body.String(), "GET", e.url("bob"), nil)
}
