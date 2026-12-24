package fbhttp

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/filebrowser/filebrowser/v2/diskcache"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/share"
	"github.com/filebrowser/filebrowser/v2/storage"
	"github.com/filebrowser/filebrowser/v2/users"
)

// Regression tests for the advisories that were published after the last
// upstream release, and for the sessions that could not be ended (#5216).

var testKey = []byte("test-signing-key")

func writeTree(t *testing.T, root string, content map[string]string) {
	t.Helper()
	for name, data := range content {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func serve(st *storage.Storage, server *settings.Server, fn handleFunc, method, target, token string, body io.Reader, headers ...string) *httptest.ResponseRecorder {
	req, _ := http.NewRequest(method, target, body)
	if token != "" {
		req.Header.Set("X-Auth", token)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	handle(fn, "", st, server).ServeHTTP(rec, req)
	return rec
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// GHSA-c4fr-5f24-4wrj
func TestFailedUploadDoesNotDelete(t *testing.T) {
	perm := users.Permissions{Create: true, Modify: true}
	token := signToken(t, perm, testKey)
	post := resourcePostHandler(diskcache.NewNoOp())

	t.Run("directory", func(t *testing.T) {
		scope := t.TempDir()
		writeTree(t, scope, map[string]string{"dir/keep.txt": "keep"})
		st := scopedUserStorage(t, scope, perm, testKey)
		rec := serve(st, &settings.Server{}, post, http.MethodPost, "/dir?override=true", token, strings.NewReader("x"))
		if !exists(filepath.Join(scope, "dir", "keep.txt")) {
			t.Fatalf("VULNERABLE: directory deleted (status %d)", rec.Code)
		}
		if rec.Code != http.StatusBadRequest {
			t.Errorf("status = %d; want 400", rec.Code)
		}
	})

	t.Run("file the upload did not open", func(t *testing.T) {
		scope := t.TempDir()
		writeTree(t, scope, map[string]string{"a.txt": "keep"})
		st := scopedUserStorage(t, scope, perm, testKey)
		if err := st.Settings.Save(&settings.Settings{Key: testKey, Commands: map[string][]string{
			"before_upload": {"filebrowser-hook-command-that-does-not-exist"},
		}}); err != nil {
			t.Fatal(err)
		}
		serve(st, &settings.Server{EnableExec: true}, post, http.MethodPost, "/a.txt?override=true", token, strings.NewReader("x"))
		if data, _ := os.ReadFile(filepath.Join(scope, "a.txt")); string(data) != "keep" {
			t.Fatalf("file lost to an upload that never started: %q", data)
		}
	})

	t.Run("partial file is still cleaned up", func(t *testing.T) {
		scope := t.TempDir()
		st := scopedUserStorage(t, scope, perm, testKey)
		body := io.MultiReader(strings.NewReader("partial"), failingReader{})
		serve(st, &settings.Server{}, post, http.MethodPost, "/new.txt", token, body)
		if exists(filepath.Join(scope, "new.txt")) {
			t.Error("partial upload left behind")
		}
	})
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

// GHSA-448h-jr2h-3vhp
func TestSubtitleSizeIsBounded(t *testing.T) {
	scope := t.TempDir()
	for _, name := range []string{"big.srt", "big.ass", "big.ssa"} {
		writeTree(t, scope, map[string]string{name: ""})
		if err := os.Truncate(filepath.Join(scope, name), maxSubtitleSize+1); err != nil {
			t.Fatal(err)
		}
	}
	perm := users.Permissions{Download: true}
	st := scopedUserStorage(t, scope, perm, testKey)
	for _, name := range []string{"/big.srt", "/big.ass", "/big.ssa"} {
		rec := serve(st, &settings.Server{}, subtitleHandler, http.MethodGet, name, signToken(t, perm, testKey), http.NoBody)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("%s = %d; want 413", name, rec.Code)
		}
	}
}

// GHSA-39cx-23x9-5c8p
func TestCommandsAreRefusedBeforeUpgrading(t *testing.T) {
	for name, tc := range map[string]struct {
		enabled bool
		perm    users.Permissions
	}{
		"not enabled":   {false, users.Permissions{Execute: true}},
		"no permission": {true, users.Permissions{}},
	} {
		t.Run(name, func(t *testing.T) {
			st := scopedUserStorage(t, t.TempDir(), tc.perm, testKey)
			srv := httptest.NewServer(handle(commandsHandler, "", st, &settings.Server{EnableExec: tc.enabled}))
			defer srv.Close()
			req, _ := http.NewRequest(http.MethodGet, srv.URL+"/", http.NoBody)
			for k, v := range map[string]string{
				"X-Auth": signToken(t, tc.perm, testKey), "Connection": "Upgrade", "Upgrade": "websocket",
				"Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
			} {
				req.Header.Set(k, v)
			}
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != http.StatusForbidden {
				t.Errorf("status = %d; want 403", res.StatusCode)
			}
		})
	}
}

// GHSA-7w29-q235-57m9
func TestRulesApplyToSymlinkTargets(t *testing.T) {
	perm := users.Permissions{Create: true, Modify: true, Rename: true, Delete: true, Download: true, Share: true}
	token := signToken(t, perm, testKey)

	setup := func(t *testing.T) (string, *storage.Storage) {
		scope := t.TempDir()
		writeTree(t, scope, map[string]string{
			"data/secret/s.txt": "SECRET", "data/public.txt": "public", "ok/file.txt": "ok",
		})
		for link, target := range map[string]string{
			"alias": "data/secret", "s.lnk": "data/secret/s.txt", "all": "data", "ok/fine": "../data/public.txt",
			"pending": "data/secret/new.txt",
		} {
			if err := os.Symlink(target, filepath.Join(scope, filepath.FromSlash(link))); err != nil {
				t.Skipf("cannot create symlink: %v", err)
			}
		}
		return scope, denyRuleStorage(t, scope, "/data/secret", perm, testKey)
	}

	t.Run("read", func(t *testing.T) {
		_, st := setup(t)
		for path, want := range map[string]int{
			"/alias/s.txt": 403, "/s.lnk": 403, "/all/secret/s.txt": 403, "/data/secret/s.txt": 403,
			"/all/public.txt": 200, "/ok/fine": 200, "/ok/file.txt": 200,
		} {
			if rec := serve(st, &settings.Server{}, rawHandler, http.MethodGet, path, token, http.NoBody); rec.Code != want {
				t.Errorf("GET %s = %d; want %d", path, rec.Code, want)
			}
		}
	})

	t.Run("write", func(t *testing.T) {
		scope, st := setup(t)
		for _, path := range []string{"/s.lnk", "/alias/s.txt", "/alias/new.txt", "/pending"} {
			serve(st, &settings.Server{}, resourcePostHandler(diskcache.NewNoOp()), http.MethodPost, path+"?override=true", token, strings.NewReader("evil"))
		}
		if data, _ := os.ReadFile(filepath.Join(scope, "data/secret/s.txt")); string(data) != "SECRET" {
			t.Errorf("VULNERABLE: denied file overwritten: %q", data)
		}
		if exists(filepath.Join(scope, "data/secret/new.txt")) {
			t.Error("VULNERABLE: file created in a denied directory")
		}
	})

	t.Run("copy", func(t *testing.T) {
		scope, st := setup(t)
		serve(st, &settings.Server{}, resourcePatchHandler(diskcache.NewNoOp()), http.MethodPatch, "/all?action=copy&destination=/stolen", token, http.NoBody)
		if exists(filepath.Join(scope, "stolen/secret/s.txt")) {
			t.Error("VULNERABLE: denied directory copied through a link to its parent")
		}
	})

	t.Run("public share", func(t *testing.T) {
		scope, st := setup(t)
		if err := os.Symlink("secret/s.txt", filepath.Join(scope, "data/inner")); err != nil {
			t.Fatal(err)
		}
		if err := st.Share.Save(&share.Link{Hash: "h", Path: "/data", UserID: 1}); err != nil {
			t.Fatal(err)
		}
		if rec := serve(st, &settings.Server{}, publicDlHandler, http.MethodGet, "h/inner", "", http.NoBody); rec.Code != http.StatusForbidden {
			t.Errorf("VULNERABLE: GET h/inner = %d %q; want 403", rec.Code, rec.Body)
		}
		if rec := serve(st, &settings.Server{}, publicDlHandler, http.MethodGet, "h/public.txt", "", http.NoBody); rec.Code != http.StatusOK {
			t.Errorf("GET h/public.txt = %d; want 200", rec.Code)
		}
	})
}

// GHSA-r6pg-pg54-rcr5 and GHSA-m8v4-4w34-rrvf
func TestSharesDoNotOutliveTheirFile(t *testing.T) {
	perm := users.Permissions{Create: true, Rename: true, Delete: true, Download: true, Share: true}
	del := resourceDeleteHandler(diskcache.NewNoOp())
	patch := resourcePatchHandler(diskcache.NewNoOp())

	// The user making the request (1) has the whole root, the owner of the
	// shares (2) only a directory of it.
	setup := func(t *testing.T) (*storage.Storage, *settings.Server) {
		root := t.TempDir()
		writeTree(t, root, map[string]string{"bob/a.txt": "a", "bob/dir/b.txt": "b", "bob/dir2/c.txt": "c"})
		st := scopedUserStorage(t, root, perm, testKey)
		st.Users = st.Users.(*customFSUser).Store
		if err := st.Users.Save(&users.User{Username: "bob", Password: "pw", Scope: "/bob", Perm: perm}); err != nil {
			t.Fatal(err)
		}
		for hash, path := range map[string]string{"a": "/a.txt", "b": "/dir/b.txt", "c": "/dir2/c.txt"} {
			if err := st.Share.Save(&share.Link{Hash: hash, Path: path, UserID: 2}); err != nil {
				t.Fatal(err)
			}
		}
		return st, &settings.Server{Root: root}
	}

	for name, tc := range map[string]struct {
		handler        handleFunc
		method, target string
		gone           string
	}{
		"delete file":      {del, http.MethodDelete, "/bob/a.txt", "a"},
		"delete directory": {del, http.MethodDelete, "/bob/dir/", "b"},
		"rename file":      {patch, http.MethodPatch, "/bob/a.txt?action=rename&destination=/bob/z.txt", "a"},
		"rename directory": {patch, http.MethodPatch, "/bob/dir?action=rename&destination=/bob/dir9", "b"},
		"copy":             {patch, http.MethodPatch, "/bob/a.txt?action=copy&destination=/bob/z.txt", ""},
		"failed rename":    {patch, http.MethodPatch, "/bob/a.txt?action=rename&destination=/bob/dir/b.txt", ""},
	} {
		t.Run(name, func(t *testing.T) {
			st, server := setup(t)
			serve(st, server, tc.handler, tc.method, tc.target, signToken(t, perm, testKey), http.NoBody)
			for _, hash := range []string{"a", "b", "c"} {
				_, err := st.Share.GetByHash(hash)
				if hash == tc.gone && err == nil {
					t.Errorf("VULNERABLE: share %s is still there", hash)
				}
				if hash != tc.gone && err != nil {
					t.Errorf("share %s should have been kept: %v", hash, err)
				}
			}
		})
	}
}

// Dropping several expired shares at once used to panic.
func TestListingManyExpiredShares(t *testing.T) {
	perm := users.Permissions{Download: true, Share: true}
	st := scopedUserStorage(t, t.TempDir(), perm, testKey)
	for _, l := range []*share.Link{
		{Hash: "1", Path: "/a", UserID: 1, Expire: 1}, {Hash: "2", Path: "/a", UserID: 1, Expire: 1},
		{Hash: "3", Path: "/a", UserID: 1}, {Hash: "4", Path: "/a", UserID: 1, Expire: 1},
		{Hash: "5", Path: "/a", UserID: 1, Expire: 1}, {Hash: "6", Path: "/a", UserID: 1, Expire: time.Now().Add(time.Hour).Unix()},
	} {
		if err := st.Share.Save(l); err != nil {
			t.Fatal(err)
		}
	}
	links, err := st.Share.FindByUserID(1)
	if err != nil || len(links) != 2 || links[0].Hash != "3" || links[1].Hash != "6" {
		t.Fatalf("got %d links, err %v; want 3 and 6", len(links), err)
	}
}

// GHSA-4r8p-gqj2-mwgm
func TestConcurrentTusPatchesAreSerialized(t *testing.T) {
	scope := t.TempDir()
	perm := users.Permissions{Create: true}
	st := scopedUserStorage(t, scope, perm, testKey)
	token := signToken(t, perm, testKey)
	cache := newMemoryUploadCache()
	t.Cleanup(cache.Close)
	if rec := serve(st, &settings.Server{}, tusPostHandler(cache), http.MethodPost, "/f", token, http.NoBody, "Upload-Length", "4"); rec.Code != http.StatusCreated {
		t.Fatalf("POST = %d", rec.Code)
	}

	var wg sync.WaitGroup
	codes := make([]int, 5)
	for i := range codes {
		wg.Go(func() {
			body := io.MultiReader(slowReader{}, strings.NewReader("data"))
			codes[i] = serve(st, &settings.Server{}, tusPatchHandler(cache), http.MethodPatch, "/f", token, body,
				"Content-Type", "application/offset+octet-stream", "Upload-Offset", "0").Code
		})
	}
	wg.Wait()

	if data, _ := os.ReadFile(filepath.Join(scope, "f")); string(data) != "data" {
		t.Fatalf("VULNERABLE: file is %q, declared 4 bytes (statuses %v)", data, codes)
	}
	if len(activeUploads.locks) != 0 {
		t.Errorf("%d locks were leaked", len(activeUploads.locks))
	}
}

type slowReader struct{}

func (slowReader) Read([]byte) (int, error) {
	time.Sleep(50 * time.Millisecond)
	return 0, io.EOF
}

func TestSessionsCanBeEnded(t *testing.T) {
	perm := users.Permissions{Download: true}
	setup := func(t *testing.T) (st *storage.Storage, login func() string, status func(string) int) {
		st = scopedUserStorage(t, t.TempDir(), perm, testKey)
		login = func() string {
			user, err := st.Users.Get("", false, uint(1))
			if err != nil {
				t.Fatal(err)
			}
			id, _ := newSessionID()
			token, err := signedToken(&data{settings: &settings.Settings{Key: testKey}, session: id}, user, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			return token
		}
		protected := withUser(func(http.ResponseWriter, *http.Request, *data) (int, error) { return http.StatusOK, nil })
		status = func(token string) int {
			return serve(st, &settings.Server{}, protected, http.MethodGet, "/", token, http.NoBody).Code
		}
		return st, login, status
	}

	t.Run("logout ends the session and its renewals only", func(t *testing.T) {
		st, login, status := setup(t)
		token, other := login(), login()
		renewed := serve(st, &settings.Server{}, renewHandler(time.Hour), http.MethodPost, "/", token, http.NoBody).Body.String()
		if status(renewed) != http.StatusOK {
			t.Fatal("renewed token refused")
		}
		if rec := serve(st, &settings.Server{}, logoutHandler(time.Hour), http.MethodPost, "/", token, http.NoBody); rec.Code != http.StatusNoContent {
			t.Fatalf("logout = %d", rec.Code)
		}
		if a, b := status(token), status(renewed); a != http.StatusUnauthorized || b != http.StatusUnauthorized {
			t.Errorf("VULNERABLE: after logout = %d, %d; want 401", a, b)
		}
		if got := status(other); got != http.StatusOK {
			t.Errorf("another session = %d; want 200", got)
		}
	})

	t.Run("a new password ends every session", func(t *testing.T) {
		st, login, status := setup(t)
		token := login()
		if err := st.Users.Update(&users.User{ID: 1, Password: "other"}, "Password"); err != nil {
			t.Fatal(err)
		}
		if got := status(token); got != http.StatusUnauthorized {
			t.Errorf("VULNERABLE: old token = %d; want 401", got)
		}
		if got := status(login()); got != http.StatusOK {
			t.Errorf("new token = %d; want 200", got)
		}
	})

	t.Run("a deleted user has no session", func(t *testing.T) {
		st, login, status := setup(t)
		token := login()
		if err := st.Users.Delete(uint(1)); err != nil {
			t.Fatal(err)
		}
		if got := status(token); got != http.StatusUnauthorized {
			t.Errorf("status = %d; want 401", got)
		}
	})
}
