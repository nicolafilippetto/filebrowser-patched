package fbhttp

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/asdine/storm/v3"
	"github.com/stretchr/testify/require"

	"github.com/filebrowser/filebrowser/v2/audit"
	"github.com/filebrowser/filebrowser/v2/auth"
	"github.com/filebrowser/filebrowser/v2/diskcache"
	"github.com/filebrowser/filebrowser/v2/img"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/storage/bolt"
	"github.com/filebrowser/filebrowser/v2/users"
)

// TestActivityIsRecorded goes through the real routes, as the action of each is
// set there.
func TestActivityIsRecorded(t *testing.T) {
	const adminPass, bobPass = "the admin password", "the password of bob"
	passwordAttempts = newAttemptLimiter()
	t.Cleanup(func() { passwordAttempts = newAttemptLimiter() })

	root := t.TempDir()
	writeTree(t, root, map[string]string{"home/bob/a.txt": "hello", "home/bob/dir/b.txt": "b", "secret": "s"})
	db, err := storm.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer db.Close()
	st, err := bolt.NewStorage(db)
	require.NoError(t, err)
	require.NoError(t, st.Settings.Save(&settings.Settings{
		Key: testKey, AuthMethod: auth.MethodJSONAuth, MinimumPasswordLength: 12, FileMode: 0o640, DirMode: 0o750,
	}))
	require.NoError(t, st.Settings.SaveServer(&settings.Server{Root: root}))
	require.NoError(t, st.Auth.Save(&auth.JSONAuth{}))
	for _, user := range []*users.User{
		{Password: adminPass, Username: "admin", Scope: "/", Perm: users.Permissions{Admin: true, Share: true, Download: true}},
		{Password: bobPass, Username: "bob", Scope: "/home/bob", Perm: users.Permissions{
			Create: true, Rename: true, Modify: true, Delete: true, Share: true, Download: true}},
	} {
		user.Password, err = users.HashPwd(user.Password)
		require.NoError(t, err)
		require.NoError(t, st.Users.Save(user))
	}
	st.Audit, err = audit.Open(filepath.Join(t.TempDir(), "audit.db"), audit.DefaultRetention)
	require.NoError(t, err)
	defer st.Audit.Close()

	handler, err := NewHandler(img.New(1), diskcache.NewNoOp(), newMemoryUploadCache(), st, &settings.Server{Root: root},
		fs.FS(fstest.MapFS{"index.html": {}}))
	require.NoError(t, err)

	do := func(want int, token, method, target, body string, headers ...string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.RemoteAddr = "203.0.113.7:1234"
		r.Header.Set("X-Auth", token)
		for i := 0; i < len(headers); i += 2 {
			r.Header.Set(headers[i], headers[i+1])
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		require.Equal(t, want, w.Code, "%s %s: %s", method, target, w.Body)
		return w
	}
	last := ""
	// expect checks the events since the last time it was called.
	expect := func(want ...audit.Event) {
		t.Helper()
		events, _, err := st.Audit.Search(audit.Query{})
		require.NoError(t, err)
		var got []audit.Event
		for _, e := range events {
			if e.ID == last {
				break
			}
			require.Equal(t, "203.0.113.7", e.IP)
			require.WithinDuration(t, time.Now(), e.Time, time.Minute)
			e.ID, e.IP, e.Time = "", "", time.Time{}
			got = append([]audit.Event{e}, got...)
		}
		if len(events) > 0 {
			last = events[0].ID
		}
		require.Equal(t, want, got)
	}
	login := func(want int, name, password string) string {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"username": name, "password": password})
		return do(want, "", "POST", "/api/login", string(body)).Body.String()
	}
	const ok, denied = audit.OK, audit.Denied

	// Logins.
	login(http.StatusForbidden, "bob", "wrong")
	login(http.StatusForbidden, "my password by mistake", "x")
	bob := login(http.StatusOK, "bob", bobPass)
	admin := login(http.StatusOK, "admin", adminPass)
	expect(
		audit.Event{Action: audit.Login, Result: denied, User: "bob", Detail: "wrongPassword"},
		audit.Event{Action: audit.Login, Result: denied, Detail: "unknownUser"},
		audit.Event{Action: audit.Login, Result: ok, User: "bob"},
		audit.Event{Action: audit.Login, Result: ok, User: "admin"},
	)

	// What is not worth recording: directories, thumbnails, what does not
	// exist, and requests without a session.
	do(200, bob, "GET", "/api/resources/", "")
	do(404, bob, "GET", "/api/raw/none", "")
	do(401, "", "GET", "/api/raw/a.txt", "")
	do(401, "", "DELETE", "/api/resources/a.txt", "")
	do(501, bob, "GET", "/api/preview/thumb/a.txt", "")
	expect()

	// Reading.
	bobs := func(action audit.Action, path string) audit.Event {
		return audit.Event{Action: action, Result: ok, User: "bob", Path: "/home/bob" + path}
	}
	do(200, bob, "GET", "/api/resources/a.txt", "")
	do(200, bob, "GET", "/api/raw/a.txt?inline=true", "")
	do(200, bob, "GET", "/api/raw/a.txt", "")
	do(206, bob, "GET", "/api/raw/a.txt", "", "Range", "bytes=1-2")
	do(200, bob, "GET", "/api/raw/dir", "")
	do(200, bob, "GET", "/api/raw/?files=a.txt,dir", "")
	zip := bobs(audit.Download, "")
	selection := zip
	selection.Detail = "a.txt, dir"
	expect(bobs(audit.View, "/a.txt"), bobs(audit.Download, "/a.txt"), bobs(audit.Download, "/dir"), selection)

	// Writing.
	overwritten := func(e audit.Event) audit.Event { e.Detail = "overwrite"; return e }
	tus := func(name string, content string) {
		t.Helper()
		do(201, bob, "POST", "/api/tus/"+name+"?override=true", "", "Upload-Length", strconv.Itoa(len(content)))
		for i := 0; i < len(content); i += 3 {
			do(204, bob, "PATCH", "/api/tus/"+name, content[i:min(i+3, len(content))],
				"Upload-Offset", strconv.Itoa(i), "Content-Type", "application/offset+octet-stream")
		}
	}
	tus("new.bin", "in more chunks")
	tus("new.bin", "again")
	tus("empty", "")
	expect(bobs(audit.Upload, "/new.bin"), overwritten(bobs(audit.Upload, "/new.bin")), bobs(audit.Upload, "/new.bin"),
		bobs(audit.Upload, "/empty"))

	do(201, bob, "POST", "/api/tus/partial", "", "Upload-Length", "9")
	do(204, bob, "DELETE", "/api/tus/partial", "")
	canceled := bobs(audit.Delete, "/partial")
	canceled.Detail = "uploadCanceled"
	do(200, bob, "POST", "/api/resources/up.txt", "x")
	do(409, bob, "POST", "/api/resources/up.txt", "x")
	do(200, bob, "POST", "/api/resources/up.txt?override=true", "x")
	do(200, bob, "POST", "/api/resources/folder/", "")
	do(200, bob, "PUT", "/api/resources/up.txt", "y")
	do(200, bob, "PATCH", "/api/resources/up.txt?action=rename&destination=/folder/up.txt", "")
	do(200, bob, "PATCH", "/api/resources/a.txt?action=copy&destination=/a.txt&rename=true", "")
	do(204, bob, "DELETE", "/api/resources/folder", "")
	move, cp := bobs(audit.Move, "/up.txt"), bobs(audit.Copy, "/a.txt")
	move.Target, cp.Target = "/home/bob/folder/up.txt", "/home/bob/a(1).txt"
	expect(canceled, bobs(audit.Upload, "/up.txt"), overwritten(bobs(audit.Upload, "/up.txt")), bobs(audit.CreateDir, "/folder"),
		bobs(audit.Edit, "/up.txt"), move, cp, bobs(audit.Delete, "/folder"))

	// Refused, once however many times it is tried.
	do(403, bob, "PUT", "/api/settings", "{}")
	do(403, bob, "PUT", "/api/settings", "{}")
	do(403, admin, "DELETE", "/api/resources/secret", "")
	do(403, bob, "DELETE", "/api/users/1", "{}")
	do(400, admin, "DELETE", "/api/users/2", `{"current_password":"wrong"}`)
	require.FileExists(t, filepath.Join(root, "secret"))
	expect(
		audit.Event{Action: audit.SettingsEdit, Result: denied, User: "bob"},
		audit.Event{Action: audit.Delete, Result: denied, User: "admin", Path: "/secret"},
		audit.Event{Action: audit.UserDelete, Result: denied, User: "bob", Target: "admin"},
		audit.Event{Action: audit.UserDelete, Result: denied, User: "admin", Target: "bob", Detail: "wrongPassword"},
	)

	// Shares.
	var link shareResponse
	require.NoError(t, json.Unmarshal(do(200, bob, "POST", "/api/share/dir", `{"password":"pw"}`).Body.Bytes(), &link))
	do(401, "", "GET", "/api/public/share/"+link.Hash, "")
	do(401, "", "GET", "/api/public/share/"+link.Hash, "", "X-SHARE-PASSWORD", "no")
	do(200, "", "GET", "/api/public/share/"+link.Hash, "", "X-SHARE-PASSWORD", "pw")
	do(200, "", "GET", "/api/public/dl/"+link.Hash+"/b.txt", "", "X-SHARE-PASSWORD", "pw")
	do(200, "", "GET", "/api/public/dl/"+link.Hash+"/?files=forged", "", "X-SHARE-PASSWORD", "pw")
	do(404, "", "GET", "/api/public/share/nothing", "")
	do(200, admin, "DELETE", "/api/share/"+link.Hash, "")
	visit := func(action audit.Action, path, detail string) audit.Event {
		return audit.Event{Action: action, Result: ok, Path: "/home/bob/dir" + path, Share: link.Hash, Detail: detail}
	}
	created, wrong, removed := visit(audit.ShareCreate, "", "password, permanent"), visit(audit.ShareOpen, "", "wrongPassword"), visit(audit.ShareDelete, "", "")
	created.User, wrong.Result, removed.User = "bob", denied, "admin"
	expect(created, wrong, visit(audit.ShareOpen, "", ""), visit(audit.ShareDownload, "/b.txt", ""),
		visit(audit.ShareDownload, "", "selection"), removed)

	// Administration.
	b, err := st.Users.Get(root, false, "bob")
	require.NoError(t, err)
	id := strconv.FormatUint(uint64(b.ID), 10)
	put := func(token, password, which, data string) {
		t.Helper()
		do(200, token, "PUT", "/api/users/"+id,
			`{"what":"user","which":[`+which+`],"current_password":"`+password+`","data":{"id":`+id+`,`+data+`}}`)
	}
	put(bob, "", `"sorting"`, `"sorting":{"by":"size"}`)
	put(admin, adminPass, `"perm","password"`, `"password":"another long password","perm":{"admin":true,"create":true,"rename":true,"modify":true,"share":true,"download":true}`)
	do(201, admin, "POST", "/api/users", `{"what":"user","which":[],"current_password":"`+adminPass+`","data":{"username":"eve","password":"password of eve","scope":"/x","perm":{"admin":true}}}`)
	do(200, admin, "DELETE", "/api/users/"+id, `{"current_password":"`+adminPass+`"}`)
	current := do(200, admin, "GET", "/api/settings", "").Body.String()
	do(200, admin, "PUT", "/api/settings", current)
	do(200, admin, "PUT", "/api/settings", strings.Replace(current, `"signup":false`, `"signup":true`, 1))
	do(204, admin, "POST", "/api/logout", "")
	do(401, admin, "GET", "/api/resources/secret", "")
	byAdmin := func(action audit.Action, target, detail string) audit.Event {
		return audit.Event{Action: action, Result: ok, User: "admin", Target: target, Detail: detail}
	}
	expect(byAdmin(audit.UserEdit, "bob", "password, +admin, -delete"), byAdmin(audit.UserCreate, "eve", "+admin"),
		byAdmin(audit.UserDelete, "bob", ""), byAdmin(audit.SettingsEdit, "", "signup"), byAdmin(audit.Logout, "", ""))

	// Nothing that was typed as a password is there.
	events, _, err := st.Audit.Search(audit.Query{})
	require.NoError(t, err)
	all, _ := json.Marshal(events)
	for _, secret := range []string{"by mistake", adminPass, bobPass, "another long", "forged"} {
		require.NotContains(t, string(all), secret)
	}

	// Searching.
	admin = login(http.StatusOK, "admin", adminPass)
	search := func(q string) (res auditResponse) {
		t.Helper()
		require.NoError(t, json.Unmarshal(do(200, admin, "GET", "/api/audit?"+q, "").Body.Bytes(), &res))
		return res
	}
	res := search("action=delete&result=ok&limit=1&query=" + url.QueryEscape("HOME/bob"))
	require.True(t, res.Enabled)
	require.Equal(t, 180, res.RetentionDays)
	require.Len(t, res.Events, 1)
	require.Equal(t, "/home/bob/folder", res.Events[0].Path)
	require.Equal(t, "/home/bob/partial", search("action=delete&before=" + res.Next).Events[0].Path)
	require.Empty(t, search("to="+strconv.FormatInt(time.Now().Add(-time.Hour).Unix(), 10)).Events)
	require.NotEmpty(t, search("from="+strconv.FormatInt(time.Now().Add(-time.Hour).Unix(), 10)).Events)
	for _, q := range []string{"from=x", "to=-1", "to=99999999999999", "limit=x", "before=x"} {
		do(400, admin, "GET", "/api/audit?"+q, "")
	}
	eve := login(http.StatusOK, "eve", "password of eve")
	do(200, eve, "GET", "/api/audit", "")
	do(401, "", "GET", "/api/audit", "")

	// Without the log everything else works.
	st.Audit = nil
	require.False(t, search("").Enabled)
}

func TestActivityIsOnlyForAdmins(t *testing.T) {
	perm := users.Permissions{Create: true, Rename: true, Modify: true, Delete: true, Share: true, Download: true}
	st := scopedUserStorage(t, t.TempDir(), perm, testKey)
	rec := serve(st, &settings.Server{}, auditHandler, http.MethodGet, "/", signToken(t, perm, testKey), nil)
	require.Equal(t, http.StatusForbidden, rec.Code)
}
