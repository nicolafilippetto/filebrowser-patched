package fbhttp

import (
	"bytes"
	"image"
	"image/png"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	"github.com/filebrowser/filebrowser/v2/diskcache"
	"github.com/filebrowser/filebrowser/v2/img"
	"github.com/filebrowser/filebrowser/v2/rules"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/users"
)

// TestContentsNeedDownload asks every route for files of every type, as a user
// that can do anything but download.
func TestContentsNeedDownload(t *testing.T) {
	const secret = "THE-SECRET"
	perm := users.Permissions{Create: true, Rename: true, Modify: true, Delete: true}
	scope := t.TempDir()

	var picture bytes.Buffer
	require.NoError(t, png.Encode(&picture, image.NewGray(image.Rect(0, 0, 4, 4))))
	contents := map[string]string{"dir/inside.txt": secret, "i.png": picture.String() + secret}
	names := []string{"dir", "dir/inside.txt", "i.png"}
	for _, ext := range []string{"txt", "md", "csv", "json", "log", "html", "srt", "vtt", "ass", "pdf", "svg", "epub", "mp4", "bin", ""} {
		name := strings.TrimSuffix("file."+ext, ".")
		contents[name] = "1\n00:00:01,000 --> 00:00:02,000\n" + secret + "\n"
		names = append(names, name)
	}
	writeTree(t, scope, contents)

	st := scopedUserStorage(t, scope, perm, testKey)
	handler, err := NewHandler(img.New(1), diskcache.NewNoOp(), newMemoryUploadCache(), st,
		&settings.Server{Root: scope, TypeDetectionByHeader: true, ImageResolutionCal: true, EnableThumbnails: true, ResizePreview: true},
		fs.FS(fstest.MapFS{"index.html": {}}))
	require.NoError(t, err)
	token := signToken(t, perm, testKey)
	do := func(method, target string, headers ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, http.NoBody)
		r.Header.Set("X-Auth", token)
		for i := 0; i < len(headers); i += 2 {
			r.Header.Set(headers[i], headers[i+1])
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		require.NotContains(t, w.Body.String(), secret, "%s %s %v", method, target, headers)
		return w
	}

	for _, name := range names {
		require.Equal(t, http.StatusOK, do("GET", "/api/resources/"+name).Code, name)
		do("GET", "/api/resources/"+name, "X-Encoding", "true")
		require.NotContains(t, do("GET", "/api/resources/"+name+"?checksum=sha256").Body.String(), "checksums")
		for _, target := range []string{
			"/api/raw/" + name, "/api/raw/" + name + "?inline=true", "/api/raw/" + name + "?algo=tar",
			"/api/preview/big/" + name, "/api/preview/thumb/" + name, "/api/subtitle/" + name,
		} {
			require.Equal(t, http.StatusAccepted, do("GET", target).Code, target)
		}
		do("GET", "/api/raw/"+name, "Range", "bytes=0-100")
		do("GET", "/api/tus/"+name)
		do("GET", "/api/search/?query="+filepath.Base(name))
		require.Equal(t, http.StatusForbidden, do("POST", "/api/share/"+name).Code, name)
	}
	do("GET", "/api/raw/?files=file.txt,file.md&algo=tar")
	do("GET", "/api/resources/recursive/")

	// What the user can do still works, including copying without seeing it.
	require.Equal(t, http.StatusOK, do("PATCH", "/api/resources/dir?action=copy&destination=/copy").Code)
	require.Equal(t, http.StatusOK, do("PATCH", "/api/resources/copy?action=rename&destination=/moved").Code)
	data, err := os.ReadFile(filepath.Join(scope, "moved", "inside.txt"))
	require.NoError(t, err)
	require.Equal(t, secret, string(data))
}

// TestForgottenChecks goes through a handler that checks nothing.
func TestForgottenChecks(t *testing.T) {
	scope := t.TempDir()
	writeTree(t, scope, map[string]string{"a.txt": "x"})
	careless := withUser(func(_ http.ResponseWriter, r *http.Request, d *data) (int, error) {
		f, err := d.user.Fs.Open(r.URL.Path)
		if err != nil {
			return errToStatus(err), err
		}
		return 0, f.Close()
	})
	for name, tc := range map[string]struct {
		perm   users.Permissions
		denied string
		want   int
	}{
		"allowed":     {users.Permissions{Download: true}, "/other", http.StatusOK},
		"by the user": {users.Permissions{Create: true}, "/other", http.StatusForbidden},
		"by a rule":   {users.Permissions{Download: true}, "/a.txt", http.StatusForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			st := scopedUserStorage(t, scope, tc.perm, testKey)
			require.NoError(t, st.Settings.Save(&settings.Settings{Key: testKey, Rules: []rules.Rule{{Path: tc.denied}}}))
			rec := serve(st, &settings.Server{}, careless, http.MethodGet, "/a.txt", signToken(t, tc.perm, testKey), http.NoBody)
			require.Equal(t, tc.want, rec.Code)
		})
	}
}
