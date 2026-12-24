//go:build unix

package fbhttp

import (
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/filebrowser/filebrowser/v2/diskcache"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/users"
)

// GHSA-8q5j-8wcr-8v2v: nothing may wait for a writer that never comes.
func TestNamedPipesDoNotBlock(t *testing.T) {
	scope := t.TempDir()
	writeTree(t, scope, map[string]string{"dir/ok.txt": "ok"})
	if err := syscall.Mkfifo(filepath.Join(scope, "dir", "pipe.srt"), 0o644); err != nil {
		t.Skipf("cannot create named pipe: %v", err)
	}
	if err := os.Symlink("pipe.srt", filepath.Join(scope, "dir", "link.srt")); err != nil {
		t.Fatal(err)
	}

	perm := users.Permissions{Create: true, Modify: true, Download: true}
	st := scopedUserStorage(t, scope, perm, testKey)
	token := signToken(t, perm, testKey)

	for name, tc := range map[string]struct {
		handler        handleFunc
		method, target string
	}{
		"archive":           {rawHandler, http.MethodGet, "/dir?algo=zip"},
		"download":          {rawHandler, http.MethodGet, "/dir/pipe.srt"},
		"download link":     {rawHandler, http.MethodGet, "/dir/link.srt"},
		"info":              {resourceGetHandler, http.MethodGet, "/dir/pipe.srt"},
		"info link":         {resourceGetHandler, http.MethodGet, "/dir/link.srt"},
		"checksum":          {resourceGetHandler, http.MethodGet, "/dir/link.srt?checksum=md5"},
		"subtitle":          {subtitleHandler, http.MethodGet, "/dir/pipe.srt"},
		"copy file":         {resourcePatchHandler(diskcache.NewNoOp()), http.MethodPatch, "/dir/pipe.srt?action=copy&destination=/p"},
		"copy directory":    {resourcePatchHandler(diskcache.NewNoOp()), http.MethodPatch, "/dir?action=copy&destination=/d"},
		"overwrite":         {resourcePostHandler(diskcache.NewNoOp()), http.MethodPost, "/dir/pipe.srt?override=true"},
		"save through link": {resourcePutHandler, http.MethodPut, "/dir/link.srt"},
	} {
		t.Run(name, func(t *testing.T) {
			done := make(chan struct{})
			go func() {
				defer close(done)
				serve(st, &settings.Server{}, tc.handler, tc.method, tc.target, token, http.NoBody)
			}()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("VULNERABLE: the request is blocked")
			}
		})
	}
	if !exists(filepath.Join(scope, "d", "ok.txt")) {
		t.Error("regular files next to a named pipe should still be copied")
	}
}
