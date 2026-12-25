package files

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/require"
)

func TestGuardedFs(t *testing.T) {
	scope := t.TempDir()
	for name, content := range map[string]string{"a.txt": "contents", "denied/b.txt": "secret", "denied/allowed/c.txt": "contents"} {
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(scope, name)), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(scope, name), []byte(content), 0o600))
	}
	allowed := func(path string) bool {
		path = filepath.ToSlash(filepath.Clean(path))
		return !strings.HasPrefix(path, "/denied") || strings.HasPrefix(path, "/denied/allowed")
	}
	guard := func(contents bool) *GuardedFs {
		return NewGuardedFs(NewFs(afero.NewOsFs(), scope, false), allowed, contents)
	}
	read := func(fsys afero.Fs, name string) (string, error) {
		f, err := fsys.Open(name)
		if err != nil {
			return "", err
		}
		defer f.Close()
		data, err := io.ReadAll(f)
		return string(data), err
	}

	t.Run("rules", func(t *testing.T) {
		fsys := guard(true)
		for name, op := range map[string]func(path string) error{
			"Open":      func(p string) error { _, err := fsys.Open(p); return err },
			"OpenFile":  func(p string) error { _, err := fsys.OpenFile(p, os.O_RDONLY, 0); return err },
			"append":    func(p string) error { _, err := fsys.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0); return err },
			"Create":    func(p string) error { _, err := fsys.Create(p); return err },
			"Mkdir":     func(p string) error { return fsys.Mkdir(p+"-new", 0o755) },
			"MkdirAll":  func(p string) error { return fsys.MkdirAll(p+"-new", 0o755) },
			"Remove":    fsys.Remove,
			"RemoveAll": fsys.RemoveAll,
			"from":      func(p string) error { return fsys.Rename(p, "/moved") },
			"to":        func(p string) error { return fsys.Rename("/a.txt", p) },
			"Chmod":     func(p string) error { return fsys.Chmod(p, 0o777) },
			"Chown":     func(p string) error { return fsys.Chown(p, os.Getuid(), os.Getgid()) },
			"Chtimes":   func(p string) error { return fsys.Chtimes(p, time.Now(), time.Now()) },
		} {
			require.ErrorIs(t, op("/denied/b.txt"), os.ErrPermission, name)
		}
		data, err := os.ReadFile(filepath.Join(scope, "denied", "b.txt"))
		require.NoError(t, err)
		require.Equal(t, "secret", string(data))

		// What the rules allow in there is still within reach.
		names, err := afero.ReadDir(fsys, "/denied")
		require.NoError(t, err)
		require.Len(t, names, 2)
		data2, err := read(fsys, "/denied/allowed/c.txt")
		require.NoError(t, err)
		require.Equal(t, "contents", data2)
		require.NoError(t, fsys.MkdirAll("/denied", 0o755), "it exists")
	})

	t.Run("contents", func(t *testing.T) {
		fsys := guard(false)
		_, err := read(fsys, "/a.txt")
		require.ErrorIs(t, err, os.ErrPermission)
		for _, flag := range []int{os.O_RDONLY, os.O_RDWR, os.O_RDWR | os.O_CREATE, os.O_CREATE} {
			_, err = fsys.OpenFile("/a.txt", flag, 0o600)
			require.ErrorIs(t, err, os.ErrPermission, flag)
		}
		_, err = fsys.Open("/none")
		require.ErrorIs(t, err, os.ErrNotExist)
		_, err = afero.ReadDir(fsys, "/")
		require.NoError(t, err)

		// Writing does not need it.
		f, err := fsys.OpenFile("/new.txt", os.O_CREATE|os.O_WRONLY, 0o600)
		require.NoError(t, err)
		require.NoError(t, f.Close())
		f, err = fsys.OpenFile("/new.txt", os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
		require.NoError(t, err)
		require.NoError(t, f.Close())

		// The rules still apply to what is done without showing it.
		inner := WithContents(fsys)
		data, err := read(inner, "/a.txt")
		require.NoError(t, err)
		require.Equal(t, "contents", data)
		_, err = inner.Open("/denied/b.txt")
		require.ErrorIs(t, err, os.ErrPermission)
	})
}
