package files

import (
	"os"
	"time"

	"github.com/spf13/afero"
)

// GuardedFs is the filesystem of a user that also enforces what the user can
// do, and the only one the requests are given. The handlers decide what to
// answer, but whatever they forget to check is refused here:
//
//   - nothing the rules deny is read, written, created, moved or deleted;
//   - the contents of a file are not read without the permission to download.
//
// Listing directories and looking up what a file is are left to the handlers,
// as the rules may allow something inside of a directory that they deny.
type GuardedFs struct {
	afero.Fs
	allowed  func(path string) bool
	contents bool
}

var (
	_ afero.Fs      = (*GuardedFs)(nil)
	_ afero.Lstater = (*GuardedFs)(nil)
)

// NewGuardedFs guards a filesystem built by NewFs. allowed tells what the rules
// allow, and contents whether the user can read the contents of the files.
func NewGuardedFs(source afero.Fs, allowed func(path string) bool, contents bool) *GuardedFs {
	return &GuardedFs{Fs: unguarded(source), allowed: allowed, contents: contents}
}

// WithContents returns the filesystem of a user with access to the contents of
// the files, for what needs them without showing them to the user, such as
// copying a file. The rules still apply.
func WithContents(fsys afero.Fs) afero.Fs {
	if g, ok := fsys.(*GuardedFs); ok && !g.contents {
		return NewGuardedFs(g.Fs, g.allowed, true)
	}
	return fsys
}

func unguarded(fsys afero.Fs) afero.Fs {
	if g, ok := fsys.(*GuardedFs); ok {
		return g.Fs
	}
	return fsys
}

func (g *GuardedFs) check(op string, paths ...string) error {
	for _, path := range paths {
		if !g.allowed(path) {
			return &os.PathError{Op: op, Path: path, Err: os.ErrPermission}
		}
	}
	return nil
}

func (g *GuardedFs) Name() string { return "GuardedFs" }

func (g *GuardedFs) Open(name string) (afero.File, error) {
	if !g.contents || !g.allowed(name) {
		info, err := g.Fs.Stat(name)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrPermission}
		}
	}
	return g.Fs.Open(name)
}

func (g *GuardedFs) OpenFile(name string, flag int, perm os.FileMode) (afero.File, error) {
	if flag&(os.O_WRONLY|os.O_RDWR) == 0 && flag&os.O_CREATE == 0 {
		return g.Open(name)
	}
	if err := g.check("open", name); err != nil {
		return nil, err
	}
	// There is nothing to read in a file that is emptied first.
	if !g.contents && flag&os.O_WRONLY == 0 && flag&os.O_TRUNC == 0 {
		return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrPermission}
	}
	return g.Fs.OpenFile(name, flag, perm)
}

func (g *GuardedFs) Create(name string) (afero.File, error) {
	if err := g.check("create", name); err != nil {
		return nil, err
	}
	return g.Fs.Create(name)
}

func (g *GuardedFs) Mkdir(name string, perm os.FileMode) error {
	if err := g.check("mkdir", name); err != nil {
		return err
	}
	return g.Fs.Mkdir(name, perm)
}

// MkdirAll does nothing if the directory exists, which is how it is called
// before writing a file. The rules may deny it and still allow the file.
func (g *GuardedFs) MkdirAll(path string, perm os.FileMode) error {
	if info, err := g.Fs.Stat(path); err != nil || !info.IsDir() {
		if err := g.check("mkdir", path); err != nil {
			return err
		}
	}
	return g.Fs.MkdirAll(path, perm)
}

func (g *GuardedFs) Remove(name string) error {
	if err := g.check("remove", name); err != nil {
		return err
	}
	return g.Fs.Remove(name)
}

func (g *GuardedFs) RemoveAll(path string) error {
	if err := g.check("remove", path); err != nil {
		return err
	}
	return g.Fs.RemoveAll(path)
}

func (g *GuardedFs) Rename(oldname, newname string) error {
	if err := g.check("rename", oldname, newname); err != nil {
		return err
	}
	return g.Fs.Rename(oldname, newname)
}

func (g *GuardedFs) Chmod(name string, mode os.FileMode) error {
	if err := g.check("chmod", name); err != nil {
		return err
	}
	return g.Fs.Chmod(name, mode)
}

func (g *GuardedFs) Chown(name string, uid, gid int) error {
	if err := g.check("chown", name); err != nil {
		return err
	}
	return g.Fs.Chown(name, uid, gid)
}

func (g *GuardedFs) Chtimes(name string, atime, mtime time.Time) error {
	if err := g.check("chtimes", name); err != nil {
		return err
	}
	return g.Fs.Chtimes(name, atime, mtime)
}

func (g *GuardedFs) LstatIfPossible(name string) (os.FileInfo, bool, error) {
	if lstater, ok := g.Fs.(afero.Lstater); ok {
		return lstater.LstatIfPossible(name)
	}
	info, err := g.Fs.Stat(name)
	return info, false, err
}

// RealPath is the path on disk. It is needed as an embedded interface does not
// bring along the methods that are not part of it.
func (g *GuardedFs) RealPath(name string) (string, error) {
	base := BasePath(g)
	if base == nil {
		return name, nil
	}
	return base.RealPath(name)
}
