package fbhttp

import (
	"log"
	"net/http"
	gopath "path"
	"strconv"

	"github.com/spf13/afero"

	"github.com/filebrowser/filebrowser/v2/audit"
	"github.com/filebrowser/filebrowser/v2/files"
	"github.com/filebrowser/filebrowser/v2/rules"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/storage"
	"github.com/filebrowser/filebrowser/v2/users"
)

type handleFunc func(w http.ResponseWriter, r *http.Request, d *data) (int, error)

type data struct {
	settings *settings.Settings
	server   *settings.Server
	store    *storage.Storage
	user     *users.User
	raw      interface{}

	// session identifies the login the request token descends from.
	session string

	// checkerPrefix is prepended to every path before evaluating rules. It is
	// set when the user's filesystem has been rebased onto a subdirectory (as
	// done for public shares), so that rules — which are relative to the user's
	// original scope — are still matched against the real path instead of the
	// rebased one. Empty for regular requests.
	checkerPrefix string

	// checkerFs is the user's original filesystem, set along with checkerPrefix.
	// Nil for regular requests, where it is the one of the user.
	checkerFs afero.Fs

	// event is what the request does, to be recorded once it is done.
	event audit.Event
}

// Check implements rules.Checker.
func (d *data) Check(path string) bool {
	if d.user.HideDotfiles && rules.MatchHidden(d.rulePath(path)) {
		return false
	}

	return d.CheckRules(path)
}

// CheckRules reports whether the global and user rules allow path. Unlike
// Check, it ignores HideDotfiles: hiding dotfiles is a display preference, so
// it must not stop a user from operating on a tree that contains one.
//
// A symlink inside the scope gives a second name to its target, so a path has to
// be allowed both as it was asked for and as what it resolves to. Otherwise a
// rule denying the target would not apply to the link (GHSA-7w29-q235-57m9).
func (d *data) CheckRules(path string) bool {
	if len(d.settings.Rules) == 0 && len(d.user.Rules) == 0 {
		return true
	}

	path = d.rulePath(path)
	if !d.matchRules(path) {
		return false
	}

	fs := d.checkerFs
	if fs == nil {
		fs = d.user.Fs
	}

	resolved, ok := files.ResolvePath(fs, path)
	return !ok || resolved == path || d.matchRules(resolved)
}

func (d *data) matchRules(path string) bool {
	allow := true
	for _, rule := range d.settings.Rules {
		if rule.Matches(path, d.server.CaseInsensitiveFs) {
			allow = rule.Allow
		}
	}

	for _, rule := range d.user.Rules {
		if rule.Matches(path, d.server.CaseInsensitiveFs) {
			allow = rule.Allow
		}
	}

	return allow
}

// rulePath canonicalizes path into the form the rules are written in.
func (d *data) rulePath(path string) string {
	// Rules are written as "/"-separated virtual paths, but callers hand us
	// paths built by the OS as well as ones taken from the request: afero.Walk
	// and filepath.Join use "\" on Windows, where the filesystem also treats it
	// as a separator. Canonicalize first so the authorization decision does not
	// depend on which separator the caller happened to use.
	path = slashClean(path)

	// When the filesystem has been rebased (e.g. a public share rooted at a
	// subdirectory), the incoming path is relative to that root. Resolve it
	// back to the user's original scope before matching rules, otherwise rules
	// targeting paths below the share root would be silently bypassed.
	if d.checkerPrefix != "" {
		path = gopath.Join(d.checkerPrefix, path)
	}

	return path
}

// serveAs makes user the one that the request acts as. From then on, the files
// are only within reach of what the rules and the permissions of the user allow.
func (d *data) serveAs(user *users.User) {
	d.user = user
	d.setFs(user.Fs)
}

func (d *data) setFs(fsys afero.Fs) {
	d.user.Fs = files.NewGuardedFs(fsys, d.CheckRules, d.user.Perm.Download)
}

func handle(fn handleFunc, prefix string, store *storage.Storage, server *settings.Server) http.Handler {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range globalHeaders {
			w.Header().Set(k, v)
		}

		settings, err := store.Settings.Get()
		if err != nil {
			log.Fatalf("ERROR: couldn't get settings: %v\n", err)
			return
		}

		d := &data{
			store:    store,
			settings: settings,
			server:   server,
		}
		status, err := fn(w, r, d)
		d.record(r, status, err)

		if status >= 400 || err != nil {
			clientIP := clientAddress(r).Unmap()
			log.Printf("%s: %v %s %v", r.URL.Path, status, clientIP, err)
		}

		if status != 0 {
			txt := http.StatusText(status)
			if status == http.StatusBadRequest && err != nil {
				txt += " (" + err.Error() + ")"
			}
			http.Error(w, strconv.Itoa(status)+" "+txt, status)
			return
		}
	})

	return stripPrefix(prefix, handler)
}
