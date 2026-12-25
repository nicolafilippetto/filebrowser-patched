package fbhttp

import (
	"errors"
	"net/http"
	gopath "path"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/filebrowser/filebrowser/v2/audit"
	"github.com/filebrowser/filebrowser/v2/share"
	"github.com/filebrowser/filebrowser/v2/users"
)

// Details of the events that the interface translates.
const (
	detailOverwrite      = "overwrite"
	detailSelection      = "selection"
	detailUploadCanceled = "uploadCanceled"
	detailUnknownUser    = "unknownUser"
	detailWrongPassword  = "wrongPassword"
	detailPassword       = "password"
	detailNoPassword     = "noPassword"
	detailPermanent      = "permanent"

	detailWrongCode         = "wrongCode"
	detailRecoveryCode      = "recoveryCode"
	detailTwoFactorOn       = "twoFactorOn"
	detailTwoFactorOff      = "twoFactorOff"
	detailTwoFactorRequired = "twoFactorRequired"
	detailTwoFactorOptional = "twoFactorOptional"
)

// audited records what fn does as the given action. The handlers add what they
// know to the event, and clear its action if there is nothing to record.
func audited(action audit.Action, fn handleFunc) handleFunc {
	return func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
		d.event.Action = action
		return fn(w, r, d)
	}
}

// record adds the event of the request to the log. It is called when the
// request is over, unless the handler already did because it can take long.
func (d *data) record(r *http.Request, status int, err error) {
	e := d.event
	d.event.Action = ""

	switch {
	case e.Action == "":
		return
	case status == http.StatusNotFound, status == http.StatusConflict, status == http.StatusLocked:
		// Nothing was done, and they are part of how the interface works.
		return
	}

	switch e.Action {
	case audit.Login:
	case audit.ShareOpen, audit.ShareDownload:
		// Whoever has the link, while the user here is the one that shared it.
		if e.Share == "" {
			return
		}
	default:
		if d.user != nil {
			e.User = d.user.Username
		}
		// Without a valid session, such as a page left open after logging out.
		if e.User == "" || status == http.StatusUnauthorized {
			return
		}
	}

	switch e.Action {
	case audit.Upload, audit.Edit, audit.CreateDir, audit.Copy, audit.Move, audit.Delete,
		audit.Download, audit.View, audit.ShareCreate:
		if e.Path == "" {
			e.Path = d.serverPath(r.URL.Path)
		}
	}

	if e.Result == "" {
		e.Result = eventResult(status, err)
	}
	if e.Result != audit.Denied && e.Detail == detailWrongPassword {
		e.Detail = ""
	}
	e.Time = time.Now()
	if ip := clientAddress(r).Unmap(); ip.IsValid() {
		e.IP = ip.String()
	}
	d.store.Audit.Record(e)
}

func eventResult(status int, err error) audit.Result {
	switch {
	case status == http.StatusTooManyRequests:
		return audit.Blocked
	case status == http.StatusUnauthorized, status == http.StatusForbidden,
		// What is answered to those that are not allowed to download.
		status == http.StatusAccepted:
		return audit.Denied
	case status >= http.StatusBadRequest, err != nil:
		return audit.Failed
	default:
		return audit.OK
	}
}

// serverPath is the path of a file of the user from the root of the server, so
// that the same file has the same path whoever uses it.
func (d *data) serverPath(path string) string {
	return scopedPath(d.user, path)
}

func scopedPath(user *users.User, path string) string {
	return gopath.Join("/", filepath.ToSlash(user.Scope), slashClean(path))
}

func (d *data) sharePath(link *share.Link) string {
	owner, err := d.store.Users.Get(d.server.Root, d.server.FollowExternalSymlinks, link.UserID)
	if err != nil {
		return link.Path
	}
	return scopedPath(owner, link.Path)
}

// loginAs sets the user of a login before knowing if it is accepted. What was
// typed is not kept if there is no such user, as it may well be a password.
func (d *data) loginAs(username string) {
	user, err := d.store.Users.Get(d.server.Root, d.server.FollowExternalSymlinks, username)
	if err != nil {
		d.event.Detail = detailUnknownUser
		return
	}
	d.event.User, d.event.Detail = user.Username, detailWrongPassword
}

func shareDetail(link *share.Link) string {
	password, expires := detailNoPassword, detailPermanent
	if link.PasswordHash != "" {
		password = detailPassword
	}
	if link.Expire != 0 {
		expires = time.Unix(link.Expire, 0).UTC().Format("→ 2006-01-02 15:04 UTC")
	}
	return password + ", " + expires
}

func selectedNames(paths []string) string {
	names := make([]string, 0, len(paths))
	for _, path := range paths {
		names = append(names, filepath.Base(path))
	}
	return strings.Join(names, ", ")
}

// userChanges lists what changed of a user, leaving out the preferences.
func userChanges(before, after *users.User) string {
	relevant := []string{"username", "password", "scope", "lockPassword", "rules"}
	changes := slices.DeleteFunc(changedFields(*before, *after), func(field string) bool {
		return !slices.Contains(relevant, field)
	})
	for _, name := range changedFields(before.Perm, after.Perm) {
		sign := "-"
		if reflect.ValueOf(after.Perm).FieldByNameFunc(func(f string) bool { return lowerFirst(f) == name }).Bool() {
			sign = "+"
		}
		changes = append(changes, sign+name)
	}
	return strings.Join(changes, ", ")
}

// changedFields returns the names of the fields that differ between two structs
// of the same type.
func changedFields(before, after any) []string {
	var changed []string
	a, b := reflect.ValueOf(before), reflect.ValueOf(after)
	for i := range a.NumField() {
		field := a.Type().Field(i)
		if !field.IsExported() {
			continue
		}
		x, y := a.Field(i), b.Field(i)
		if k := field.Type.Kind(); (k == reflect.Slice || k == reflect.Map) && x.Len() == 0 && y.Len() == 0 {
			continue
		}
		if !reflect.DeepEqual(x.Interface(), y.Interface()) {
			changed = append(changed, lowerFirst(field.Name))
		}
	}
	return changed
}

func lowerFirst(s string) string {
	return string(unicode.ToLower(rune(s[0]))) + s[1:]
}

type auditResponse struct {
	// Enabled is false if the log could not be opened.
	Enabled       bool          `json:"enabled"`
	RetentionDays int           `json:"retentionDays"`
	Events        []audit.Event `json:"events"`
	Next          string        `json:"next"`
}

var auditHandler = withAdmin(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
	if d.store.Audit == nil {
		return renderJSON(w, r, &auditResponse{Events: []audit.Event{}})
	}

	values := r.URL.Query()
	q := audit.Query{
		Action: audit.Action(values.Get("action")),
		Result: audit.Result(values.Get("result")),
		Text:   values.Get("query"),
		Before: values.Get("before"),
	}
	for name, field := range map[string]*time.Time{"from": &q.From, "to": &q.To} {
		if value := values.Get(name); value != "" {
			seconds, err := strconv.ParseInt(value, 10, 64)
			// Later than that does not fit in the keys of the log.
			if err != nil || seconds < 0 || seconds > 9e9 {
				return http.StatusBadRequest, errors.New("invalid time")
			}
			*field = time.Unix(seconds, 0)
		}
	}
	if value := values.Get("limit"); value != "" {
		limit, err := strconv.Atoi(value)
		if err != nil {
			return http.StatusBadRequest, errors.New("invalid limit")
		}
		q.Limit = limit
	}

	events, next, err := d.store.Audit.Search(q)
	if errors.Is(err, audit.ErrInvalidQuery) {
		return http.StatusBadRequest, err
	}
	if err != nil {
		return http.StatusInternalServerError, err
	}
	return renderJSON(w, r, &auditResponse{
		Enabled:       true,
		RetentionDays: int(d.store.Audit.Retention().Hours() / 24),
		Events:        events,
		Next:          next,
	})
})
