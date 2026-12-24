// Package audit keeps a searchable record of what is done through File Browser.
package audit

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
)

const (
	// DefaultRetention is how long events are kept if nothing else is asked for.
	DefaultRetention = 180 * 24 * time.Hour
	// MinRetention is the shortest time events can be kept for.
	MinRetention = 30 * 24 * time.Hour

	flushInterval = time.Second
	pruneInterval = time.Hour
	pruneBatch    = 5000

	// maxPending bounds the events waiting to be written.
	maxPending = 20_000

	// repeatWindow is the time in which the same event is not recorded again, if
	// it is one that a single action of the user can cause many of.
	repeatWindow = 5 * time.Minute
	maxRecent    = 50_000

	// maxText bounds the length of the texts that come from the clients.
	maxText = 1024

	// permissions are the ones of the main database.
	permissions = 0640

	maxLimit = 200
	// searchTime bounds a search, which then goes on from where it got to.
	searchTime = 2 * time.Second
)

var bucket = []byte("events")

// Action is what was done.
type Action string

const (
	Login         Action = "login"
	Logout        Action = "logout"
	Signup        Action = "signup"
	Upload        Action = "upload"
	Edit          Action = "edit"
	CreateDir     Action = "createDir"
	Copy          Action = "copy"
	Move          Action = "move"
	Delete        Action = "delete"
	Download      Action = "download"
	View          Action = "view"
	ShareCreate   Action = "shareCreate"
	ShareDelete   Action = "shareDelete"
	ShareOpen     Action = "shareOpen"
	ShareDownload Action = "shareDownload"
	UserCreate    Action = "userCreate"
	UserEdit      Action = "userEdit"
	UserDelete    Action = "userDelete"
	SettingsEdit  Action = "settingsEdit"
	Command       Action = "command"
)

// Result is how it ended.
type Result string

const (
	OK     Result = "ok"
	Denied Result = "denied"
	// Blocked is for too many wrong passwords.
	Blocked Result = "blocked"
	Failed  Result = "failed"
)

// Event is something that was done.
type Event struct {
	// ID also gives the order of the events. It is set when searching.
	ID     string    `json:"id,omitempty"`
	Time   time.Time `json:"time"`
	Action Action    `json:"action"`
	Result Result    `json:"result"`
	// User is empty for the visitors of a share, and for a failed login with a
	// username that does not exist.
	User string `json:"user,omitempty"`
	IP   string `json:"ip,omitempty"`
	// Path is relative to the root of the server, whatever the scope of the user.
	Path string `json:"path,omitempty"`
	// Target is where Path was copied or moved to, or the user that was changed.
	Target string `json:"target,omitempty"`
	// Share is the hash of the share involved.
	Share  string `json:"share,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// repeats reports whether one action of the user can cause the event many times,
// as playing a video or resuming a download do.
func (e *Event) repeats() bool {
	switch e.Action {
	case Download, View, ShareOpen, ShareDownload:
		return true
	case Login:
		return e.Result == Blocked
	default:
		return e.Result != OK
	}
}

// Log is where the events are recorded. The nil Log records nothing.
type Log struct {
	db        *bolt.DB
	retention time.Duration
	now       func() time.Time

	mu      sync.Mutex
	pending []Event
	lost    int
	recent  map[Event]time.Time

	// flushing keeps the order of the events when more than one flush is asked.
	flushing sync.Mutex
	seq      uint32

	stop chan struct{}
	done chan struct{}
}

// Open opens the log in the given file, creating it if needed.
func Open(path string, retention time.Duration) (*Log, error) {
	l, err := open(path, retention)
	if err != nil {
		return nil, err
	}
	go l.run()
	return l, nil
}

func open(path string, retention time.Duration) (*Log, error) {
	db, err := bolt.Open(path, permissions, &bolt.Options{Timeout: time.Second, FreelistType: bolt.FreelistMapType})
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(bucket)
		return err
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}

	return &Log{
		db:        db,
		retention: retention,
		now:       time.Now,
		recent:    map[Event]time.Time{},
		stop:      make(chan struct{}),
		done:      make(chan struct{}),
	}, nil
}

func (l *Log) run() {
	defer close(l.done)
	var warned time.Time
	flush, prune := time.NewTicker(flushInterval), time.NewTicker(pruneInterval)
	defer flush.Stop()
	defer prune.Stop()

	l.report(l.prune())
	for {
		select {
		case <-flush.C:
			// Such as a full disk, which can last: do not fill the console too.
			if err := l.flush(); err != nil && time.Since(warned) > time.Minute {
				l.report(err)
				warned = time.Now()
			}
		case <-prune.C:
			l.report(l.prune())
		case <-l.stop:
			l.report(l.flush())
			return
		}
	}
}

func (l *Log) report(err error) {
	if err != nil {
		log.Printf("WARNING: activity log: %v", err)
	}
}

// Close writes what is pending and closes the log.
func (l *Log) Close() error {
	if l == nil {
		return nil
	}
	close(l.stop)
	<-l.done
	return l.db.Close()
}

// Retention returns how long the events are kept.
func (l *Log) Retention() time.Duration { return l.retention }

// Record adds an event. It is written shortly after, so as not to make whoever
// caused it wait for the disk.
func (l *Log) Record(e Event) {
	if l == nil {
		return
	}
	for _, text := range []*string{&e.User, &e.Path, &e.Target, &e.Share, &e.Detail} {
		if len(*text) > maxText {
			*text = strings.ToValidUTF8((*text)[:maxText], "") + "…"
		}
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if e.repeats() {
		same := e
		same.Time = time.Time{}
		now := l.now()
		if last, ok := l.recent[same]; ok && now.Sub(last) < repeatWindow {
			return
		}
		if len(l.recent) >= maxRecent {
			l.recent = map[Event]time.Time{}
		}
		l.recent[same] = now
	}

	if len(l.pending) >= maxPending {
		l.lost++
		return
	}
	l.pending = append(l.pending, e)
}

func eventKey(t time.Time, seq uint32) []byte {
	key := binary.BigEndian.AppendUint64(nil, uint64(max(0, t.UnixNano())))
	return binary.BigEndian.AppendUint32(key, seq)
}

func (l *Log) flush() error {
	l.flushing.Lock()
	defer l.flushing.Unlock()

	l.mu.Lock()
	events, lost := l.pending, l.lost
	l.pending, l.lost = nil, 0
	now := l.now()
	for e, last := range l.recent {
		if now.Sub(last) >= repeatWindow {
			delete(l.recent, e)
		}
	}
	l.mu.Unlock()

	if len(events) == 0 {
		return nil
	}

	err := l.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucket)
		// Events are nearly always added at the end: leave little room for others.
		b.FillPercent = 0.95
		for i := range events {
			value, err := json.Marshal(&events[i])
			if err != nil {
				return err
			}
			l.seq++
			if err := b.Put(eventKey(events[i].Time, l.seq), value); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		// Such as a full disk: try again later, up to maxPending.
		l.mu.Lock()
		l.pending = append(events, l.pending...)
		if over := len(l.pending) - maxPending; over > 0 {
			l.pending = l.pending[:maxPending]
			lost += over
		}
		l.lost += lost
		l.mu.Unlock()
		return fmt.Errorf("could not write %d events: %w", len(events), err)
	}
	if lost > 0 {
		return fmt.Errorf("%d events were lost", lost)
	}
	return nil
}

// prune deletes the events that are older than the retention.
func (l *Log) prune() error {
	limit := eventKey(l.now().Add(-l.retention), 0)
	for {
		deleted := 0
		err := l.db.Update(func(tx *bolt.Tx) error {
			// The keys are collected first as deleting moves the cursor.
			var keys [][]byte
			c := tx.Bucket(bucket).Cursor()
			for k, _ := c.First(); k != nil && string(k) < string(limit) && len(keys) < pruneBatch; k, _ = c.Next() {
				keys = append(keys, bytes.Clone(k))
			}
			for _, k := range keys {
				if err := tx.Bucket(bucket).Delete(k); err != nil {
					return err
				}
			}
			deleted = len(keys)
			return nil
		})
		if err != nil || deleted < pruneBatch {
			return err
		}
	}
}

// Query selects events. The zero value of a field does not limit them.
type Query struct {
	From, To time.Time
	Action   Action
	Result   Result
	// Text is looked for in every other field, ignoring case.
	Text string
	// Before is the ID to go on from, as given by a previous search.
	Before string
	Limit  int
}

// ErrInvalidQuery is returned for an invalid Before.
var ErrInvalidQuery = errors.New("invalid query")

// Search returns the events that match, starting from the last one. If there
// may be more, next is what to set Before to in order to get them. There can be
// a next even without events, as the time a search can take is limited.
func (l *Log) Search(q Query) (events []Event, next string, err error) {
	if err := l.flush(); err != nil {
		l.report(err)
	}

	if q.Limit <= 0 || q.Limit > maxLimit {
		q.Limit = maxLimit
	}
	text := strings.ToLower(strings.TrimSpace(q.Text))

	// The first key that is not wanted, going back in time.
	end := eventKey(l.now().Add(time.Hour), 0)
	if !q.To.IsZero() {
		end = eventKey(q.To, 0)
	}
	if q.Before != "" {
		before, err := hex.DecodeString(q.Before)
		if err != nil || len(before) != len(end) {
			return nil, "", ErrInvalidQuery
		}
		if string(before) < string(end) {
			end = before
		}
	}
	// Events are pruned once in a while: do not show the ones already expired.
	from := l.now().Add(-l.retention)
	if q.From.After(from) {
		from = q.From
	}
	start := eventKey(from, 0)

	events = []Event{}
	deadline := time.Now().Add(searchTime)
	err = l.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bucket).Cursor()
		k, v := c.Seek(end)
		if k == nil {
			k, v = c.Last()
		}
		for k != nil && string(k) >= string(end) {
			k, v = c.Prev()
		}

		for n := 1; k != nil && string(k) >= string(start); k, v = c.Prev() {
			var e Event
			if err := json.Unmarshal(v, &e); err != nil {
				return err
			}
			if e.matches(&q, text) {
				e.ID = hex.EncodeToString(k)
				events = append(events, e)
			}
			if n++; len(events) == q.Limit || (n%1000 == 0 && time.Now().After(deadline)) {
				next = hex.EncodeToString(k)
				return nil
			}
		}
		return nil
	})
	return events, next, err
}

func (e *Event) matches(q *Query, text string) bool {
	if (q.Action != "" && e.Action != q.Action) || (q.Result != "" && e.Result != q.Result) {
		return false
	}
	if text == "" {
		return true
	}
	for _, field := range []string{e.User, e.IP, e.Path, e.Target, e.Share, e.Detail} {
		if strings.Contains(strings.ToLower(field), text) {
			return true
		}
	}
	return false
}
