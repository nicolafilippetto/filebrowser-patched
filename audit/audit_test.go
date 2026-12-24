package audit

import (
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func start(t *testing.T, path string) *Log {
	t.Helper()
	l, err := Open(path, MinRetention)
	require.NoError(t, err)
	return l
}

// idle opens a log that does nothing on its own.
func idle(t *testing.T) *Log {
	t.Helper()
	l, err := open(filepath.Join(t.TempDir(), "audit.db"), MinRetention)
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.db.Close() })
	return l
}

func paths(events []Event) []string {
	var all []string
	for _, e := range events {
		all = append(all, e.Path)
	}
	return all
}

func TestSearch(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "audit.db")
	l := start(t, file)
	now := time.Now()
	add := func(ago time.Duration, e Event) {
		e.Time = now.Add(-ago)
		l.Record(e)
	}
	add(3*time.Hour, Event{Action: Upload, Result: OK, User: "bob", IP: "203.0.113.5", Path: "/a"})
	add(1*time.Hour, Event{Action: Delete, Result: Denied, User: "Ann", Path: "/c"})
	add(2*time.Hour, Event{Action: Move, Result: OK, User: "bob", Path: "/b", Target: "/Città/x"})
	add(MinRetention+time.Hour, Event{Action: Upload, Result: OK, Path: "/old"})

	search := func(q Query) []string {
		t.Helper()
		events, next, err := l.Search(q)
		require.NoError(t, err)
		require.Empty(t, next)
		return paths(events)
	}
	require.Equal(t, []string{"/c", "/b", "/a"}, search(Query{}), "last ones first, without the expired one")
	require.Equal(t, []string{"/c"}, search(Query{Action: Delete}))
	require.Equal(t, []string{"/b", "/a"}, search(Query{Result: OK}))
	require.Equal(t, []string{"/b", "/a"}, search(Query{Text: " BOB "}))
	require.Equal(t, []string{"/b"}, search(Query{Text: "CITTÀ"}))
	require.Equal(t, []string{"/a"}, search(Query{Text: "113.5"}))
	require.Equal(t, []string{"/b"}, search(Query{From: now.Add(-150 * time.Minute), To: now.Add(-90 * time.Minute)}))
	require.Empty(t, search(Query{Text: "nothing"}))

	// One at a time, and after opening it again.
	require.NoError(t, l.Close())
	l = start(t, file)
	defer l.Close()
	var got []string
	next := ""
	for range 3 {
		events, n, err := l.Search(Query{Limit: 1, Before: next})
		require.NoError(t, err)
		got, next = append(got, paths(events)...), n
	}
	require.Equal(t, []string{"/c", "/b", "/a"}, got)
	events, next, err := l.Search(Query{Limit: 1, Before: next})
	require.NoError(t, err)
	require.Empty(t, events)
	require.Empty(t, next)

	for _, before := range []string{"zz", "00", strings.Repeat("0", 100)} {
		_, _, err := l.Search(Query{Before: before})
		require.ErrorIs(t, err, ErrInvalidQuery)
	}
}

func TestPrune(t *testing.T) {
	t.Parallel()
	l := idle(t)
	now := time.Now()
	for i := range pruneBatch + 10 {
		l.Record(Event{Time: now.Add(-MinRetention - time.Duration(i+1)*time.Second), Action: Upload, Path: "/old"})
	}
	l.Record(Event{Time: now.Add(-MinRetention + time.Minute), Action: Upload, Path: "/new"})
	require.NoError(t, l.flush())
	require.NoError(t, l.prune())

	// Look for them with a longer retention, which would show what is left.
	l.retention *= 2
	events, _, err := l.Search(Query{})
	require.NoError(t, err)
	require.Equal(t, []string{"/new"}, paths(events))
}

func TestRepeatedEvents(t *testing.T) {
	t.Parallel()
	l := idle(t)
	now := time.Now()
	l.now = func() time.Time { return now }

	for range 3 {
		l.Record(Event{Time: now, Action: Download, Result: OK, Path: "/iso"})
		l.Record(Event{Time: now, Action: Login, Result: Denied, IP: "1"})
		l.Record(Event{Time: now, Action: Login, Result: Blocked, IP: "1"})
		l.Record(Event{Time: now, Action: Delete, Result: OK, Path: "/x"})
	}
	l.Record(Event{Time: now, Action: Download, Result: OK, Path: "/iso", User: "bob"})
	now = now.Add(repeatWindow)
	l.Record(Event{Time: now, Action: Download, Result: OK, Path: "/iso"})

	count := func(a Action) int {
		events, _, err := l.Search(Query{Action: a})
		require.NoError(t, err)
		return len(events)
	}
	require.Equal(t, 3, count(Download))
	require.Equal(t, 3+1, count(Login))
	require.Equal(t, 3, count(Delete))
}

func TestLimits(t *testing.T) {
	t.Parallel()
	var none *Log
	none.Record(Event{})
	require.NoError(t, none.Close())

	l := start(t, filepath.Join(t.TempDir(), "audit.db"))
	defer l.Close()
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			for j := range 50 {
				l.Record(Event{Time: time.Now(), Action: Upload, Path: strconv.Itoa(i*50+j) + strings.Repeat("à", maxText)})
				if j%25 == 0 {
					_, _, _ = l.Search(Query{Limit: 1})
				}
			}
		})
	}
	wg.Wait()

	seen, next := map[string]bool{}, ""
	for {
		events, n, err := l.Search(Query{Before: next})
		require.NoError(t, err)
		for _, e := range events {
			require.LessOrEqual(t, len(e.Path), maxText+len("…"))
			seen[e.Path] = true
		}
		if next = n; next == "" {
			break
		}
	}
	require.Len(t, seen, 1000)
}
