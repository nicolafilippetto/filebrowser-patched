// Package sessions keeps track of the sessions that were ended before their
// token expired.
package sessions

import (
	"sync"
	"time"
)

// Revoked is a session whose tokens must not be accepted anymore.
type Revoked struct {
	ID string `storm:"id"`
	// Expires is the unix time at which every token of the session has expired,
	// so that it does not need to be remembered any longer.
	Expires int64
}

// StorageBackend is the interface to implement for a sessions storage.
type StorageBackend interface {
	All() ([]*Revoked, error)
	Save(r *Revoked) error
	Delete(id string) error
}

// Storage is a storage of revoked sessions. As it is consulted on every request
// it is kept in memory, and the backend only makes it survive a restart.
type Storage struct {
	back    StorageBackend
	mu      sync.RWMutex
	revoked map[string]int64
}

// NewStorage creates a sessions storage from a backend.
func NewStorage(back StorageBackend) (*Storage, error) {
	all, err := back.All()
	if err != nil {
		return nil, err
	}

	s := &Storage{back: back, revoked: make(map[string]int64, len(all))}
	for _, r := range all {
		s.revoked[r.ID] = r.Expires
	}
	return s, nil
}

// Revoke ends a session. Expires is when its last token does.
func (s *Storage) Revoke(id string, expires time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().Unix()
	for old, exp := range s.revoked {
		if exp >= now {
			continue
		}
		if err := s.back.Delete(old); err != nil {
			return err
		}
		delete(s.revoked, old)
	}

	if err := s.back.Save(&Revoked{ID: id, Expires: expires.Unix()}); err != nil {
		return err
	}
	s.revoked[id] = expires.Unix()
	return nil
}

// IsRevoked reports whether the session was ended.
func (s *Storage) IsRevoked(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.revoked[id]
	return ok
}
