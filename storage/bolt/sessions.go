package bolt

import (
	"errors"

	"github.com/asdine/storm/v3"

	"github.com/filebrowser/filebrowser/v2/sessions"
)

type sessionsBackend struct {
	db *storm.DB
}

func (s sessionsBackend) All() ([]*sessions.Revoked, error) {
	var v []*sessions.Revoked
	err := s.db.All(&v)
	if errors.Is(err, storm.ErrNotFound) {
		return nil, nil
	}
	return v, err
}

func (s sessionsBackend) Save(r *sessions.Revoked) error {
	return s.db.Save(r)
}

func (s sessionsBackend) Delete(id string) error {
	err := s.db.DeleteStruct(&sessions.Revoked{ID: id})
	if errors.Is(err, storm.ErrNotFound) {
		return nil
	}
	return err
}
