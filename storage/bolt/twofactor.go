package bolt

import (
	"errors"

	"github.com/asdine/storm/v3"

	"github.com/filebrowser/filebrowser/v2/twofactor"
)

type twoFactorBackend struct {
	db *storm.DB
}

func (s twoFactorBackend) All() ([]*twofactor.TwoFactor, error) {
	var v []*twofactor.TwoFactor
	err := s.db.All(&v)
	if errors.Is(err, storm.ErrNotFound) {
		return nil, nil
	}
	return v, err
}

func (s twoFactorBackend) Get(id uint) (*twofactor.TwoFactor, error) {
	v := &twofactor.TwoFactor{}
	err := s.db.One("UserID", id, v)
	if errors.Is(err, storm.ErrNotFound) {
		return nil, nil
	}
	return v, err
}

func (s twoFactorBackend) Save(t *twofactor.TwoFactor) error {
	return s.db.Save(t)
}

func (s twoFactorBackend) Delete(id uint) error {
	err := s.db.DeleteStruct(&twofactor.TwoFactor{UserID: id})
	if errors.Is(err, storm.ErrNotFound) {
		return nil
	}
	return err
}
