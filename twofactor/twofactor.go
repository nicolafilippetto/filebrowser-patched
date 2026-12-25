// Package twofactor keeps the second factor of the users: a code that changes
// every 30 seconds, given by an app on their phone, or one of the recovery
// codes for when they do not have it.
package twofactor

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"
)

const (
	secretSize    = 20
	recoveryCodes = 10
)

// ErrWrongCode is returned for a code that is not valid, or was already used.
var ErrWrongCode = errors.New("the code is not valid")

// TwoFactor is what is stored for a user. It is not a part of the user, so that
// it cannot end up in what is sent to the browser, and so that a version that
// does not know about it does not lose it by saving the user.
type TwoFactor struct {
	UserID uint `storm:"id"`
	// Required users have to set it up the next time they log in.
	Required bool
	// Secret is empty until the user confirms it by typing a code.
	Secret []byte
	// Pending is the secret that is being set up.
	Pending []byte
	// LastStep is the period of the last code used.
	LastStep int64
	// Recovery has the hashes of the recovery codes that were not used. They are
	// random enough not to need a slow one.
	Recovery [][]byte
}

// Status is what can be told about the second factor of a user.
type Status struct {
	Enabled  bool `json:"enabled"`
	Required bool `json:"required"`
	// RecoveryCodes is how many are left.
	RecoveryCodes int `json:"recoveryCodes"`
}

// StorageBackend is the interface to implement for a storage of second factors.
type StorageBackend interface {
	All() ([]*TwoFactor, error)
	// Get returns nil if there is nothing about the user.
	Get(id uint) (*TwoFactor, error)
	Save(t *TwoFactor) error
	Delete(id uint) error
}

// Storage is a storage of second factors.
type Storage struct {
	back StorageBackend
	// mu is held from reading to saving, or a code could be used twice.
	mu  sync.Mutex
	now func() time.Time
}

// NewStorage creates a storage of second factors from a backend.
func NewStorage(back StorageBackend) *Storage {
	return &Storage{back: back, now: time.Now}
}

func (t *TwoFactor) status() Status {
	return Status{Enabled: len(t.Secret) > 0, Required: t.Required, RecoveryCodes: len(t.Recovery)}
}

func (s *Storage) get(id uint) (*TwoFactor, error) {
	t, err := s.back.Get(id)
	if t == nil && err == nil {
		t = &TwoFactor{UserID: id}
	}
	return t, err
}

func (s *Storage) update(id uint, fn func(t *TwoFactor) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.get(id)
	if err != nil {
		return err
	}
	if err := fn(t); err != nil {
		return err
	}
	return s.back.Save(t)
}

// Status returns the one of a user.
func (s *Storage) Status(id uint) (Status, error) {
	t, err := s.get(id)
	if err != nil {
		return Status{}, err
	}
	return t.status(), nil
}

// All returns the status of every user that has something to tell.
func (s *Storage) All() (map[uint]Status, error) {
	all, err := s.back.All()
	if err != nil {
		return nil, err
	}
	statuses := make(map[uint]Status, len(all))
	for _, t := range all {
		statuses[t.UserID] = t.status()
	}
	return statuses, nil
}

// Session identifies what the sessions of the user were opened with, so that
// they end when it changes. It is empty without a second factor.
func (s *Storage) Session(id uint) (string, error) {
	t, err := s.get(id)
	switch {
	case err != nil:
		return "", err
	case len(t.Secret) > 0:
		sum := sha256.Sum256(t.Secret)
		return hex.EncodeToString(sum[:]), nil
	case t.Required:
		return "required", nil
	}
	return "", nil
}

// Begin creates the secret for the app of the user. The current one, if any,
// stays until Confirm is called.
func (s *Storage) Begin(id uint) (string, error) {
	secret := make([]byte, secretSize)
	if _, err := rand.Read(secret); err != nil {
		return "", err
	}
	err := s.update(id, func(t *TwoFactor) error {
		t.Pending = secret
		return nil
	})
	return encoding.EncodeToString(secret), err
}

// Confirm starts using the secret made by Begin if the code is the one that the
// app gives for it. It returns new recovery codes, which cannot be read again.
func (s *Storage) Confirm(id uint, code string) ([]string, error) {
	codes := make([]string, recoveryCodes)
	err := s.update(id, func(t *TwoFactor) error {
		if len(t.Pending) == 0 {
			return ErrWrongCode
		}
		step, ok := matchTOTP(t.Pending, normalize(code), s.now(), 0)
		if !ok {
			return ErrWrongCode
		}
		t.Recovery = make([][]byte, recoveryCodes)
		for i := range codes {
			random := make([]byte, 10)
			if _, err := rand.Read(random); err != nil {
				return err
			}
			code := strings.ToLower(encoding.EncodeToString(random))
			codes[i] = code[:4] + "-" + code[4:8] + "-" + code[8:12] + "-" + code[12:]
			t.Recovery[i] = hash(normalize(code))
		}
		t.Secret, t.Pending, t.LastStep = t.Pending, nil, step
		return nil
	})
	if err != nil {
		return nil, err
	}
	return codes, nil
}

// Verify checks the code of a user, which can be used only once. It reports
// whether it was a recovery code.
func (s *Storage) Verify(id uint, code string) (recovery bool, err error) {
	code = normalize(code)
	err = s.update(id, func(t *TwoFactor) error {
		if len(t.Secret) == 0 {
			return ErrWrongCode
		}
		if step, ok := matchTOTP(t.Secret, code, s.now(), t.LastStep); ok {
			t.LastStep = step
			return nil
		}
		sum := hash(code)
		for i, other := range t.Recovery {
			if subtle.ConstantTimeCompare(sum, other) == 1 {
				t.Recovery = append(t.Recovery[:i], t.Recovery[i+1:]...)
				recovery = true
				return nil
			}
		}
		return ErrWrongCode
	})
	return recovery, err
}

// Require sets whether the user must have it.
func (s *Storage) Require(id uint, required bool) error {
	return s.update(id, func(t *TwoFactor) error {
		t.Required = required
		return nil
	})
}

// Reset forgets the app and the recovery codes of the user, who has to set it up
// again if it is required.
func (s *Storage) Reset(id uint) error {
	return s.update(id, func(t *TwoFactor) error {
		*t = TwoFactor{UserID: id, Required: t.Required}
		return nil
	})
}

// Delete forgets everything about a user that was deleted.
func (s *Storage) Delete(id uint) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.back.Delete(id)
}

// normalize allows for the spaces and dashes that make codes easier to read.
func normalize(code string) string {
	return strings.ToLower(strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(code)))
}

func hash(code string) []byte {
	sum := sha256.Sum256([]byte(code))
	return sum[:]
}
