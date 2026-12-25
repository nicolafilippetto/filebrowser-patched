package storage

import (
	"github.com/filebrowser/filebrowser/v2/audit"
	"github.com/filebrowser/filebrowser/v2/auth"
	"github.com/filebrowser/filebrowser/v2/sessions"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/share"
	"github.com/filebrowser/filebrowser/v2/twofactor"
	"github.com/filebrowser/filebrowser/v2/users"
)

// Storage is a storage powered by a Backend which makes the necessary
// verifications when fetching and saving data to ensure consistency.
type Storage struct {
	Users     users.Store
	Share     *share.Storage
	Auth      *auth.Storage
	Settings  *settings.Storage
	Sessions  *sessions.Storage
	TwoFactor *twofactor.Storage
	// Audit is nil if the activity is not recorded.
	Audit *audit.Log
}
