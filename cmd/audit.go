package cmd

import (
	"log"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/viper"

	"github.com/filebrowser/filebrowser/v2/audit"
)

const (
	day = 24 * time.Hour

	defaultAuditDays = int(audit.DefaultRetention / day)
	minAuditDays     = int(audit.MinRetention / day)
	// maxAuditDays is a hundred years, which is as good as forever.
	maxAuditDays = 36500
)

// openAuditLog opens the activity log, that is next to the database. It is not
// in it so that the database remains the one of the original File Browser. A
// problem with the log does not prevent the files from being available.
func openAuditLog(v *viper.Viper) *audit.Log {
	path, err := auditPath(v.GetString("database"))
	if err != nil {
		log.Printf("WARNING: the activity is NOT being recorded: %v", err)
		return nil
	}

	retention := auditRetention(v)
	l, err := audit.Open(path, retention)
	if err != nil {
		log.Printf("WARNING: the activity is NOT being recorded: could not open %s: %v", path, err)
		return nil
	}
	log.Printf("Recording the activity in %s for %d days", path, retention/day)
	return l
}

// auditPath returns the path of the log for the given database, such as
// filebrowser.audit.db for filebrowser.db.
func auditPath(database string) (string, error) {
	path, err := filepath.Abs(database)
	return strings.TrimSuffix(path, filepath.Ext(path)) + ".audit.db", err
}

func auditRetention(v *viper.Viper) time.Duration {
	days := v.GetInt("auditRetentionDays")
	if days < minAuditDays {
		log.Printf("WARNING: ignoring an audit retention of %q days, as it has to be a number from %d: using %d",
			v.GetString("auditRetentionDays"), minAuditDays, defaultAuditDays)
		days = defaultAuditDays
	}
	return time.Duration(min(days, maxAuditDays)) * day
}
