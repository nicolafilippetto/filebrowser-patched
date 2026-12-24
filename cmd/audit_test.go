package cmd

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/filebrowser/filebrowser/v2/audit"
)

func TestAuditRetention(t *testing.T) {
	require.NoError(t, rootCmd.ParseFlags(nil))
	for value, days := range map[string]int{
		"30": 30, "365": 365, "29": 180, "0": 180, "-1": 180, "abc": 180, "90d": 180, "99999999999": 36500,
	} {
		t.Setenv("FB_AUDIT_RETENTION_DAYS", value)
		v, err := initViper(rootCmd)
		require.NoError(t, err)
		require.Equal(t, days, int(auditRetention(v)/day), value)
	}
}

func TestAuditRetentionDefault(t *testing.T) {
	require.NoError(t, rootCmd.ParseFlags(nil))
	v, err := initViper(rootCmd)
	require.NoError(t, err)
	require.Equal(t, audit.DefaultRetention, auditRetention(v))
}

func TestAuditPath(t *testing.T) {
	dir := t.TempDir()
	path, err := auditPath(filepath.Join(dir, "filebrowser.db"))
	require.NoError(t, err)
	require.Equal(t, filepath.Join(dir, "filebrowser.audit.db"), path)
}
