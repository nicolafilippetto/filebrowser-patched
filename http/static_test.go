package fbhttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	"github.com/filebrowser/filebrowser/v2/settings"
)

// The name of the instance is written inside of a script of the page.
func TestIndexEscapesTheSettings(t *testing.T) {
	const name = `</script><script>alert(1)</script> it's "ours" & \ ` + "\u2028"

	index, err := os.ReadFile("../frontend/public/index.html")
	require.NoError(t, err)
	e := newTwoFactorEnv(t)
	set, err := e.st.Settings.Get()
	require.NoError(t, err)
	set.Branding.Name = name
	require.NoError(t, e.st.Settings.Save(set))

	handler, _ := getStaticHandlers(e.st, &settings.Server{BaseURL: "/base"}, fstest.MapFS{"public/index.html": {Data: index}})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", http.NoBody))
	require.Equal(t, http.StatusOK, rec.Code)
	page := rec.Body.String()
	require.NotContains(t, page, "<script>alert")

	found := regexp.MustCompile(`window\.FileBrowser = (.*);`).FindStringSubmatch(page)
	require.Len(t, found, 2)
	var data map[string]any
	require.NoError(t, json.Unmarshal([]byte(found[1]), &data))
	require.Equal(t, name, data["Name"])
	require.Equal(t, "/base", data["BaseURL"])
	require.Equal(t, false, data["NoAuth"])
	require.NotContains(t, data, "Json")
}
