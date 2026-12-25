package fbhttp

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"

	"github.com/filebrowser/filebrowser/v2/auth"
	"github.com/filebrowser/filebrowser/v2/settings"
)

func TestPagePolicy(t *testing.T) {
	e := newTwoFactorEnv(t)
	index, _ := getStaticHandlers(e.st, &settings.Server{}, fstest.MapFS{"public/index.html": {Data: []byte(`<script nonce="[{[ .Nonce ]}]">x</script>`)}})
	get := func() (nonce, policy string) {
		t.Helper()
		rec := httptest.NewRecorder()
		index.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/files/", http.NoBody))
		require.Equal(t, http.StatusOK, rec.Code)
		require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
		found := regexp.MustCompile(`^<script nonce="(\w{20,})">x</script>$`).FindStringSubmatch(rec.Body.String())
		require.Len(t, found, 2, rec.Body)
		return found[1], rec.Header().Get("Content-Security-Policy")
	}

	nonce, policy := get()
	require.Contains(t, policy, "script-src 'nonce-"+nonce+"' 'strict-dynamic' 'self';")
	require.NotRegexp(t, `unsafe-eval|script-src[^;]*unsafe-inline|https?:|\*`, policy)
	again, _ := get()
	require.NotEqual(t, nonce, again)

	require.NoError(t, e.st.Auth.Save(&auth.JSONAuth{ReCaptcha: &auth.ReCaptcha{Host: "https://www.google.com", Key: "k", Secret: "s"}}))
	_, policy = get()
	require.Contains(t, policy, "frame-src 'self' blob: https://www.google.com;")

	// Nothing else gets into the header.
	for _, host := range []string{"", "x; script-src *", "javascript:alert(1)"} {
		require.Equal(t, pagePolicy("n", ""), pagePolicy("n", host))
	}
	require.NotContains(t, pagePolicy("n", "https://a b; script-src *"), "*")
}
