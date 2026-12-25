package fbhttp

import (
	"io/fs"
	"net/http"

	"github.com/gorilla/mux"
	"github.com/spf13/afero"

	"github.com/filebrowser/filebrowser/v2/audit"
	"github.com/filebrowser/filebrowser/v2/files"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/storage"
)

type modifyRequest struct {
	What            string   `json:"what"`             // Answer to: what data type?
	Which           []string `json:"which"`            // Answer to: which fields?
	CurrentPassword string   `json:"current_password"` // Answer to: user logged password
}

func NewHandler(
	imgSvc ImgService,
	fileCache FileCache,
	uploadCache UploadCache,
	store *storage.Storage,
	server *settings.Server,
	assetsFs fs.FS,
) (http.Handler, error) {
	server.Clean()
	server.CaseInsensitiveFs = files.CaseInsensitive(afero.NewOsFs(), server.Root)

	r := mux.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Security-Policy", `default-src 'self'; style-src 'unsafe-inline';`)
			next.ServeHTTP(w, r)
		})
	})
	index, static := getStaticHandlers(store, server, assetsFs)

	monkey := func(fn handleFunc, prefix string) http.Handler {
		return handle(fn, prefix, store, server)
	}

	r.HandleFunc("/health", healthHandler)
	r.PathPrefix("/static").Handler(static)
	r.NotFoundHandler = index

	api := r.PathPrefix("/api").Subrouter()

	tokenExpirationTime := server.GetTokenExpirationTime(DefaultTokenExpirationTime)
	api.Handle("/login", monkey(audited(audit.Login, loginHandler(tokenExpirationTime)), ""))
	api.Handle("/login/2fa", monkey(audited(audit.Login, loginCodeHandler(tokenExpirationTime)), "")).Methods("POST")
	api.Handle("/signup", monkey(audited(audit.Signup, signupHandler), ""))
	api.Handle("/renew", monkey(renewHandler(tokenExpirationTime), ""))
	api.Handle("/logout", monkey(audited(audit.Logout, logoutHandler(tokenExpirationTime)), "")).Methods("POST")

	users := api.PathPrefix("/users").Subrouter()
	users.Handle("", monkey(usersGetHandler, "")).Methods("GET")
	users.Handle("", monkey(audited(audit.UserCreate, userPostHandler), "")).Methods("POST")
	users.Handle("/{id:[0-9]+}", monkey(audited(audit.UserEdit, userPutHandler(tokenExpirationTime)), "")).Methods("PUT")
	users.Handle("/{id:[0-9]+}", monkey(userGetHandler, "")).Methods("GET")
	users.Handle("/{id:[0-9]+}", monkey(audited(audit.UserDelete, userDeleteHandler), "")).Methods("DELETE")
	users.Handle("/2fa", monkey(twoFactorListHandler, "")).Methods("GET")
	users.Handle("/{id:[0-9]+}/2fa", monkey(twoFactorGetHandler, "")).Methods("GET")
	users.Handle("/{id:[0-9]+}/2fa", monkey(audited(audit.UserEdit, twoFactorBeginHandler), "")).Methods("POST")
	users.Handle("/{id:[0-9]+}/2fa/confirm", monkey(audited(audit.UserEdit, twoFactorConfirmHandler(tokenExpirationTime)), "")).Methods("POST")
	users.Handle("/{id:[0-9]+}/2fa", monkey(audited(audit.UserEdit, twoFactorRequireHandler), "")).Methods("PUT")
	users.Handle("/{id:[0-9]+}/2fa", monkey(audited(audit.UserEdit, twoFactorDeleteHandler(tokenExpirationTime)), "")).Methods("DELETE")

	api.PathPrefix("/resources/recursive").Handler(monkey(resourceGetRecursiveHandler, "/api/resources/recursive")).Methods("GET")
	api.PathPrefix("/resources").Handler(monkey(audited(audit.View, resourceGetHandler), "/api/resources")).Methods("GET")
	api.PathPrefix("/resources").Handler(monkey(audited(audit.Delete, resourceDeleteHandler(fileCache)), "/api/resources")).Methods("DELETE")
	api.PathPrefix("/resources").Handler(monkey(audited(audit.Upload, resourcePostHandler(fileCache)), "/api/resources")).Methods("POST")
	api.PathPrefix("/resources").Handler(monkey(audited(audit.Edit, resourcePutHandler), "/api/resources")).Methods("PUT")
	api.PathPrefix("/resources").Handler(monkey(audited(audit.Move, resourcePatchHandler(fileCache)), "/api/resources")).Methods("PATCH")

	api.PathPrefix("/tus").Handler(monkey(audited(audit.Upload, tusPostHandler(uploadCache)), "/api/tus")).Methods("POST")
	api.PathPrefix("/tus").Handler(monkey(tusHeadHandler(uploadCache), "/api/tus")).Methods("HEAD", "GET")
	api.PathPrefix("/tus").Handler(monkey(audited(audit.Upload, tusPatchHandler(uploadCache)), "/api/tus")).Methods("PATCH")
	api.PathPrefix("/tus").Handler(monkey(audited(audit.Delete, tusDeleteHandler(uploadCache)), "/api/tus")).Methods("DELETE")

	api.PathPrefix("/usage").Handler(monkey(diskUsage, "/api/usage")).Methods("GET")

	api.Handle("/shares", monkey(shareListHandler, "")).Methods("GET")
	api.PathPrefix("/share").Handler(monkey(shareGetsHandler, "/api/share")).Methods("GET")
	api.PathPrefix("/share").Handler(monkey(audited(audit.ShareCreate, sharePostHandler), "/api/share")).Methods("POST")
	api.PathPrefix("/share").Handler(monkey(audited(audit.ShareDelete, shareDeleteHandler), "/api/share")).Methods("DELETE")

	api.Handle("/settings", monkey(settingsGetHandler, "")).Methods("GET")
	api.Handle("/settings", monkey(audited(audit.SettingsEdit, settingsPutHandler), "")).Methods("PUT")

	api.Handle("/audit", monkey(auditHandler, "")).Methods("GET")

	api.PathPrefix("/raw").Handler(monkey(audited(audit.Download, rawHandler), "/api/raw")).Methods("GET")
	api.PathPrefix("/preview/{size}/{path:.*}").
		Handler(monkey(audited(audit.View, previewHandler(imgSvc, fileCache, server.EnableThumbnails, server.ResizePreview)), "/api/preview")).Methods("GET")
	api.PathPrefix("/search").Handler(monkey(searchHandler, "/api/search")).Methods("GET")
	api.PathPrefix("/subtitle").Handler(monkey(audited(audit.View, subtitleHandler), "/api/subtitle")).Methods("GET")

	public := api.PathPrefix("/public").Subrouter()
	public.PathPrefix("/dl").Handler(monkey(audited(audit.ShareDownload, publicDlHandler), "/api/public/dl/")).Methods("GET")
	public.PathPrefix("/share").Handler(monkey(audited(audit.ShareOpen, publicShareHandler), "/api/public/share/")).Methods("GET")

	return stripPrefix(server.BaseURL, r), nil
}
