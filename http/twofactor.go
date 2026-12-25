package fbhttp

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/filebrowser/filebrowser/v2/audit"
	"github.com/filebrowser/filebrowser/v2/auth"
	fberrors "github.com/filebrowser/filebrowser/v2/errors"
	"github.com/filebrowser/filebrowser/v2/twofactor"
	"github.com/filebrowser/filebrowser/v2/users"
)

const (
	// challengeTime is how long there is to type the code after the password,
	// which may include installing the app.
	challengeTime = 10 * time.Minute

	challengeIssuer = "File Browser login"
)

// codeAttempts limits the attempts at guessing a code. There are far fewer codes
// than passwords, and only who has the password gets to try, so it is stricter
// and nobody else can use it to lock the user out.
var codeAttempts = newCodeLimiter()

func newCodeLimiter() *attemptLimiter {
	l := newAttemptLimiter()
	l.perPair, l.perAccount = 5, 5
	return l
}

// usesTwoFactor reports whether it applies: with the other methods, whoever
// authenticates the user is in charge of it.
func (d *data) usesTwoFactor() bool {
	return d.settings.AuthMethod == auth.MethodJSONAuth && d.store.TwoFactor != nil
}

// credential identifies what the user logs in with. See credentialFingerprint.
func (d *data) credential(user *users.User) (string, error) {
	if !d.usesTwoFactor() {
		return credentialFingerprint(d.settings.Key, user, ""), nil
	}
	second, err := d.store.TwoFactor.Session(user.ID)
	if err != nil {
		return "", err
	}
	return credentialFingerprint(d.settings.Key, user, second), nil
}

// challenge proves that the password was right, for as long as the user takes to
// type the code. It is not a token: its key is another one.
type challenge struct {
	UserID uint `json:"uid"`
	// Credential makes it void if the password or the second factor change.
	Credential string `json:"cred"`
	jwt.RegisteredClaims
}

func (d *data) challengeKey() []byte {
	return deriveKey(d.settings.Key, "two-factor challenge")
}

type challengeResponse struct {
	// TwoFactor is "code" if the user has to type one, or "setup" if they have to
	// set it up first with the secret.
	TwoFactor string `json:"twoFactor"`
	Challenge string `json:"challenge"`
	*setupResponse
}

type setupResponse struct {
	Secret string `json:"secret"`
	URI    string `json:"uri"`
}

type recoveryResponse struct {
	RecoveryCodes []string `json:"recoveryCodes"`
	// Token is only sent when logging in.
	Token string `json:"token,omitempty"`
}

func (d *data) beginSetup(user *users.User) (*setupResponse, error) {
	secret, err := d.store.TwoFactor.Begin(user.ID)
	if err != nil {
		return nil, err
	}
	issuer := d.settings.Branding.Name
	if issuer == "" {
		issuer = "File Browser"
	}
	return &setupResponse{Secret: secret, URI: twofactor.URI(issuer, user.Username, secret)}, nil
}

// askSecondFactor answers a login whose password was right if the user needs
// something else. Otherwise it returns false, and nothing was answered.
func askSecondFactor(w http.ResponseWriter, d *data, user *users.User) (bool, error) {
	if !d.usesTwoFactor() {
		return false, nil
	}
	status, err := d.store.TwoFactor.Status(user.ID)
	if err != nil || (!status.Enabled && !status.Required) {
		return false, err
	}

	res := &challengeResponse{TwoFactor: "code"}
	if !status.Enabled {
		res.TwoFactor = "setup"
		if res.setupResponse, err = d.beginSetup(user); err != nil {
			return false, err
		}
	}
	credential, err := d.credential(user)
	if err != nil {
		return false, err
	}
	res.Challenge, err = jwt.NewWithClaims(jwt.SigningMethodHS256, &challenge{
		UserID:     user.ID,
		Credential: credential,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(challengeTime)),
			Issuer:    challengeIssuer,
		},
	}).SignedString(d.challengeKey())
	if err != nil {
		return false, err
	}

	body, err := json.Marshal(res)
	if err != nil {
		return false, err
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	// The login is not over, and what does not know about this must not take the
	// answer for a token.
	w.WriteHeader(http.StatusUnauthorized)
	_, err = w.Write(body)
	return true, err
}

// loginCodeHandler is the second step of a login.
func loginCodeHandler(tokenExpireTime time.Duration) handleFunc {
	return func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
		if r.Body == nil || !d.usesTwoFactor() {
			return http.StatusBadRequest, nil
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxAuthBodySize)
		var body struct {
			Challenge string `json:"challenge"`
			Code      string `json:"code"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			return http.StatusBadRequest, nil
		}

		var c challenge
		_, err := jwt.ParseWithClaims(body.Challenge, &c, func(*jwt.Token) (any, error) { return d.challengeKey(), nil },
			jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithExpirationRequired(), jwt.WithIssuer(challengeIssuer))
		if err != nil {
			d.event.Action = ""
			return http.StatusUnauthorized, nil
		}
		user, err := d.store.Users.Get(d.server.Root, d.server.FollowExternalSymlinks, c.UserID)
		if errors.Is(err, fberrors.ErrNotExist) {
			d.event.Action = ""
			return http.StatusUnauthorized, nil
		}
		if err != nil {
			return http.StatusInternalServerError, err
		}
		d.event.User = user.Username
		credential, err := d.credential(user)
		if err != nil {
			return http.StatusInternalServerError, err
		}
		if credential != c.Credential {
			d.event.Action = ""
			return http.StatusUnauthorized, nil
		}
		status, err := d.store.TwoFactor.Status(user.ID)
		if err != nil {
			return http.StatusInternalServerError, err
		}

		var recoveryCodes []string
		answer, err := checkCode(w, r, d, user, func() (err error) {
			if !status.Enabled {
				recoveryCodes, err = d.store.TwoFactor.Confirm(user.ID, body.Code)
				return err
			}
			recovery, err := d.store.TwoFactor.Verify(user.ID, body.Code)
			if recovery {
				d.event.Detail = detailRecoveryCode
			}
			return err
		})
		if answer != 0 {
			return answer, err
		}

		d.session, err = newSessionID()
		if err != nil {
			return http.StatusInternalServerError, err
		}
		if status.Enabled {
			return printToken(w, r, d, user, tokenExpireTime)
		}

		d.event.Detail = detailTwoFactorOn
		token, err := signedToken(d, user, tokenExpireTime)
		if err != nil {
			return http.StatusInternalServerError, err
		}
		return renderJSON(w, r, &recoveryResponse{RecoveryCodes: recoveryCodes, Token: token})
	}
}

// checkCode runs the verification of a code within the limits. The status is
// other than 0 if it is not accepted.
func checkCode(w http.ResponseWriter, r *http.Request, d *data, user *users.User, verify func() error) (int, error) {
	tried, wait := codeAttempts.begin(r, "code", user.Username)
	if tried == nil {
		return tooManyAttempts(w, wait)
	}
	err := verify()
	switch {
	case errors.Is(err, twofactor.ErrWrongCode):
		d.event.Result, d.event.Detail = audit.Denied, detailWrongCode
		return http.StatusForbidden, nil
	case err != nil:
		return http.StatusInternalServerError, err
	}
	tried.succeeded()
	return 0, nil
}

type twoFactorBody struct {
	CurrentPassword string `json:"current_password"`
	Code            string `json:"code"`
	Required        bool   `json:"required"`
}

// withTwoFactor is for the requests about the second factor of the user in the
// path. Any change needs the password of who makes it.
func withTwoFactor(needsPassword bool, fn func(w http.ResponseWriter, r *http.Request, d *data, id uint, body *twoFactorBody) (int, error)) handleFunc {
	return withSelfOrAdmin(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
		if !d.usesTwoFactor() {
			return http.StatusNotFound, nil
		}
		id := d.raw.(uint)
		if _, err := d.store.Users.Get(d.server.Root, d.server.FollowExternalSymlinks, id); err != nil {
			return errToStatus(err), err
		}

		body := &twoFactorBody{}
		if r.Method != http.MethodGet {
			r.Body = http.MaxBytesReader(w, r.Body, maxAuthBodySize)
			if err := json.NewDecoder(r.Body).Decode(body); err != nil {
				return http.StatusBadRequest, nil
			}
		}
		if needsPassword {
			if status, err := checkCurrentPassword(w, r, d, body.CurrentPassword); status != 0 {
				return status, err
			}
		}
		return fn(w, r, d, id, body)
	})
}

// canChangeOwn reports whether the user can turn it on and off for themselves.
// Accounts whose password is locked are meant to be shared: any of the people
// using one would lock out the others.
func canChangeOwn(d *data, id uint) bool {
	return id == d.user.ID && (d.user.Perm.Admin || !d.user.LockPassword)
}

// verifyOwn asks for the current code before changing what gives it.
func verifyOwn(w http.ResponseWriter, r *http.Request, d *data, code string) (int, error) {
	status, err := d.store.TwoFactor.Status(d.user.ID)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if !status.Enabled {
		return 0, nil
	}
	return checkCode(w, r, d, d.user, func() error {
		_, err := d.store.TwoFactor.Verify(d.user.ID, code)
		return err
	})
}

var twoFactorListHandler = withAdmin(func(w http.ResponseWriter, r *http.Request, d *data) (int, error) {
	if !d.usesTwoFactor() {
		return http.StatusNotFound, nil
	}
	all, err := d.store.TwoFactor.All()
	if err != nil {
		return http.StatusInternalServerError, err
	}
	return renderJSON(w, r, all)
})

var twoFactorGetHandler = withTwoFactor(false, func(w http.ResponseWriter, r *http.Request, d *data, id uint, _ *twoFactorBody) (int, error) {
	status, err := d.store.TwoFactor.Status(id)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	return renderJSON(w, r, status)
})

// twoFactorBeginHandler gives the user the secret for the app. Nothing changes
// until it is confirmed.
var twoFactorBeginHandler = withTwoFactor(true, func(w http.ResponseWriter, r *http.Request, d *data, id uint, body *twoFactorBody) (int, error) {
	if !canChangeOwn(d, id) {
		return http.StatusForbidden, nil
	}
	if status, err := verifyOwn(w, r, d, body.Code); status != 0 {
		return status, err
	}
	setup, err := d.beginSetup(d.user)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	d.event.Action = ""
	return renderJSON(w, r, setup)
})

func twoFactorConfirmHandler(tokenExpireTime time.Duration) handleFunc {
	return withTwoFactor(false, func(w http.ResponseWriter, r *http.Request, d *data, id uint, body *twoFactorBody) (int, error) {
		if !canChangeOwn(d, id) {
			return http.StatusForbidden, nil
		}
		var codes []string
		status, err := checkCode(w, r, d, d.user, func() (err error) {
			codes, err = d.store.TwoFactor.Confirm(id, body.Code)
			return err
		})
		if status != 0 {
			return status, err
		}
		d.event.Detail = detailTwoFactorOn
		if err := startNewSession(w, d, d.user, tokenExpireTime); err != nil {
			return http.StatusInternalServerError, err
		}
		return renderJSON(w, r, &recoveryResponse{RecoveryCodes: codes})
	})
}

func twoFactorDeleteHandler(tokenExpireTime time.Duration) handleFunc {
	return withTwoFactor(true, func(w http.ResponseWriter, r *http.Request, d *data, id uint, body *twoFactorBody) (int, error) {
		if id == d.user.ID {
			status, err := d.store.TwoFactor.Status(id)
			if err != nil {
				return http.StatusInternalServerError, err
			}
			if !canChangeOwn(d, id) || status.Required {
				return http.StatusForbidden, nil
			}
			if status, err := verifyOwn(w, r, d, body.Code); status != 0 {
				return status, err
			}
		}
		if err := d.store.TwoFactor.Reset(id); err != nil {
			return http.StatusInternalServerError, err
		}
		d.event.Detail = detailTwoFactorOff
		if id == d.user.ID {
			if err := startNewSession(w, d, d.user, tokenExpireTime); err != nil {
				return http.StatusInternalServerError, err
			}
		}
		return http.StatusOK, nil
	})
}

// twoFactorRequireHandler lets administrators decide who must have it. The
// sessions of the users that did not set it up end.
var twoFactorRequireHandler = withTwoFactor(true, func(_ http.ResponseWriter, _ *http.Request, d *data, id uint, body *twoFactorBody) (int, error) {
	if !d.user.Perm.Admin {
		return http.StatusForbidden, nil
	}
	if err := d.store.TwoFactor.Require(id, body.Required); err != nil {
		return http.StatusInternalServerError, err
	}
	d.event.Detail = detailTwoFactorOptional
	if body.Required {
		d.event.Detail = detailTwoFactorRequired
	}
	return http.StatusOK, nil
})
