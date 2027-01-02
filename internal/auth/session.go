package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/developmi/caddy-waf-ui/internal/config"
)

// sessionCookieName is the name of the session cookie (decision D3). There is
// no server-side state: the value is an expiry signed with the access token,
// so the raw secret never stays in the browser and a token rotation ends every
// session.
const sessionCookieName = "CADDY_UI_TOKEN"

// csrfContext is the fixed HMAC context used to derive the CSRF token from
// the secret: the raw secret never travels in the DOM (decision D1).
const csrfContext = "csrf"

// now is replaced by tests.
var now = time.Now

// generation is part of every session signature: logging out moves it, which
// ends the sessions issued before, captured copies included.
// It starts at the process start time, so a restart does not revive them.
var generation atomic.Uint64

func init() { generation.Store(uint64(time.Now().UnixNano())) }

// sessionMessage is what a session MAC of a generation signs.
func sessionMessage(current uint64, expiry string) string {
	return "session." + strconv.FormatUint(current, 10) + "." + expiry
}

// NewSessionValue returns a session cookie value valid for the configured
// inactivity timeout: "<unix expiry>.<HMAC-SHA256(token, expiry)>".
func NewSessionValue() string { return sessionValue(generation.Load()) }

func sessionValue(current uint64) string {
	expiry := strconv.FormatInt(now().Add(config.SessionTimeout()).Unix(), 10)
	return expiry + "." + sign(sessionMessage(current, expiry))
}

// sign returns the hex HMAC-SHA256 of message keyed by the access token.
func sign(message string) string {
	mac := hmac.New(sha256.New, []byte(tokenFromEnv()))
	mac.Write([]byte(message))
	return hex.EncodeToString(mac.Sum(nil))
}

func validSessionValue(value string) bool { return validIn(generation.Load(), value) }

func validIn(current uint64, value string) bool {
	expiry, mac, _ := strings.Cut(value, ".")
	if tokenFromEnv() == "" || !hmac.Equal([]byte(mac), []byte(sign(sessionMessage(current, expiry)))) {
		return false
	}
	seconds, err := strconv.ParseInt(expiry, 10, 64)
	return err == nil && now().Unix() < seconds
}

// tokenFromEnv returns the configured token (empty if unset).
// Centralized in config (finding J5-3).
func tokenFromEnv() string {
	return config.Token()
}

// tokenMatches compares the provided token against the configured one in
// constant time (same anti-timing pattern as bearer.go). An unconfigured
// token never validates.
func tokenMatches(provided string) bool {
	expected := tokenFromEnv()
	if expected == "" || provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

// bearerToken extracts the token from an Authorization Bearer header, or "".
func bearerToken(r *http.Request) string {
	parts := strings.SplitN(r.Header.Get("Authorization"), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "bearer") {
		return ""
	}
	return parts[1]
}

// HasValidSession reports whether the request carries a valid session:
// a CADDY_UI_TOKEN cookie or a valid Bearer (spec web-ui: "cookie or valid
// Bearer").
func HasValidSession(r *http.Request) bool { return hasSessionIn(generation.Load(), r) }

func hasSessionIn(current uint64, r *http.Request) bool {
	if cookie, err := r.Cookie(sessionCookieName); err == nil && validIn(current, cookie.Value) {
		return true
	}
	return tokenMatches(bearerToken(r))
}

// SetSessionCookie sets (or renews) the session cookie with HttpOnly; Secure;
// SameSite=Strict; Path=/ and the inactivity timeout as Max-Age (decision D3:
// loopback is a secure context, which is why Secure works over plain HTTP).
// ponytail: sliding window without an absolute lifetime; add one if a session
// must end while in use.
func SetSessionCookie(w http.ResponseWriter) { setSessionCookie(w, generation.Load()) }

func setSessionCookie(w http.ResponseWriter, current uint64) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sessionValue(current),
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(config.SessionTimeout() / time.Second),
	})
}

// Login validates the credential (constant-time comparison) and, if valid,
// sets the session cookie. Returns true only if the session was established.
func Login(w http.ResponseWriter, provided string) bool {
	if !tokenMatches(provided) {
		return false
	}
	SetSessionCookie(w)
	return true
}

// Logout ends every session and expires the client's cookie.
func Logout(w http.ResponseWriter) {
	generation.Add(1)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
		Expires:  time.Unix(1, 0), // already expired
	})
}

// Session protects the SSR pages: it accepts a valid session cookie or
// Bearer; without a session it redirects to /login (302, spec web-ui)
// instead of responding 401, because the expected client is a browser.
func Session(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// One read: a logout during this request must also void the renewal.
		current := generation.Load()
		if !hasSessionIn(current, r) {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		if tokenFromEnv() != "" && bearerToken(r) == "" {
			setSessionCookie(w, current)
		}
		next.ServeHTTP(w, r)
	})
}

// CSRFValue derives the double-submit token: HMAC-SHA256(secret, "csrf") in
// hex (decision D1). The raw secret never appears in the DOM, so an XSS
// cannot exfiltrate it for use against /api.
func CSRFValue() (string, error) {
	if tokenFromEnv() == "" {
		return "", errors.New("CADDY_UI_TOKEN not configured: cannot derive CSRF token")
	}
	return sign(csrfContext), nil
}

// CSRF validates the hidden "csrf" field (double-submit) on mutation
// requests with constant-time comparison (crypto/subtle). Bearer-authenticated
// requests are exempt: a browser cannot attach Authorization cross-site
// (decision D1). Safe methods (GET/HEAD/OPTIONS) pass without a token.
func CSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		if tokenMatches(bearerToken(r)) {
			next.ServeHTTP(w, r)
			return
		}
		expected, err := CSRFValue()
		if err != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_ = r.ParseForm()
		provided := r.PostFormValue("csrf")
		if provided == "" || subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) != 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
