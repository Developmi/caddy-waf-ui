package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A logout that lands while a request renews its cookie must win.
func TestRenewalDoesNotOutliveALogout(t *testing.T) {
	t.Setenv("CADDY_UI_TOKEN", "secret")
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: NewSessionValue()})

	calls := 0
	defer func(previous func() time.Time) { now = previous }(now)
	now = func() time.Time {
		if calls++; calls == 2 { // validated, now signing the renewal
			Logout(httptest.NewRecorder())
		}
		return time.Now()
	}
	rec := httptest.NewRecorder()
	Session(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(rec, req)
	now = time.Now

	for _, cookie := range rec.Result().Cookies() {
		if validSessionValue(cookie.Value) {
			t.Error("the renewed cookie survives the logout")
		}
	}
}
