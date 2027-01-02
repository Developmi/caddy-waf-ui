package ui

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"sync"

	"github.com/developmi/caddy-waf-ui/internal/auth"
	"github.com/developmi/caddy-waf-ui/internal/domain"
	"github.com/developmi/caddy-waf-ui/internal/service"
	"github.com/developmi/caddy-waf-ui/internal/waf"
)

// rulesMu makes "read the active rules, change them, write them" one step:
// without it concurrent requests drop each other's rules.
var rulesMu sync.Mutex

// redirectAfterForm applies the PRG pattern (web-ui spec): POST + 303 with
// ?flash=, preserving ?tab, ?domain, ?search and ?actionFilter so the source
// view (and its context) survives the redirect. A 303 never re-sends the
// POST on refresh.
func redirectAfterForm(w http.ResponseWriter, r *http.Request, flash string) {
	q := url.Values{}
	for _, key := range []string{"tab", "domain", "search", "actionFilter"} {
		if value := r.FormValue(key); value != "" {
			q.Set(key, value)
		}
	}
	q.Set("flash", flash)
	http.Redirect(w, r, "/?"+q.Encode(), http.StatusSeeOther)
}

// redirectAfterError is the failed PRG: the reason travels in a one-shot
// cookie, never in the URL, so nobody can craft a link that injects a message.
func redirectAfterError(w http.ResponseWriter, r *http.Request, err error) {
	detail := err.Error()
	if len(detail) > maxFlashDetail {
		detail = detail[:maxFlashDetail]
	}
	setOneShotCookie(w, flashDetailCookie, url.QueryEscape(detail))
	redirectAfterForm(w, r, "error")
}

// HandleLogin processes POST /login (public route): it validates the token
// and sets the session cookie (D3). The failure emits a security event
// (LE-1/D10: slog.Warn with the RemoteAddr, NEVER as ui_request - D2 - and
// without credential material; the success is silent) and redirects to the
// login with flash=invalid_login (PRG, without mutated state).
func HandleLogin(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	if auth.Login(w, r.FormValue("token")) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	slog.Warn("login rejected", "remote_ip", r.RemoteAddr)
	http.Redirect(w, r, "/login?flash=invalid_login", http.StatusSeeOther)
}

// HandleLogout processes POST /logout: it invalidates the cookie and returns
// to the login.
func HandleLogout(w http.ResponseWriter, r *http.Request) {
	auth.Logout(w)
	http.Redirect(w, r, "/login?flash=logged_out", http.StatusSeeOther)
}

// HandleFormSetMode processes POST /sites/{domain}/mode (PRG): it delegates
// to the shared chain (validate → backup → generate → write → reload →
// audit). An invalid mode returns 303 ?flash=error without mutating anything
// (the service validates BEFORE the backup).
func HandleFormSetMode(w http.ResponseWriter, r *http.Request) {
	domainName := r.PathValue("domain")
	mode := domain.WAFMode(r.FormValue("mode"))
	if err := service.UpdateWAFMode(domainName, mode, r.RemoteAddr); err != nil {
		redirectAfterError(w, r, err)
		return
	}
	redirectAfterForm(w, r, "success")
}

// HandleFormAddExclusion processes POST /sites/{domain}/exclusions: it
// merges the new exclusion with the active ones (overlay.go) and sends the
// COMPLETE list to the shared chain - which replaces the overlay. Without the
// merge, adding a rule would silently delete the existing ones.
func HandleFormAddExclusion(w http.ResponseWriter, r *http.Request) {
	rulesMu.Lock()
	defer rulesMu.Unlock()

	domainName := r.PathValue("domain")
	exclusion := waf.Exclusion{
		Type:  waf.ExcludeByID,
		Value: r.FormValue("ruleId"),
		Param: r.FormValue("param"),
	}

	current, err := readExclusions(domainName)
	if err != nil {
		redirectAfterForm(w, r, "error")
		return
	}
	merged := append(current, exclusion)

	if err := service.UpdateExclusions(domainName, merged, r.RemoteAddr); err != nil {
		redirectAfterError(w, r, err)
		return
	}
	redirectAfterForm(w, r, "success")
}

// HandleFormAddIPRule processes POST /sites/{domain}/iprules: it adds the
// entry to the DENY or ALLOW list of the current state and sends the complete
// list to the shared chain (same merge reason as exclusions).
func HandleFormAddIPRule(w http.ResponseWriter, r *http.Request) {
	rulesMu.Lock()
	defer rulesMu.Unlock()

	domainName := r.PathValue("domain")
	cidr := r.FormValue("cidr")
	action := r.FormValue("action")

	current, err := readIPRules(domainName)
	if err != nil {
		redirectAfterForm(w, r, "error")
		return
	}
	switch action {
	case "DENY":
		current.Denylist = append(current.Denylist, cidr)
	case "ALLOW":
		if len(current.Allowlist) == 0 && r.FormValue("confirmAllowlist") != "yes" {
			redirectAfterError(w, r, errors.New("the first allowlist entry blocks every other address: tick the confirmation to apply it"))
			return
		}
		current.Allowlist = append(current.Allowlist, cidr)
	default:
		redirectAfterForm(w, r, "error")
		return
	}

	if err := service.UpdateIPRules(domainName, current, r.RemoteAddr); err != nil {
		redirectAfterError(w, r, err)
		return
	}
	redirectAfterForm(w, r, "success")
}

// HandleFormDeleteExclusion removes one exclusion (type, value, param).
func HandleFormDeleteExclusion(w http.ResponseWriter, r *http.Request) {
	rulesMu.Lock()
	defer rulesMu.Unlock()

	domainName := r.PathValue("domain")
	target := waf.Exclusion{Type: waf.ExclusionType(r.FormValue("type")), Value: r.FormValue("value"), Param: r.FormValue("param")}

	current, err := readExclusions(domainName)
	if err != nil {
		redirectAfterError(w, r, err)
		return
	}
	kept := slices.DeleteFunc(slices.Clone(current), func(e waf.Exclusion) bool { return e == target })
	if len(kept) == len(current) {
		redirectAfterError(w, r, errors.New("that exclusion is not active"))
		return
	}
	if err := service.UpdateExclusions(domainName, kept, r.RemoteAddr); err != nil {
		redirectAfterError(w, r, err)
		return
	}
	redirectAfterForm(w, r, "success")
}

// HandleFormDeleteIPRule removes one address from the DENY or ALLOW list.
func HandleFormDeleteIPRule(w http.ResponseWriter, r *http.Request) {
	rulesMu.Lock()
	defer rulesMu.Unlock()

	domainName := r.PathValue("domain")
	cidr := r.FormValue("cidr")

	current, err := readIPRules(domainName)
	if err != nil {
		redirectAfterError(w, r, err)
		return
	}
	list := &current.Denylist
	if r.FormValue("action") == "ALLOW" {
		list = &current.Allowlist
	}
	if !slices.Contains(*list, cidr) {
		redirectAfterError(w, r, errors.New("that address is not in the list"))
		return
	}
	*list = slices.DeleteFunc(*list, func(e string) bool { return e == cidr })
	if err := service.UpdateIPRules(domainName, current, r.RemoteAddr); err != nil {
		redirectAfterError(w, r, err)
		return
	}
	redirectAfterForm(w, r, "success")
}

// HandleFormRollback processes POST /sites/{domain}/rollback (PRG, contract
// of the .jinja DOM: domain + snapId): it restores the given snapshot (full
// name {ISO8601}.{type}.conf) through the shared chain. The failure redirects
// with flash=error without mutating anything (validation fail-fast in the
// service).
func HandleFormRollback(w http.ResponseWriter, r *http.Request) {
	domainName := r.PathValue("domain")
	backupID := r.FormValue("snapId")

	rulesMu.Lock()
	defer rulesMu.Unlock()

	if err := service.Rollback(domainName, backupID, r.RemoteAddr); err != nil {
		redirectAfterError(w, r, err)
		return
	}
	redirectAfterForm(w, r, "success")
}
