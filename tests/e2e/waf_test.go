//go:build e2e

package e2e_test

import (
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/developmi/caddy-waf-ui/internal/auth"
	"github.com/developmi/caddy-waf-ui/internal/ui"
)

const (
	token     = "e2e-token"
	blocked   = "192.0.2.10"
	blockedV6 = "2001:db8::10"
	visitor   = "198.51.100.20"
	xss       = "<script>alert(1)</script>"
)

// caddyfile has one listener behind a trusted proxy (the Docker gateway) and
// one that trusts nobody. Both sites answer from a handle block.
const caddyfile = `{
	admin 0.0.0.0:2019
	auto_https off
	order coraza_waf first
	servers :8080 {
		trusted_proxies static private_ranges
		trusted_proxies_strict
		client_ip_headers CF-Connecting-IP X-Forwarded-For
	}
}
http://example.com:8080 {
	import /etc/caddy/ui-managed/ip-rules-example_com.conf
	import /etc/caddy/ui-managed/waf-example_com.conf
	handle {
		respond "ok" 200
	}
}
http://direct.test:8081 {
	import /etc/caddy/ui-managed/ip-rules-direct_test.conf
	import /etc/caddy/ui-managed/waf-direct_test.conf
	handle {
		respond "ok" 200
	}
}
`

type stack struct {
	t              *testing.T
	api, pages     http.Handler
	proxied        string
	direct         string
	admin          string
	managed, audit string
}

// image is the caddy-waf image the compose file ships, unless overridden.
func image(t *testing.T) string {
	if v := os.Getenv("CADDY_WAF_IMAGE"); v != "" {
		return v
	}
	compose, err := os.ReadFile("../../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile(`\$\{CADDY_WAF_IMAGE:-([^}]+)\}`).FindSubmatch(compose)
	if match == nil {
		t.Fatal("docker-compose.yml declares no default caddy-waf image")
	}
	return string(match[1])
}

func docker(t *testing.T, args ...string) string {
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", args[0], err, out)
	}
	return strings.TrimSpace(string(out))
}

func write(t *testing.T, path, content string) {
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func start(t *testing.T) *stack {
	tmp := t.TempDir()
	managed, backups, logs := filepath.Join(tmp, "ui-managed"), filepath.Join(tmp, "backups"), filepath.Join(tmp, "logs")
	for _, dir := range []string{managed, backups, logs} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for slug, domain := range map[string]string{"example_com": "example.com", "direct_test": "direct.test"} {
		header := "# Caddy WAF UI managed - do not edit manually\n# domain: " + domain + "\n"
		write(t, filepath.Join(managed, "ip-rules-"+slug+".conf"), header)
		write(t, filepath.Join(managed, "waf-"+slug+".conf"), header)
	}
	config := filepath.Join(tmp, "Caddyfile")
	write(t, config, caddyfile)

	audit := filepath.Join(logs, "audit.log")
	id := docker(t, "run", "-d", "--memory", "512m",
		"--user", strings.TrimSpace(run(t, "id", "-u"))+":"+strings.TrimSpace(run(t, "id", "-g")),
		"--tmpfs", "/tmp", "-e", "XDG_DATA_HOME=/tmp", "-e", "XDG_CONFIG_HOME=/tmp",
		"-p", "127.0.0.1::8080", "-p", "127.0.0.1::8081", "-p", "127.0.0.1::2019",
		"-v", config+":/etc/caddy/Caddyfile:ro",
		"-v", managed+":/etc/caddy/ui-managed:ro",
		"-v", logs+":"+logs,
		image(t))
	t.Cleanup(func() {
		if t.Failed() {
			logs, _ := exec.Command("docker", "logs", "--tail", "40", id).CombinedOutput()
			t.Logf("caddy logs:\n%s", logs)
		}
		docker(t, "rm", "-f", id)
	})

	port := func(p string) string {
		return "http://" + strings.SplitN(docker(t, "port", id, p), "\n", 2)[0]
	}
	s := &stack{t: t, proxied: port("8080"), direct: port("8081"), admin: port("2019"), managed: managed, audit: audit}

	t.Setenv("CADDY_UI_TOKEN", token)
	t.Setenv("CADDY_UI_MANAGED_DIR", managed)
	t.Setenv("CADDY_UI_BACKUP_DIR", backups)
	t.Setenv("CADDY_UI_CADDYFILE", config)
	t.Setenv("CADDY_UI_AUDIT_LOG", audit)
	t.Setenv("CADDY_ADMIN_URL", s.admin)
	s.api = auth.Middleware(ui.NewRouter())
	s.pages = auth.Session(ui.NewPagesMux())

	deadline := time.Now().Add(30 * time.Second)
	for {
		resp, err := http.Get(s.admin + "/config/")
		if err == nil {
			resp.Body.Close()
			return s
		}
		if time.Now().After(deadline) {
			t.Fatalf("caddy did not start: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func run(t *testing.T, name string, args ...string) string {
	out, err := exec.Command(name, args...).Output()
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// set calls the API of the UI, which preflights and reloads the real Caddy.
func (s *stack) set(domain, resource, body string) {
	s.t.Helper()
	req := httptest.NewRequest(http.MethodPut, "/api/sites/"+domain+"/"+resource, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.api.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		s.t.Fatalf("PUT %s %s: %d %s", resource, body, rec.Code, rec.Body)
	}
}

func (s *stack) page(target string) string {
	s.t.Helper()
	login := httptest.NewRecorder()
	auth.SetSessionCookie(login)
	req := httptest.NewRequest(http.MethodGet, target, nil)
	for _, cookie := range login.Result().Cookies() {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	s.pages.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		s.t.Fatalf("GET %s: %d", target, rec.Code)
	}
	return rec.Body.String()
}

// status requests base with the host and headers given, as pairs.
func (s *stack) status(base, host, query string, headers ...string) int {
	s.t.Helper()
	req, err := http.NewRequest(http.MethodGet, base+"/"+query, nil)
	if err != nil {
		s.t.Fatal(err)
	}
	req.Host = host
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Accept", "text/html")
	for i := 0; i < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func (s *stack) expect(name string, want, got int) {
	s.t.Helper()
	if got != want {
		s.t.Errorf("%s: got %d, want %d", name, got, want)
	}
}

func q(name, value string) string { return "?" + url.Values{name: {value}}.Encode() }

func TestIPRulesUseTheVisitorAddress(t *testing.T) {
	s := start(t)
	rules := `{"denylist":["` + blocked + `/32","` + blockedV6 + `/128"],"allowlist":[]}`
	s.set("example.com", "iprules", rules)
	s.set("direct.test", "iprules", rules)
	from := func(headers ...string) int { return s.status(s.proxied, "example.com", "", headers...) }

	s.expect("listed in CF-Connecting-IP", 401, from("CF-Connecting-IP", blocked))
	s.expect("another visitor", 200, from("CF-Connecting-IP", visitor))
	s.expect("IPv6 visitor", 401, from("CF-Connecting-IP", blockedV6))
	s.expect("listed in X-Forwarded-For", 401, from("X-Forwarded-For", blocked))
	s.expect("forged first X-Forwarded-For value", 401, from("X-Forwarded-For", visitor+", "+blocked))
	s.expect("no forwarding header", 200, from())
	s.expect("websocket upgrade", 401, from("CF-Connecting-IP", blocked,
		"Connection", "Upgrade", "Upgrade", "websocket", "Sec-WebSocket-Version", "13", "Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="))
	s.expect("untrusted source forging the header", 200, s.status(s.direct, "direct.test", "", "CF-Connecting-IP", blocked))

	s.set("example.com", "iprules", `{"denylist":[],"allowlist":["`+visitor+`/32"],"confirm_allowlist":true}`)
	s.expect("allowlisted", 200, from("CF-Connecting-IP", visitor))
	s.expect("not allowlisted", 401, from("CF-Connecting-IP", blocked))
}

func TestModeExclusionsDetectionsAndExport(t *testing.T) {
	s := start(t)
	attack := func(param string) int { return s.status(s.proxied, "example.com", q(param, xss)) }

	s.set("example.com", "mode", `{"mode":"DetectionOnly"}`)
	s.expect("detection only lets it pass", 200, attack("q"))
	if overview := s.page("/?tab=overview&domain=example.com"); !strings.Contains(overview, "941100") {
		t.Error("the overview does not show the detection of rule 941100")
	}

	s.set("example.com", "mode", `{"mode":"On"}`)
	s.expect("enforcement blocks", 403, attack("q"))

	s.set("example.com", "exclusions", `{"exclusions":[{"type":"tag","value":"attack-xss","param":"q"}]}`)
	s.expect("excluded parameter", 200, attack("q"))
	s.expect("other parameter", 403, attack("other"))

	sqli := q("id", "1' OR '1'='1' -- ")
	s.expect("SQL injection", 403, s.status(s.proxied, "example.com", sqli))
	s.set("example.com", "exclusions", `{"exclusions":[{"type":"tag","value":"attack-xss","param":"q"},{"type":"id","value":"942100","param":"id"}]}`)
	s.expect("excluded parameter after adding a rule ID", 200, attack("q"))

	// The export is a configuration of its own: load it without the UI.
	match := regexp.MustCompile(`(?s)<code id="export-caddyfile">(.*?)</code>`).FindStringSubmatch(s.page("/?tab=sites&domain=example.com"))
	if match == nil {
		t.Fatal("the sites page offers no Caddyfile export")
	}
	standalone := "{\n\tadmin 0.0.0.0:2019\n\tauto_https off\n\torder coraza_waf first\n}\nhttp://example.com:8080 {\n" +
		html.UnescapeString(match[1]) + "\thandle {\n\t\trespond \"ok\" 200\n\t}\n}\n"
	resp, err := http.Post(s.admin+"/load", "text/caddyfile", strings.NewReader(standalone))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if body, _ := io.ReadAll(resp.Body); resp.StatusCode != http.StatusOK {
		t.Fatalf("caddy rejects the export: %s\n%s", body, standalone)
	}
	s.expect("export keeps the exclusion", 200, attack("q"))
	s.expect("export keeps enforcement", 403, attack("other"))
}

func TestWholeSiteExclusions(t *testing.T) {
	s := start(t)
	s.set("example.com", "mode", `{"mode":"On"}`)
	attack := func() int { return s.status(s.proxied, "example.com", q("q", xss)) }
	s.set("example.com", "exclusions", `{"exclusions":[{"type":"tag","value":"attack-xss"}]}`)
	s.expect("rules removed by tag", 200, attack())
	s.set("example.com", "exclusions", `{"exclusions":[]}`)
	s.expect("exclusions cleared", 403, attack())
}

// Removing a rule everywhere and for one parameter must not break the reload.
func TestRemovedRuleThenScopedToAParameter(t *testing.T) {
	s := start(t)
	s.set("example.com", "mode", `{"mode":"On"}`)
	s.set("example.com", "exclusions", `{"exclusions":[{"type":"id","value":"942100"},{"type":"id","value":"942100","param":"q"},{"type":"tag","value":"attack-xss"},{"type":"tag","value":"attack-xss","param":"q"}]}`)
	s.expect("still excluded", 200, s.status(s.proxied, "example.com", q("q", xss)))
}
