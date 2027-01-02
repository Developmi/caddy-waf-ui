package caddy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/developmi/caddy-waf-ui/internal/config"
)

// adaptError is a Caddyfile the adapter refused.
type adaptError struct{ message string }

func (e adaptError) Error() string { return "caddy rejected the configuration: " + e.message }

// adapt asks Caddy to parse a Caddyfile without applying it (POST /adapt).
func adapt(ctx context.Context, caddyfile []byte) error {
	adminURL := config.AdminURL()
	if err := validateAdminURL(adminURL); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, adminURL+"/adapt", bytes.NewReader(caddyfile))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/caddyfile")
	resp, err := newAdminClient().Do(req)
	if err != nil {
		return fmt.Errorf("could not check the configuration with Caddy: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	var failure struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &failure) != nil || failure.Error == "" {
		return fmt.Errorf("caddy POST /adapt failed with HTTP %d: %s", resp.StatusCode, body)
	}
	return adaptError{failure.Error}
}

// Preflight checks an overlay before Caddy is reloaded with it: the base
// Caddyfile with the overlay inlined where it is imported goes through /adapt.
// It catches Caddyfile errors; WAF directives are only compiled by /load,
// which also keeps the running configuration when it fails. An overlay the
// Caddyfile does not import (exclusions) has nothing to check here.
func Preflight(overlayPath string) error {
	caddyfile, err := os.ReadFile(config.CaddyfilePath())
	if err != nil {
		return fmt.Errorf("could not read Caddyfile: %w", err)
	}
	imports := importLine(filepath.Base(overlayPath))
	if !imports.Match(caddyfile) {
		return nil
	}
	overlay, err := os.ReadFile(filepath.Clean(overlayPath))
	if os.IsNotExist(err) {
		return nil // removed by a restore: /load reports the missing import
	}
	if err != nil {
		return err
	}
	return adapt(context.Background(), imports.ReplaceAllLiteral(caddyfile, overlay))
}

// Engine states of the target Caddy.
const (
	EngineReady       = "ready"
	EngineMissing     = "missing"
	EngineUnreachable = "unreachable"
)

// EngineStatus reports whether the target Caddy understands coraza_waf. Caddy
// does not expose the image version, so the capability is what is checked.
func EngineStatus() string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := adapt(ctx, []byte(":1 {\n\troute {\n\t\tcoraza_waf {\n\t\t\tdirectives `SecRuleEngine Off`\n\t\t}\n\t}\n}\n"))
	switch err.(type) {
	case nil:
		return EngineReady
	case adaptError:
		return EngineMissing
	default:
		return EngineUnreachable
	}
}

// importLine matches the import of the overlay file name, comments excluded.
func importLine(name string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)^[ \t]*import[ \t]+\S*/` + regexp.QuoteMeta(name) + `([ \t]+#.*|[ \t]*)$`)
}

// Imports reports whether the Caddyfile imports the overlay file name.
func Imports(caddyfile []byte, name string) bool { return importLine(name).Match(caddyfile) }
