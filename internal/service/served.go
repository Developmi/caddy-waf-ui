package service

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/developmi/caddy-waf-ui/internal/caddy"
	"github.com/developmi/caddy-waf-ui/internal/config"
	"github.com/developmi/caddy-waf-ui/internal/files"
)

// ErrNotImported means the Caddyfile does not import the overlay, so writing
// it would report success and change nothing.
var ErrNotImported = errors.New("the Caddyfile does not import the overlay of this site")

// requireImport checks that the overlay of fileType for the domain is in
// use. Exclusions enter through the WAF overlay, which has to include them.
func requireImport(domainName, fileType string) error {
	if fileType == files.FileTypeExclusions {
		overlay, err := os.ReadFile(filepath.Clean(files.WAFConfigPath(config.ManagedDir(), domainName)))
		if err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("could not read the WAF overlay: %w", err)
		}
		if !exclusionsLine.Match(overlay) {
			return fmt.Errorf("%w: apply a WAF mode to this site first, or the exclusions would not be loaded", ErrNotImported)
		}
		fileType = files.FileTypeWAF
	}
	path, err := files.OverlayPath(config.ManagedDir(), fileType, domainName)
	if err != nil {
		return err
	}
	caddyfile, err := os.ReadFile(config.CaddyfilePath())
	if err != nil {
		return fmt.Errorf("could not read the Caddyfile: %w", err)
	}
	if name := filepath.Base(path); !caddy.Imports(caddyfile, name) {
		return fmt.Errorf("%w: add \"import %s\" to its site block", ErrNotImported, filepath.Join(config.IncludeDir(), name))
	}
	return nil
}
