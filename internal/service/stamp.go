package service

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/developmi/caddy-waf-ui/internal/files"
)

var (
	stampLine      = regexp.MustCompile(`(?m)^[ \t]*# exclusions sha256:[0-9a-f]+\n`)
	exclusionsLine = regexp.MustCompile(`(?m)^([ \t]*)Include \S*/exclusions-\S+\.conf$`)
)

// stampExclusions writes a digest of the exclusions next to their Include.
// Caddy reuses a WAF whose directives text did not change, so without it a
// saved exclusion never takes effect. It returns how to undo the write.
func stampExclusions(wafPath, exclusionsPath string) (func() error, error) {
	unchanged := func() error { return nil }
	overlay, existed, err := readPreviousState(wafPath)
	if err != nil || !existed {
		return unchanged, err
	}
	exclusions, err := os.ReadFile(filepath.Clean(exclusionsPath))
	if err != nil && !os.IsNotExist(err) {
		return unchanged, err
	}

	// Comments carry timestamps: only the directives count.
	var directives []string
	for _, line := range strings.Split(string(exclusions), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			directives = append(directives, line)
		}
	}
	digest := sha256.Sum256([]byte(strings.Join(directives, "\n")))
	stamped := exclusionsLine.ReplaceAll(stampLine.ReplaceAll(overlay, nil),
		fmt.Appendf(nil, "${1}# exclusions sha256:%x\n${0}", digest[:8]))
	if string(stamped) == string(overlay) {
		return unchanged, nil
	}
	if err := files.AtomicWrite(wafPath, stamped); err != nil {
		return unchanged, err
	}
	return func() error { return files.AtomicWrite(wafPath, overlay) }, nil
}
