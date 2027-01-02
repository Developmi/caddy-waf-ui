package ui

import (
	"strings"

	"github.com/developmi/caddy-waf-ui/internal/domain"
	"github.com/developmi/caddy-waf-ui/internal/waf"
)

// The exports turn the live state of a site into configuration to keep as
// code, so the UI stays optional. Nothing is written anywhere.

// directives returns the non-comment lines of the generated exclusions.
func directives(exclusions []waf.Exclusion) []string {
	content, err := waf.GenerateExclusions(&domain.Site{Domain: "export"}, exclusions)
	if err != nil {
		return nil
	}
	return codeLines(string(content))
}

func codeLines(content string) []string {
	var lines []string
	for _, line := range strings.Split(content, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			lines = append(lines, line)
		}
	}
	return lines
}

// exportCaddyfile is a self-contained block for the site: the WAF overlay with
// the exclusions written where it included them, plus the IP rules.
func exportCaddyfile(wafConf string, exclusions []waf.Exclusion, ipConf string) string {
	var out []string
	for _, line := range codeLines(wafConf) {
		if trimmed := strings.TrimSpace(line); strings.HasPrefix(trimmed, "Include ") && strings.Contains(trimmed, "/exclusions-") {
			indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
			for _, directive := range directives(exclusions) {
				out = append(out, indent+directive)
			}
			continue
		}
		out = append(out, line)
	}
	out = append(out, codeLines(ipConf)...)
	if len(out) == 0 {
		return ""
	}
	return strings.Join(out, "\n") + "\n"
}

// exportHardened is the ingress.yml fragment for a hardened service. It has no
// "Off" mode, so that one travels as a directive.
func exportHardened(mode domain.WAFMode, exclusions []waf.Exclusion) string {
	wafMode := "detection_only"
	if mode == domain.ModeOn {
		wafMode = "enforcement"
	}
	extra := directives(exclusions)
	if mode == domain.ModeOff {
		extra = append(extra, "SecRuleEngine Off")
	}
	out := "ui_managed: false\nwaf_mode: " + wafMode + "\n"
	if len(extra) > 0 {
		out += "waf_extra_directives:\n"
		for _, directive := range extra {
			out += "  - '" + strings.ReplaceAll(directive, "'", "''") + "'\n"
		}
	}
	return out
}
