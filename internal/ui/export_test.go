package ui

import (
	"strings"
	"testing"

	"github.com/developmi/caddy-waf-ui/internal/domain"
	"github.com/developmi/caddy-waf-ui/internal/waf"
)

var exported = []waf.Exclusion{
	{Type: waf.ExcludeByID, Value: "942100", Param: "q"},
	{Type: waf.ExcludeByTag, Value: "attack-xss"},
}

// The Caddyfile export stands alone: no reference to the managed directory.
func TestExportCaddyfile(t *testing.T) {
	site := &domain.Site{Domain: "app.example.com", Mode: domain.ModeOn}
	wafConf, err := waf.GenerateSnippet(site, "/logs/audit.log", "/etc/caddy/ui-managed")
	if err != nil {
		t.Fatal(err)
	}
	ipConf := "# Caddy WAF UI managed - do not edit manually\n# domain: app.example.com\n\n# Denylist\n@ip_deny_x {\n    client_ip 203.0.113.7/32\n}\nredir @ip_deny_x /blocked 401\n"

	got := exportCaddyfile(string(wafConf), exported, ipConf)

	for _, want := range []string{"coraza_waf {", "SecRuleEngine On", `SecRuleUpdateTargetById 942100 "!ARGS:q"`, `SecRuleRemoveByTag "attack-xss"`, "client_ip 203.0.113.7/32", "redir @ip_deny_x /blocked 401"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	for _, absent := range []string{"ui-managed", "do not edit", "# domain:"} {
		if strings.Contains(got, absent) {
			t.Errorf("unexpected %q in:\n%s", absent, got)
		}
	}
	if strings.Index(got, "SecRuleRemoveByTag") < strings.Index(got, "rules/*.conf") {
		t.Errorf("exclusions must follow the CRS rules:\n%s", got)
	}
}

func TestExportHardened(t *testing.T) {
	cases := map[domain.WAFMode]string{
		domain.ModeOn:            "ui_managed: false\nwaf_mode: enforcement\nwaf_extra_directives:\n  - 'SecRuleUpdateTargetById 942100 \"!ARGS:q\"'\n  - 'SecRuleRemoveByTag \"attack-xss\"'\n",
		domain.ModeDetectionOnly: "ui_managed: false\nwaf_mode: detection_only\nwaf_extra_directives:\n  - 'SecRuleUpdateTargetById 942100 \"!ARGS:q\"'\n  - 'SecRuleRemoveByTag \"attack-xss\"'\n",
		domain.ModeOff:           "ui_managed: false\nwaf_mode: detection_only\nwaf_extra_directives:\n  - 'SecRuleUpdateTargetById 942100 \"!ARGS:q\"'\n  - 'SecRuleRemoveByTag \"attack-xss\"'\n  - 'SecRuleEngine Off'\n",
	}
	for mode, want := range cases {
		if got := exportHardened(mode, exported); got != want {
			t.Errorf("%s:\n%q\nwant\n%q", mode, got, want)
		}
	}
	if got := exportHardened(domain.ModeOn, nil); got != "ui_managed: false\nwaf_mode: enforcement\n" {
		t.Errorf("without exclusions: %q", got)
	}
}
