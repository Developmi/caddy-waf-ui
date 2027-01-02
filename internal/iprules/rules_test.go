package iprules_test

import (
	"strings"
	"testing"

	"github.com/developmi/caddy-waf-ui/internal/domain"
	"github.com/developmi/caddy-waf-ui/internal/iprules"
)

func TestGenerateSnippet(t *testing.T) {
	site := &domain.Site{
		Domain: "api.developmi.com",
		Mode:   domain.ModeDetectionOnly,
	}

	testCases := []struct {
		name      string
		rules     iprules.IPRules
		wantErr   bool
		fragments []string
	}{
		{
			name: "valid CIDR",
			rules: iprules.IPRules{
				Denylist: []string{"10.0.0.0/8"},
			},
			wantErr: false,
			fragments: []string{
				"client_ip 10.0.0.0/8",
			},
		},
		{
			name: "bare IP is normalized to /32",
			rules: iprules.IPRules{
				Denylist: []string{"1.2.3.4"},
			},
			wantErr: false,
			fragments: []string{
				"client_ip 1.2.3.4/32",
			},
		},
		{
			name: "valid IPv6",
			rules: iprules.IPRules{
				Denylist: []string{"::1/128"},
			},
			wantErr: false,
			fragments: []string{
				"client_ip ::1/128",
			},
		},
		{
			name: "string with newline",
			rules: iprules.IPRules{
				Denylist: []string{"1.2.3.4}\nabort @foo"},
			},
			wantErr: true,
		},
		{
			name: "string with closing brace",
			rules: iprules.IPRules{
				Denylist: []string{"1.2.3.4}"},
			},
			wantErr: true,
		},
		{
			name: "garbage",
			rules: iprules.IPRules{
				Denylist: []string{"not-an-ip"},
			},
			wantErr: true,
		},
		{
			name: "allowlist is normalized too",
			rules: iprules.IPRules{
				Allowlist: []string{"203.0.113.5"},
			},
			wantErr: false,
			fragments: []string{
				"client_ip 203.0.113.5/32",
			},
		},
		{
			name: "invalid entry in allowlist",
			rules: iprules.IPRules{
				Allowlist: []string{"bad-ip"},
			},
			wantErr: true,
		},
	}

	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			resultBytes, err := iprules.GenerateSnippet(site, tt.rules)

			if tt.wantErr {
				if err == nil {
					t.Fatalf("GenerateSnippet should fail with %+v, but returned no error", tt.rules)
				}
				return
			}

			if err != nil {
				t.Fatalf("GenerateSnippet failed unexpectedly: %v", err)
			}

			result := string(resultBytes)

			for _, fragment := range tt.fragments {
				if !strings.Contains(result, fragment) {
					t.Errorf("the generated block does not contain the expected fragment: %q\nBlock:\n%s", fragment, result)
				}
			}
		})
	}
}

func TestValidateIPRules(t *testing.T) {
	// Valid rules
	valid := iprules.IPRules{
		Denylist:  []string{"192.168.1.1", "10.0.0.0/16"},
		Allowlist: []string{"203.0.113.1/32"},
	}
	if err := iprules.ValidateIPRules(valid); err != nil {
		t.Errorf("ValidateIPRules failed for valid rules: %v", err)
	}

	// Invalid denylist
	invalidDeny := iprules.IPRules{
		Denylist: []string{"invalid-ip"},
	}
	if err := iprules.ValidateIPRules(invalidDeny); err == nil {
		t.Error("ValidateIPRules expected error for invalid denylist, got nil")
	}

	// Invalid allowlist
	invalidAllow := iprules.IPRules{
		Allowlist: []string{"999.999.999.999"},
	}
	if err := iprules.ValidateIPRules(invalidAllow); err == nil {
		t.Error("ValidateIPRules expected error for invalid allowlist, got nil")
	}
}

func TestGenerateSnippetBothAllowAndDeny(t *testing.T) {
	site := &domain.Site{
		Domain: "secure.example.com",
		Mode:   domain.ModeOn,
	}
	rules := iprules.IPRules{
		Denylist:  []string{"198.51.100.1"},
		Allowlist: []string{"192.0.2.1"},
	}
	snippet, err := iprules.GenerateSnippet(site, rules)
	if err != nil {
		t.Fatalf("GenerateSnippet failed: %v", err)
	}
	content := string(snippet)
	if !strings.Contains(content, "client_ip 198.51.100.1/32") {
		t.Errorf("missing denylist rule in snippet: %s", content)
	}
	if !strings.Contains(content, "client_ip 192.0.2.1/32") {
		t.Errorf("missing allowlist rule in snippet: %s", content)
	}
}

func TestGenerateSnippetMatchesVisitorAndBlocksBeforeHandle(t *testing.T) {
	site := &domain.Site{Domain: "api.example.com"}
	out, err := iprules.GenerateSnippet(site, iprules.IPRules{
		Denylist:  []string{"203.0.113.7"},
		Allowlist: []string{"198.51.100.0/24"},
	})
	if err != nil {
		t.Fatal(err)
	}
	content := string(out)
	for _, want := range []string{
		"client_ip 203.0.113.7/32",
		"redir @ip_deny_api_example_com /blocked 401",
		"not client_ip 198.51.100.0/24",
		"redir @ip_allow_api_example_com /blocked 401",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("missing %q in:\n%s", want, content)
		}
	}
	// "handle" is ordered before "abort": an abort never runs on such sites.
	if strings.Contains(content, "abort") || strings.Contains(content, "remote_ip") {
		t.Errorf("legacy matcher or abort directive in:\n%s", content)
	}
}

func TestValidateIPRulesRejectsDenyEverybody(t *testing.T) {
	for _, entry := range []string{"0.0.0.0/0", "::/0", "203.0.113.7/0"} {
		if err := iprules.ValidateIPRules(iprules.IPRules{Denylist: []string{entry}}); err == nil {
			t.Errorf("denylist %q must be rejected: it locks everybody out", entry)
		}
		if err := iprules.ValidateIPRules(iprules.IPRules{Allowlist: []string{entry}}); err != nil {
			t.Errorf("allowlist %q blocks nobody, got %v", entry, err)
		}
	}
}

func TestMigrateLegacyOverlay(t *testing.T) {
	legacy := "@ip_deny_x {\n    remote_ip 203.0.113.7/32\n}\nabort @ip_deny_x\n@ip_allow_x {\n    not remote_ip 198.51.100.1/32\n}\nabort @ip_allow_x\n"
	want := "@ip_deny_x {\n    client_ip 203.0.113.7/32\n}\nredir @ip_deny_x /blocked 401\n@ip_allow_x {\n    not client_ip 198.51.100.1/32\n}\nredir @ip_allow_x /blocked 401\n"
	if got := string(iprules.Migrate([]byte(legacy))); got != want {
		t.Errorf("Migrate:\n%s\nwant:\n%s", got, want)
	}
	if got := string(iprules.Migrate([]byte(want))); got != want {
		t.Errorf("Migrate must be idempotent, got:\n%s", got)
	}
}
