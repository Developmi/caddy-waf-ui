package waf_test

import (
	"strings"
	"testing"

	"github.com/developmi/caddy-waf-ui/internal/domain"
	"github.com/developmi/caddy-waf-ui/internal/waf"
)

func TestGenerateExclusions(t *testing.T) {
	site := &domain.Site{
		Domain: "api.developmi.com",
		Mode:   domain.ModeDetectionOnly,
	}

	testCases := []struct {
		name       string
		exclusions []waf.Exclusion
		wantErr    bool
		fragments  []string
		notIn      []string
	}{
		{
			name: "valid id",
			exclusions: []waf.Exclusion{
				{Type: waf.ExcludeByID, Value: "941100"},
			},
			wantErr: false,
			fragments: []string{
				"SecRuleRemoveById 941100",
			},
		},
		{
			name: "URI-level exclusion without parameter",
			exclusions: []waf.Exclusion{
				{Type: waf.ExcludeByID, Value: "941100", Param: ""},
			},
			wantErr: false,
			fragments: []string{
				"SecRuleRemoveById 941100",
			},
			notIn: []string{"ARGS:"},
		},
		{
			// A ctl:ruleRemoveById in phase 2 runs after the CRS rules it wants
			// to remove, so the parameter scope is a target update instead.
			name: "id with parameter removes only that target",
			exclusions: []waf.Exclusion{
				{Type: waf.ExcludeByID, Value: "941100", Param: "q"},
			},
			fragments: []string{`SecRuleUpdateTargetById 941100 "!ARGS:q"`},
			notIn:     []string{"ctl:", "SecRuleRemoveById"},
		},
		{
			name: "duplicates are written once",
			exclusions: []waf.Exclusion{
				{Type: waf.ExcludeByID, Value: "941100", Param: "q"},
				{Type: waf.ExcludeByID, Value: "941100", Param: "q"},
				{Type: waf.ExcludeByID, Value: "942100", Param: "id"},
			},
			fragments: []string{
				"# domain: api.developmi.com",
				"SecRuleUpdateTargetById 941100 \"!ARGS:q\"\nSecRuleUpdateTargetById 942100 \"!ARGS:id\"\n",
			},
		},
		{
			name: "tag with parameter removes only that target",
			exclusions: []waf.Exclusion{
				{Type: waf.ExcludeByTag, Value: "attack-xss", Param: "q"},
			},
			fragments: []string{`SecRuleUpdateTargetByTag "attack-xss" "!ARGS:q"`},
			notIn:     []string{"ctl:"},
		},
		{
			name: "parameter with only spaces rejected",
			exclusions: []waf.Exclusion{
				{Type: waf.ExcludeByID, Value: "941100", Param: " "},
			},
			wantErr: true,
		},
		{
			name: "parameter with newline rejected",
			exclusions: []waf.Exclusion{
				{Type: waf.ExcludeByID, Value: "941100", Param: "q\nSecRuleEngine Off"},
			},
			wantErr: true,
		},
		{
			name: "valid tag",
			exclusions: []waf.Exclusion{
				{Type: waf.ExcludeByTag, Value: "attack-xss"},
			},
			wantErr: false,
			fragments: []string{
				`SecRuleRemoveByTag "attack-xss"`,
			},
		},
		{
			name: "id with newline",
			exclusions: []waf.Exclusion{
				{Type: waf.ExcludeByID, Value: "941100\nSecRuleEngine Off"},
			},
			wantErr: true,
		},
		{
			name: "tag with quotes",
			exclusions: []waf.Exclusion{
				{Type: waf.ExcludeByTag, Value: `attack-xss" }`},
			},
			wantErr: true,
		},
		{
			name: "unknown type",
			exclusions: []waf.Exclusion{
				{Type: waf.ExclusionType("uri"), Value: "/api/v1"},
			},
			wantErr: true,
		},
		{
			name: "value with hash",
			exclusions: []waf.Exclusion{
				{Type: waf.ExcludeByID, Value: "941100#comment"},
			},
			wantErr: true,
		},
		{
			name: "id with space",
			exclusions: []waf.Exclusion{
				{Type: waf.ExcludeByID, Value: "941100 942100"},
			},
			wantErr: true,
		},
	}

	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			resultBytes, err := waf.GenerateExclusions(site, tt.exclusions)

			if tt.wantErr {
				if err == nil {
					t.Fatalf("GenerateExclusions should fail with %+v, but it returned no error", tt.exclusions)
				}
				return
			}

			if err != nil {
				t.Fatalf("GenerateExclusions failed unexpectedly: %v", err)
			}

			result := string(resultBytes)

			for _, fragment := range tt.fragments {
				if !strings.Contains(result, fragment) {
					t.Errorf("the generated block does not contain the expected fragment: %q\nBlock:\n%s", fragment, result)
				}
			}

			for _, fragment := range tt.notIn {
				if strings.Contains(result, fragment) {
					t.Errorf("the generated block must NOT contain the fragment: %q\nBlock:\n%s", fragment, result)
				}
			}
		})
	}
}

func TestValidateExclusions(t *testing.T) {
	valid := []waf.Exclusion{
		{Type: waf.ExcludeByID, Value: "941100"},
		{Type: waf.ExcludeByTag, Value: "attack-sqli"},
	}
	if err := waf.ValidateExclusions(valid); err != nil {
		t.Fatalf("expected valid exclusions, got error: %v", err)
	}

	invalid := []waf.Exclusion{
		{Type: "invalid-type", Value: "123"},
	}
	if err := waf.ValidateExclusions(invalid); err == nil {
		t.Fatal("expected error for invalid exclusion type, got nil")
	}
}
