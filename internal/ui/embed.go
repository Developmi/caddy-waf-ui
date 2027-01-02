package ui

import (
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"time"

	"github.com/developmi/caddy-waf-ui/internal/config"
	"github.com/developmi/caddy-waf-ui/internal/domain"
)

//go:embed templates
var templateFS embed.FS

// Layouts of the dates shown to the operator, always with the zone (set TZ on
// the container to change it).
const (
	dateTimeLayout = "2006-01-02 15:04:05 MST"
	minuteLayout   = "2006-01-02 15:04 MST"
)

// displayZone is the zone dates are shown in (TZ).
var displayZone = time.Local

// dateOf formats a time or an RFC3339 string in the local zone.
func dateOf(value any, layout string) string {
	switch t := value.(type) {
	case time.Time:
		return t.In(displayZone).Format(layout)
	case string:
		if parsed, err := time.Parse(time.RFC3339, t); err == nil {
			return parsed.In(displayZone).Format(layout)
		}
		return t
	default:
		return fmt.Sprint(value)
	}
}

// Version is the build version shown in the header; main sets it.
var Version = "dev"

// funcMap exposes template helpers: "date" (date with Go layout, replaces
// the |date filter of Jinja) and "slug" (normalization D4, replaces
// DomainClean).
var funcMap = template.FuncMap{
	"date":       dateOf,
	"slug":       domain.DomainSlug,
	"version":    func() string { return Version },
	"includeDir": config.IncludeDir,
	"auditLog":   config.AuditLogPath,
	"backupDir":  config.BackupDir,
	"datetime":   func(value any) string { return dateOf(value, dateTimeLayout) },
	"minute":     func(value any) string { return dateOf(value, minuteLayout) },
}

// pageNames are the pages that define the "content" block over "base".
// The file name matches the value of ?tab=.
var pageNames = []string{"overview", "sites", "exclusions", "iprules", "logs", "rollback"}

// templates contains a template set per page (base + content) and a
// standalone template for login. They are parsed once when the package
// starts.
var templates = parseTemplates()

// parseTemplates builds the template map: for each page, base.html +
// {page}.html are parsed in their own set (avoids collisions of the
// "content" block between pages); login.html is a complete document.
func parseTemplates() map[string]*template.Template {
	m := make(map[string]*template.Template, len(pageNames)+1)
	for _, page := range pageNames {
		t := template.New("base").Funcs(funcMap)
		t = template.Must(t.Parse(mustRead("templates/base.html")))
		t = template.Must(t.Parse(mustRead("templates/" + page + ".html")))
		m[page] = t
	}
	m["login"] = template.Must(template.New("login").Funcs(funcMap).Parse(mustRead("templates/login.html")))
	return m
}

// mustRead reads an embedded file; on an error the program cannot work
// (mandatory templates), so it panics at init.
func mustRead(path string) string {
	content, err := fs.ReadFile(templateFS, path)
	if err != nil {
		panic(fmt.Sprintf("embedded template %s: %v", path, err))
	}
	return string(content)
}
