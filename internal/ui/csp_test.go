package ui

import (
	"strings"
	"testing"
)

// The bundled Pico CSS draws its select and checkbox icons from data: URIs.
func TestCSPAllowsStylesheetIcons(t *testing.T) {
	if !strings.Contains(securityPolicy, "img-src 'self' data:;") {
		t.Errorf("data: images are blocked: %s", securityPolicy)
	}
}
