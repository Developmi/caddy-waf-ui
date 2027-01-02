package caddy

import (
	"slices"
	"testing"
)

// Host matchers carry no port, so the read-back must not expect one.
func TestExpectedHostsDropsPorts(t *testing.T) {
	got := ExpectedHosts([]byte("http://example.com:8080 {\n}\napp.example.com:8443, example.com {\n}\n"))
	if want := []string{"example.com", "app.example.com"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
