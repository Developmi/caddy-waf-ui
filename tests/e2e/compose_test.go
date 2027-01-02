//go:build e2e

package e2e_test

import (
	"strings"
	"testing"
	"time"
)

// The backend the compose file ships must answer, or the example is a 502.
func TestComposeExampleAppAnswers(t *testing.T) {
	compose := []string{"compose", "-p", "caddy-waf-ui-e2e", "-f", "../../docker-compose.yml"}
	args := func(more ...string) []string { return append(append([]string{}, compose...), more...) }
	t.Cleanup(func() { docker(t, args("down", "--remove-orphans")...) })
	name := "caddy-waf-ui-e2e-app"
	docker(t, args("run", "-d", "--no-deps", "--name", name, "example-app")...)
	t.Cleanup(func() { docker(t, "rm", "-f", name) })

	deadline := time.Now().Add(20 * time.Second)
	for {
		state := docker(t, "inspect", "-f", "{{.State.Status}}", name)
		if state == "running" {
			out := docker(t, "exec", name, "wget", "-qO-", "http://127.0.0.1/")
			if !strings.Contains(out, "ok") {
				t.Errorf("unexpected answer: %q", out)
			}
			return
		}
		if state == "exited" || state == "restarting" || time.Now().After(deadline) {
			t.Fatalf("example-app is %s: %s", state, docker(t, "logs", "--tail", "5", name))
		}
		time.Sleep(200 * time.Millisecond)
	}
}
