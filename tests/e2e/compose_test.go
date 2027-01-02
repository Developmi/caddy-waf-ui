//go:build e2e

package e2e_test

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The backend the compose file ships must answer, or the example is a 502.
func TestComposeExampleAppAnswers(t *testing.T) {
	// A .env copied from an older .env.example still names an Alpine image.
	t.Setenv("EXAMPLE_APP_IMAGE", "alpine:3.25.1")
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

// The caddy-waf image ships its audit log owner-only and the UI runs as
// another user. The log holds request data, so only Caddy's group may read it.
func TestComposeAuditLogIsReadableByTheUIAlone(t *testing.T) {
	compose := []string{"compose", "-p", "caddy-waf-ui-e2e-audit", "-f", "../../docker-compose.yml"}
	args := func(more ...string) []string { return append(append([]string{}, compose...), more...) }
	t.Cleanup(func() { docker(t, args("down", "-v", "--rmi", "local", "--remove-orphans")...) })
	const log = "/data/logs/coraza-audit.log"
	// The UI service mounts ./Caddyfile: without it Docker creates a directory.
	if _, err := os.Stat("../../Caddyfile"); os.IsNotExist(err) {
		write(t, "../../Caddyfile", "localhost {\n}\n")
		t.Cleanup(func() { _ = os.Remove("../../Caddyfile") })
	}

	docker(t, args("run", "--rm", "--no-deps", "audit-log-init")...)
	docker(t, args("run", "--rm", "--no-deps", "--build", "--entrypoint", "cat", "caddy-waf-ui", log)...)

	other := args("run", "--rm", "--no-deps", "--user", "65534:65534", "--entrypoint", "cat", "audit-log-init", log)
	if out, err := exec.Command("docker", other...).CombinedOutput(); err == nil {
		t.Errorf("any user can read the audit log:\n%s", out)
	}
}
