package proxy

import (
	"encoding/json"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/kopandante/boks/internal/config"
)

// limited is a policy read as the server keeps it: a boks that does not know the limit drops it here.
func limited(t *testing.T) Policy {
	t.Helper()
	var p Policy
	if err := json.Unmarshal([]byte(`{"revision":1,"body":{"max_kb":1,"except":["files"]}}`), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// The limit is on every route but those of the apps left out, and its time on both servers of the apps and
// not on the egress proxy, whose tunnels are bodies without an end. Without a limit the config names none.
func TestBodyLimitIsOnEveryAppButTheExcepted(t *testing.T) {
	p := limited(t)
	p.Body.Except = []string{"blog"}
	p.Egress = &Egress{Port: 3128, Allow: []string{"10.0.0.0/8"}, Ports: []int{443}}
	b, err := Config(p, shopAndBlog)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, name := range []string{"http", "https", "egress"} {
		s := dig(decoded(t, b), "apps", "http", "servers", name).(map[string]any)
		if timed := s["read_idle_timeout"] == "30s" && s["read_min_rate"] == 16384.0; timed != (name != "egress") {
			t.Errorf("%s: the body's time is %v, %v", name, s["read_idle_timeout"], s["read_min_rate"])
		}
		for _, r := range s["routes"].([]any) {
			hs := r.(map[string]any)["handle"].([]any)
			last := hs[len(hs)-1].(map[string]any)
			if last["handler"] != "reverse_proxy" {
				continue
			}
			seen++
			first := hs[0].(map[string]any)
			got := first["handler"] == "request_body" && first["max_size"] == 1024.0 && last["request_buffers"] == 1024.0
			none := first["handler"] != "request_body" && last["request_buffers"] == nil
			host, _ := json.Marshal(matchOf(t, r)["host"])
			if blog := strings.Contains(string(host), "blog"); blog && !none || !blog && !got {
				t.Errorf("%s: %v", host, hs)
			}
		}
	}
	if seen != 4 {
		t.Errorf("want 4 routes of apps, got %d", seen)
	}
	p.Body = nil
	b, err = Config(p, shopAndBlog)
	if err != nil || strings.Contains(string(b), "request_b") || strings.Contains(string(b), "read_") {
		t.Errorf("a limit without a policy of one: %v %s", err, b)
	}
}

// A body's limit needs format 16, with keys too: a boks of 15 would drop it.
func TestBodyLimitMarksFormat16(t *testing.T) {
	p := keyed()
	p.Body = &Body{MaxKB: 256}
	if got := policyFormat(p); got != BodyFormat {
		t.Errorf("want format %d, got %d", BodyFormat, got)
	}
}

// On a real Caddy (BOKS_DOCKER=1): the app here writes down each request it gets as soon as it has its first
// line. With the limit it gets none until the body is whole; an app left out gets it at once. A body over
// the limit is a 413.
func TestBodyLimitOnDocker(t *testing.T) {
	if os.Getenv("BOKS_DOCKER") != "1" {
		t.Skip("needs docker: BOKS_DOCKER=1")
	}
	b, err := Config(limited(t), []Fragment{{App: "site", Routes: []Route{{Host: "site.test", Dial: "127.0.0.1:9000"}}},
		{App: "files", Routes: []Route{{Host: "files.test", Dial: "127.0.0.1:9000"}}}})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"caddy.json": string(b),
		"app": "#!/bin/sh\nread -r _ path _\necho \"$path\" >> /seen\nprintf 'HTTP/1.1 200 OK\\r\\nContent-Length: 0\\r\\n\\r\\n'\nsleep 1\n",
		// The client keeps the connection open two seconds past what it sent, and says the status it got.
		"send": "#!/bin/sh\n(printf 'POST %s HTTP/1.1\\r\\nHost: %s\\r\\nContent-Length: %s\\r\\n\\r\\n' $1 $2 $3; head -c $4 /dev/zero; sleep 3) |\n" +
			"\ttimeout 2 nc 127.0.0.1 80 2>/dev/null | head -n 1 | cut -d ' ' -f 2\n"})
	const name = "boks-body-test"
	docker := func(args ...string) string {
		out, err := exec.Command("docker", args...).Output()
		if err != nil {
			t.Fatalf("docker %s: %v", strings.Join(args, " "), err)
		}
		return strings.TrimSpace(string(out))
	}
	docker("create", "--name", name, "--cpus", "1", "--memory", "256m", "--entrypoint", "sh", config.DefaultProxyImage, "-c",
		"touch /seen; nc -lk -p 9000 -e sh /t/app & exec caddy run --config /t/caddy.json")
	t.Cleanup(func() { exec.Command("docker", "rm", "-f", name).Run() })
	docker("cp", dir, name+":/t")
	docker("start", name)
	docker("exec", name, "sh", "-c", "for i in $(seq 50); do nc -z 127.0.0.1 80 && exit; sleep 0.2; done; exit 1")
	for _, c := range []struct {
		path, host   string
		length, sent int
		status       string // "" not looked at
		reaches      bool
	}{
		{"/whole", "site.test", 1024, 1024, "200", true},
		{"/unfinished", "site.test", 1000, 999, "", false},
		{"/unfinished-file", "files.test", 5000, 4999, "", true},
		{"/over", "site.test", 1025, 1025, "413", true},
	} {
		status := docker("exec", name, "sh", "/t/send", c.path, c.host, strconv.Itoa(c.length), strconv.Itoa(c.sent))
		reached := slices.Contains(strings.Fields(docker("exec", name, "cat", "/seen")), c.path)
		if c.status != "" && status != c.status {
			t.Errorf("%s: want %s, got %q", c.path, c.status, status)
		}
		// The start of a body over the limit may reach the app before the proxy breaks it off.
		if c.path != "/over" && reached != c.reaches {
			t.Errorf("%s: want the app to get it %v, got %v", c.path, c.reaches, reached)
		}
	}
}
