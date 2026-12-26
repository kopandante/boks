package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kopandante/boks/internal/release"
)

// Another run moves the tag while this one is on its way: at whatever command, the copy that runs, the
// release recorded and the copy a rollback to it brings back are of the image this run pulled (boks#243).
func TestATagMovedByAnotherRunMovesNothingOfThisOne(t *testing.T) {
	const mine, theirs = "sha256:aaaa", "sha256:bbbb"
	for _, yaml := range []string{onePort, noPorts} {
		for _, at := range []string{"docker pull", "mkdir ", "docker run", "healthy", "never"} {
			f := newFake()
			app := "demo"
			if yaml == noPorts {
				app = "bot"
				f = routelessFake("healthy")
			}
			f.out["docker pull"] = "Digest: " + mine
			moved := false
			f.onRun = func(cmd string) {
				if moved {
					f.out["docker pull"], f.out[tagID] = "Digest: "+theirs, "sha256:theirs"
				}
				moved = moved || strings.HasPrefix(cmd, at) ||
					at == "healthy" && (strings.HasPrefix(cmd, probe) || strings.HasPrefix(cmd, "docker inspect --format "+healthFormat))
			}
			cfg := parse(t, yaml)
			if err := Run(context.Background(), f, io.Discard, cfg, "v2", quick()); err != nil {
				t.Fatalf("%s: %v", at, err)
			}
			id := ContainerName(app, "v2", quick().Now())
			want := cfg.Image + ":v2@" + mine
			if run := f.calls[f.callAt("docker run -d")]; !strings.Contains(run+" ", " "+want+" ") {
				t.Errorf("moved at %q: want %s run: %s", at, want, run)
			}
			body := f.uploads[".boks/"+app+"/releases/"+id+".json"]
			var snap release.Snapshot
			if err := json.Unmarshal([]byte(body), &snap); err != nil || snap.Digest != mine || snap.Tag != "v2" {
				t.Errorf("moved at %q: want %s recorded: %v %s", at, mine, err, body)
			}
			if images := f.appends[".boks/"+app+"/images.jsonl"]; !strings.Contains(images, mine) || strings.Contains(images, theirs) {
				t.Errorf("moved at %q: the app's images: %s", at, images)
			}
			for _, c := range f.calls[f.callAt("docker tag "+want):] {
				if strings.Contains(c+" ", cfg.Image+":v2 ") {
					t.Errorf("moved at %q: the tag is read again: %s", at, c)
				}
			}
			if ref := snap.Reference(); ref != cfg.Image+"@"+mine {
				t.Errorf("a rollback would run %s", ref)
			}
		}
	}
}

// A release recorded without a digest has only its tag to go by: it is read once.
func TestARollbackWithoutADigestReadsTheTagOnce(t *testing.T) {
	f := demoReleases(t, `{`+v1Release+`}`)
	if err := Rollback(context.Background(), f, io.Discard, parse(t, onePort), "", fixed); err != nil {
		t.Fatal(err)
	}
	if run := f.calls[f.callAt("docker run -d")]; !strings.HasSuffix(run, " sha256:id") {
		t.Errorf("want the image's id run: %s", run)
	}
}

// No answer about the digest is no licence to go by the tag.
func TestAPullThatDoesNotSayItsDigestChangesNothing(t *testing.T) {
	f := newFake()
	f.out["docker pull"] = "Status: Downloaded"
	err := Run(context.Background(), f, io.Discard, parse(t, onePort), "v2", fixed)
	if err == nil || !strings.Contains(err.Error(), "did not say the digest") || f.has("docker run") || f.has("docker tag") {
		t.Errorf("want a refusal, got %v: %v", err, f.calls)
	}
	if got, want := f.files[appImages], `{"image":"ghcr.io/x/y","tag":"v2"}`+"\n"; got != want {
		t.Errorf("the image it did pull is the app's to remove: %q", got)
	}
}

// From before its pull until its release is recorded, or it has failed, a run claims its repository, and what
// it prunes itself it prunes after.
func TestARunClaimsItsImageUntilItIsRecorded(t *testing.T) {
	claim := "sh -c umask 077 && mkdir -p .boks/_pulling"
	f := newFake()
	f.out[claim] = ".boks/_pulling/x"
	if err := Run(context.Background(), f, io.Discard, parse(t, onePort), "v2", fixed); err != nil {
		t.Fatal(err)
	}
	claimed, pulled, freed, pruned := f.callAt(claim), f.callAt("docker pull"), f.callAt("rm -f .boks/_pulling/x"), f.callAt("docker images")
	recorded := f.writeAt(".boks/demo/current", "")
	if claimed < 0 || claimed > pulled || freed < recorded || pruned < freed {
		t.Errorf("claimed %d, pulled %d, recorded %d, freed %d, pruned %d", claimed, pulled, recorded, freed, pruned)
	}
	g := newFake()
	g.out[claim] = ".boks/_pulling/x"
	g.fail["docker pull"] = errors.New("manifest unknown")
	if err := Run(context.Background(), g, io.Discard, parse(t, onePort), "v2", fixed); err == nil || !g.has("rm -f .boks/_pulling/x") {
		t.Errorf("want the claim given back after a failure (%v): %v", err, g.calls)
	}
}

// A cleanup that gives the lock back between the refusal and the question who has it leaves a free lock, not
// another deploy (boks#243). One that is never there and never taken is the server's failure, and said so.
func TestALockGivenBackBetweenTheChecksIsTaken(t *testing.T) {
	f := newFake()
	f.fail["mkdir"] = errors.New("File exists")
	f.out["sh -c if [ -f /tmp/boks-demo.lock ]"] = "free"
	f.onRun = func(cmd string) {
		if strings.HasPrefix(cmd, "sh -c if [ -f /tmp") {
			delete(f.fail, "mkdir")
		}
	}
	if _, err := lock(context.Background(), f, io.Discard, "demo"); err != nil {
		t.Errorf("want the lock taken: %v", err)
	}
	g := newFake()
	g.fail["mkdir"] = errors.New("Read-only file system")
	g.out["sh -c if [ -f /tmp/boks-demo.lock ]"] = "free"
	if _, err := lock(context.Background(), g, io.Discard, "demo"); err == nil || !strings.Contains(err.Error(), "Read-only") {
		t.Errorf("want the server's words: %v", err)
	}
}

// The claim and the removal, run by a shell: an image of a claimed repository stays, of any other goes; a
// claim not renewed is a dead run's; and without the lock nothing goes.
func TestAClaimedRepositoryKeepsItsImages(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("docker", `echo "$2" >> removed`)
	write("flock", "exit 0")
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Chdir(dir)
	sh := tmpShell{dir: dir}
	ctx := context.Background()
	gone := func() []string { b, _ := os.ReadFile("removed"); return strings.Fields(string(b)) }

	claim, err := release.ClaimImage(ctx, sh, "ghcr.io/x/y", "demo-v2-1")
	if err != nil {
		t.Fatal(err)
	}
	defer claim()
	other, err := release.ClaimImage(ctx, sh, "ghcr.io/x/y", "demo-v2-1")
	if err != nil {
		t.Fatal(err)
	}
	claims := func() []string { c, _ := filepath.Glob(".boks/_pulling/*"); return c }
	if len(claims()) != 2 {
		t.Fatalf("two runs of one name claim apart: %q", claims())
	}
	remove := func(repo, image string) string {
		out, err := release.RemoveImage(ctx, sh, repo, image)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if err := other(); err != nil || len(claims()) != 1 {
		t.Fatalf("want one claim given back: %v, %q", err, claims())
	}
	if said := remove("ghcr.io/x/y", "one"); !strings.Contains(said, "stays for now") {
		t.Errorf("said %q", said)
	}
	remove("ghcr.io/x", "two")
	old := time.Now().Add(-12 * time.Minute)
	if err := os.Chtimes(claims()[0], old, old); err != nil {
		t.Fatal(err)
	}
	remove("ghcr.io/x/y", "three")
	if want := []string{"two", "three"}; !slices.Equal(gone(), want) {
		t.Errorf("removed %v, want %v", gone(), want)
	}
	write("flock", "exit 1")
	if _, err := release.RemoveImage(ctx, sh, "ghcr.io/x/y", "four"); err == nil || len(gone()) != 2 {
		t.Errorf("without the lock: %v, removed %v", err, gone())
	}
}

// A registry that limits its pulls serves the first and refuses the next (429): the image is on the server, so
// it is not asked again. One that is not there by its digest is asked for, and refused before anything of the app
// changes; what was pulled is written down for the next deploy to remove.
func TestARegistryIsAskedOnce(t *testing.T) {
	limited := errors.New("toomanyrequests: You have reached your pull rate limit")
	for _, c := range []struct {
		name, yaml, pull string
		here             bool
	}{
		{"public", onePort, "docker pull ", true},
		{"public, gone", onePort, "docker pull ", false},
		{"login", depotPort, loginCall, true},
		{"login, gone", depotPort, loginCall, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := depotFake()
			f.onRun = func(cmd string) {
				if strings.HasPrefix(cmd, c.pull) {
					f.onRun = func(cmd string) { f.fail[c.pull] = limited }
				}
			}
			if !c.here {
				f.fail["docker tag "] = errors.New("No such image")
			}
			cfg, o := parse(t, c.yaml), quick()
			if c.pull == loginCall {
				o.Login = depotOptions(t, cfg).Login
			}
			err := Run(context.Background(), f, io.Discard, cfg, "v2", o)
			line := `{"image":"` + cfg.Image + `","tag":"v2","digest":"sha256:pulled"}` + "\n"
			if got := f.appends[appImages]; got != line {
				t.Errorf("want the image written down, got %q", got)
			}
			asked := 0
			for _, call := range f.calls {
				if strings.HasPrefix(call, c.pull) {
					asked++
				}
			}
			if !c.here {
				if err == nil || !strings.Contains(err.Error(), "toomanyrequests") || asked != 2 || f.has("docker run") || f.has("docker stop") ||
					!f.has("rmdir /tmp/boks-demo.lock") {
					t.Errorf("want a refusal that changes nothing, asked %d: %v\n%s", asked, err, strings.Join(f.calls, "\n"))
				}
				return
			}
			if err != nil || asked != 1 {
				t.Fatalf("asked %d: %v", asked, err)
			}
			if run := f.calls[f.callAt("docker run -d")]; !strings.HasSuffix(run, " "+cfg.Image+":v2@sha256:pulled") {
				t.Errorf("ran %s", run)
			}
			var snap release.Snapshot
			body := f.uploads[".boks/demo/releases/"+ContainerName("demo", "v2", o.Now())+".json"]
			if err := json.Unmarshal([]byte(body), &snap); err != nil || snap.Digest != "sha256:pulled" {
				t.Errorf("recorded %s", body)
			}
		})
	}
}

// The image is on the server though its logout failed, and is the app's to remove.
func TestAnImageWhoseLogoutFailedIsWrittenDown(t *testing.T) {
	f := depotFake()
	f.fail[loginCall] = errors.New("sh: exit status 1: boks: docker logout registry.depot.dev failed\nDigest: sha256:came")
	cfg := parse(t, depotPort)
	err := Run(context.Background(), f, io.Discard, cfg, "v2", depotOptions(t, cfg))
	if err == nil || !strings.Contains(err.Error(), "docker logout") || f.has("docker run") || !strings.Contains(f.files[appImages], "sha256:came") {
		t.Errorf("%v, written down %q", err, f.files[appImages])
	}
}

// boks's own name for an image goes with it, when no release names its digest, wherever the tag it was pulled by
// has moved; another app's stays, and so does one whose image a release names by another digest.
func TestPruneRemovesItsOwnNameOfAnImage(t *testing.T) {
	f, cfg := sharedRepo(t)
	f.out[loginCall], f.out["docker pull"] = "Digest: sha256:a3", "Digest: sha256:a3"
	f.out[recordedRead] += "\n" + `{"image":"` + depot + `","tag":"a3","digest":"sha256:a3"}`
	f.files[appImages] = `{"image":"` + depot + `","tag":"latest","digest":"sha256:refused"}` + "\n" +
		`{"image":"` + depot + `","tag":"two","digest":"sha256:twice"}` + "\n"
	f.out[depotImages] = strings.Join([]string{
		"a3 sha256:a3 id-a3", "boks-a3 sha256:a3 id-a3",
		"a2 sha256:a2 id-a2", "boks-a2 sha256:a2 id-a2",
		"a1 sha256:a1 id-a1", "boks-a1 sha256:a1 id-a1",
		"latest sha256:theirs id-theirs", "boks-refused sha256:refused id-refused",
		"boks-bx sha256:bx id-bx",
		"boks-twice sha256:twice id-b2", "boks-twice sha256:b2 id-b2",
	}, "\n")
	if err := Run(context.Background(), f, io.Discard, cfg, "a3", fixed); err != nil {
		t.Fatal(err)
	}
	if want := []string{"docker rmi " + depot + ":a1", "docker rmi " + depot + ":boks-a1", "docker rmi " + depot + ":boks-refused"}; !slices.Equal(f.rmis(), want) {
		t.Errorf("want %v, got %v", want, f.rmis())
	}
}
