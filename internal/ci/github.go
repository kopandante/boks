package ci

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"strings"
	"time"

	"github.com/actions/scaleset"
	"github.com/actions/scaleset/listener"
)

// hub is what a set needs of GitHub; tests put a fake in its place.
type hub interface {
	// JIT registers a one-job runner and returns the config it starts with.
	JIT(ctx context.Context, name string) (string, error)
	// Remove unregisters a runner. errBusy: it is running a job and stays; no error when it is already gone.
	Remove(ctx context.Context, name string) error
}

var (
	errBusy         = errors.New("the runner is running a job")
	errSessionTaken = errors.New("another dispatcher, or this one before its restart, still holds the session")
)

// scaleSet talks to GitHub for one scale set.
type scaleSet struct {
	*scaleset.Client
	id int
}

func (s *scaleSet) JIT(ctx context.Context, name string) (string, error) {
	c, err := s.GenerateJitRunnerConfig(ctx, &scaleset.RunnerScaleSetJitRunnerSetting{Name: name, WorkFolder: "_work"}, s.id)
	if err != nil {
		return "", err
	}
	return c.EncodedJITConfig, nil
}

func (s *scaleSet) Remove(ctx context.Context, name string) error {
	r, err := s.GetRunnerByName(ctx, name)
	if err != nil || r == nil {
		return err
	}
	err = s.RemoveRunner(ctx, int64(r.ID))
	switch {
	case errors.Is(err, scaleset.JobStillRunningError):
		return errBusy
	case errors.Is(err, scaleset.RunnerNotFoundError):
		return nil
	}
	return err
}

// newScaleSet does not go to GitHub: it is enough to remove runners, but not to listen.
func newScaleSet(c *Config, set Set, appID, key string, log *slog.Logger) (*scaleSet, error) {
	client, err := scaleset.NewClientWithGitHubApp(scaleset.ClientWithGitHubAppConfig{
		GitHubConfigURL: "https://github.com/" + c.Owner + "/" + set.Repo,
		GitHubAppAuth:   scaleset.GitHubAppAuth{ClientID: appID, InstallationID: c.App.Installation, PrivateKey: key},
		SystemInfo:      scaleset.SystemInfo{System: "boks", Subsystem: "ci"},
	}, scaleset.WithHTTPClient(&http.Client{Timeout: time.Minute, Transport: narrow{repo: set.Repo, next: scaleset.DefaultTransport()}}),
		scaleset.WithLogger(log))
	if err != nil {
		return nil, err
	}
	return &scaleSet{client, 0}, nil
}

// connect finds the set by its name or makes it, and corrects its labels.
func connect(ctx context.Context, c *Config, set Set, appID, key string, log *slog.Logger) (*scaleSet, error) {
	client, err := newScaleSet(c, set, appID, key, log)
	if err != nil {
		return nil, err
	}
	want := &scaleset.RunnerScaleSet{Name: set.Label, RunnerGroupID: 1, RunnerSetting: scaleset.RunnerSetting{DisableUpdate: true}}
	for _, l := range append([]string{set.Label}, c.Labels...) {
		want.Labels = append(want.Labels, scaleset.Label{Type: "System", Name: l})
	}
	have, err := client.GetRunnerScaleSet(ctx, 1, set.Label)
	switch {
	case err != nil:
		return nil, fmt.Errorf("find the scale set: %w", err)
	case have == nil:
		if have, err = client.CreateRunnerScaleSet(ctx, want); err != nil {
			return nil, fmt.Errorf("create the scale set: %w", err)
		}
	case !sameLabels(have.Labels, want.Labels):
		if have, err = client.UpdateRunnerScaleSet(ctx, have.ID, want); err != nil {
			return nil, fmt.Errorf("update the scale set: %w", err)
		}
	}
	client.id = have.ID
	return client, nil
}

func sameLabels(a, b []scaleset.Label) bool {
	names := func(labels []scaleset.Label) map[string]bool {
		m := map[string]bool{}
		for _, l := range labels {
			m[strings.ToLower(l.Name)] = true
		}
		return m
	}
	return maps.Equal(names(a), names(b))
}

// listen holds the session of the set until ctx ends or the session fails.
func (s *scaleSet) listen(ctx context.Context, owner string, max int, scale func(context.Context, listener.Client, *scaleset.RunnerScaleSetMessage) error) error {
	session, err := s.MessageSessionClient(ctx, s.id, owner)
	if errors.Is(err, scaleset.ConflictError) {
		return fmt.Errorf("%w: %w", errSessionTaken, err)
	}
	if err != nil {
		return fmt.Errorf("open the session: %w", err)
	}
	// A session left open keeps the next one out with 409, so it is closed even when ctx has ended.
	defer func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		session.Close(ctx)
	}()
	l, err := listener.New(session, listener.Config{ScaleSetID: s.id, MaxRunners: max})
	if err != nil {
		return err
	}
	return l.Run(ctx, scalerFunc(func(ctx context.Context, m *scaleset.RunnerScaleSetMessage) error {
		return scale(ctx, session, m)
	}))
}

type scalerFunc func(context.Context, *scaleset.RunnerScaleSetMessage) error

func (f scalerFunc) Scale(ctx context.Context, m *scaleset.RunnerScaleSetMessage) error {
	return f(ctx, m)
}

// narrow asks for an installation token of one repository. The library asks for the whole installation, which is
// every repository of the account with Administration: write.
type narrow struct {
	repo string
	next http.RoundTripper
}

func (n narrow) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/app/installations/") && strings.HasSuffix(r.URL.Path, "/access_tokens") {
		b, err := json.Marshal(map[string]any{
			"repositories": []string{n.repo},
			"permissions":  map[string]string{"administration": "write"},
		})
		if err != nil {
			return nil, err
		}
		r = r.Clone(r.Context())
		r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
		r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }
	}
	return n.next.RoundTrip(r)
}
