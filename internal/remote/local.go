package remote

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// localDelay is how long a cancelled command of this machine has to undo what it did before it is killed.
const localDelay = 10 * time.Second

// Local runs commands on the machine boks runs on, as SSH runs them on a server: the same script
// through sh, from Dir — the home directory, where ssh starts — so the paths boks writes relative to
// the home are the same ones. It is how the server's own boks reaches the server.
type Local struct {
	Dir string
}

func (l Local) Run(ctx context.Context, args ...string) (string, error) {
	return l.exec(ctx, nil, args)
}

func (l Local) Pipe(ctx context.Context, content []byte, args ...string) (string, error) {
	return l.exec(ctx, content, args)
}

func (l Local) exec(ctx context.Context, stdin []byte, args []string) (string, error) {
	var out, errb bytes.Buffer
	// exec: the process told to stop is then the command itself, not a shell around it. Here it is the
	// server's own process, where the end of an ssh leaves it to notice and undo what it did: killed
	// outright, a pull would leave the registry's token behind (loginPull). So it gets SIGTERM, and
	// localDelay to end on it.
	err := Exec(ctx, func(cmd *exec.Cmd) {
		cmd.Dir = l.Dir
		if stdin != nil {
			cmd.Stdin = bytes.NewReader(stdin)
		}
		cmd.Stdout, cmd.Stderr = &out, &errb
		cmd.WaitDelay = localDelay
	}, "sh", "-c", "exec "+Shell(args...))
	if err != nil {
		return "", fmt.Errorf("%s: %w: %s", args[0], err, strings.TrimSpace(errb.String()))
	}
	return strings.TrimSpace(out.String()), nil
}
