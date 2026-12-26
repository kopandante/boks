package ci

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Memory lets the next job in only when the machine keeps its reserve after it, whoever took the rest. With it the
// weight of a role is the GiB a job is expected to take.
type Memory struct {
	// Reserve is how many GiB must stay available with the next job up.
	Reserve int `yaml:"reserve"`

	meminfo string // /proc/meminfo, another file in the tests
}

// settles is how long a job counts for its whole weight: it installs and compiles before it takes its memory. After
// that only what it really holds counts, so light jobs do not keep others waiting for memory they never take.
const settles = 3 * time.Minute

// room reports whether weight more fits. fresh is the weight of the jobs that have not settled.
func (m *Memory) room(weight, fresh int) (bool, error) {
	kib, err := m.read("MemAvailable:")
	return err == nil && kib >= (weight+fresh+m.Reserve)<<20, err
}

// fits refuses a role that would wait for ever: the whole machine is not enough for it and the reserve.
func (m *Memory) fits(roles map[string]Role) error {
	kib, err := m.read("MemTotal:")
	if err != nil {
		return err
	}
	for name, r := range roles {
		if (r.Weight+m.Reserve)<<20 > kib {
			return fmt.Errorf("roles.%s: weight %d and the reserve of %d GiB are more than the machine has", name, r.Weight, m.Reserve)
		}
	}
	return nil
}

func (m *Memory) read(key string) (kib int, err error) {
	b, err := os.ReadFile(m.meminfo)
	if err != nil {
		return 0, err
	}
	for line := range strings.Lines(string(b)) {
		if f := strings.Fields(line); len(f) > 1 && f[0] == key {
			return strconv.Atoi(f[1])
		}
	}
	return 0, fmt.Errorf("%s: no %s", m.meminfo, key)
}
