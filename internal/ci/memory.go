package ci

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Memory lets a job in only when the machine has the memory for it at that moment, whoever took the rest. With it the
// weight of a role is GiB. The slots stay the ceiling.
type Memory struct {
	// Cgroup is the directory of the slice all the jobs are in.
	Cgroup string `yaml:"cgroup"`
	// Reserve is how many GiB must stay available after the job took its weight.
	Reserve int `yaml:"reserve"`

	meminfo string // /proc/meminfo, another file in the tests
}

const gib = 1 << 30

// room reports whether weight more fits next to the jobs of weight used that are up. A job takes its memory minutes
// after its start, so what the running ones have not taken yet is not free.
func (m *Memory) room(weight, used int) (bool, error) {
	available, err := field(m.meminfo, "MemAvailable:", 1<<10)
	if err != nil {
		return false, err
	}
	var held int64
	for _, k := range []string{"anon", "shmem"} { // the page cache is given back on demand and is in MemAvailable
		n, err := field(filepath.Join(m.Cgroup, "memory.stat"), k, 1)
		if err != nil {
			return false, err
		}
		held += n
	}
	promised := max(0, int64(used)*gib-held)
	return available-promised >= int64(weight+m.Reserve)*gib, nil
}

// field is the number after key in a file of "key number" lines.
func field(path, key string, unit int64) (int64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	for line := range strings.Lines(string(b)) {
		if f := strings.Fields(line); len(f) > 1 && f[0] == key {
			n, err := strconv.ParseInt(f[1], 10, 64)
			return n * unit, err
		}
	}
	return 0, fmt.Errorf("%s: no %s", path, key)
}
