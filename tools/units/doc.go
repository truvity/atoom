// Package units holds the check of the example systemd units of the repository (*/docs/examples/*.service): a unit that runs a thin
// main which hardens its process (github.com/truvity/atoom/common/harden, record 0049) must set LimitMEMLOCK=infinity, so that mlockall
// can lock the process. The default limit (8 MiB), and any other finite one, makes mlockall fail for a Go process, and the two paths
// that do without the lock read /proc/swaps, /proc/meminfo and the cgroup's files, which a hardened unit may hide (ProcSubset=pid);
// such a unit would never start, and Restart=on-failure would loop. The check is the test of this package, so `just test` runs it.
package units
