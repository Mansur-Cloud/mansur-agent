package backup

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

// nsexecArg runs the agent's own binary as a last step inside a container's namespaces:
// `nsenter … -- /proc/self/fd/3 __mansur-nsexec sh -c <script>`. nsenter keeps every
// capability of the agent's root, and the container's seccomp, AppArmor and capability
// limits do not apply to what it starts: a tampered pg_dump or sh in an image would run as
// the host's root and could mount the host's disk. So the binary drops what root could do
// before it starts anything of the container's.
const nsexecArg = "__mansur-nsexec"

// The helper runs before main and before any test: os.Args is all it needs.
func init() {
	if len(os.Args) < 3 || os.Args[1] != nsexecArg {
		return
	}
	// capabilities and no_new_privs are per thread: drop them on the thread that execs
	runtime.LockOSThread()
	if err := dropPrivileges(); err != nil {
		fmt.Fprintln(os.Stderr, "mansur: не удалось снять права перед запуском в контейнере:", err)
		os.Exit(126)
	}
	path, err := exec.LookPath(os.Args[2])
	if err == nil {
		err = syscall.Exec(path, os.Args[2:], os.Environ()) //nolint:gosec // the agent itself put the command there (instExec)
	}
	fmt.Fprintln(os.Stderr, "mansur:", err)
	os.Exit(127)
}

// dropPrivileges: no setuid binary or file capability can raise privileges again
// (no_new_privs), and root keeps no capability across exec (empty bounding, inheritable
// and ambient sets). Root's uid stays: the socket login of MySQL's root@localhost and files
// owned by root still work, a mount, mknod, ptrace or module load do not.
func dropPrivileges() error {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	if os.Geteuid() == 0 { // any other uid lost its capabilities when nsenter set it
		for c := 0; c < 64; c++ {
			err := unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(c), 0, 0, 0)
			if err != nil && !errors.Is(err, unix.EINVAL) { // EINVAL: past the kernel's last capability
				return fmt.Errorf("bounding set: %w", err)
			}
		}
	}
	_ = unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) // kernels before 4.3 have none
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return fmt.Errorf("capget: %w", err)
	}
	data[0].Inheritable, data[1].Inheritable = 0, 0
	if err := unix.Capset(&hdr, &data[0]); err != nil {
		return fmt.Errorf("capset: %w", err)
	}
	return nil
}
