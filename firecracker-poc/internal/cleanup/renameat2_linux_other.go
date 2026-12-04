//go:build linux && !amd64 && !arm64

package cleanup

// renameat2NoReplace fails safely on Linux architectures where the renameat2
// syscall number is not configured rather than falling back to overwriting renameat.
func renameat2NoReplace(int, string, int, string) error {
	return ErrRenameNoReplaceUnsupported
}
