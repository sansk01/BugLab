//go:build linux && (amd64 || arm64)

package cleanup

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

const renameNoReplace = 1

func renameat2NoReplace(oldDirFD int, oldName string, newDirFD int, newName string) error {
	oldPtr, err := syscall.BytePtrFromString(oldName)
	if err != nil {
		return err
	}
	newPtr, err := syscall.BytePtrFromString(newName)
	if err != nil {
		return err
	}

	_, _, errno := syscall.Syscall6(
		sysRenameat2,
		uintptr(oldDirFD),
		uintptr(unsafe.Pointer(oldPtr)),
		uintptr(newDirFD),
		uintptr(unsafe.Pointer(newPtr)),
		uintptr(renameNoReplace),
		0,
	)
	if errno == 0 {
		return nil
	}
	if errors.Is(errno, syscall.ENOSYS) || errors.Is(errno, syscall.EINVAL) || errors.Is(errno, syscall.EOPNOTSUPP) {
		return fmt.Errorf("%w: %v", ErrRenameNoReplaceUnsupported, errno)
	}
	return errno
}
