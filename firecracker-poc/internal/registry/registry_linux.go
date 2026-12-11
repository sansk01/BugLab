//go:build linux

package registry

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unsafe"
)

const (
	atSymlinkNoFollow     = 0x100
	dirReadBatchSize      = 512
	dirPermForbiddenMask  = 0o7077
	filePermForbiddenMask = 0o7177
)

func defaultFileOps() fileOps {
	return fileOps{
		createTemp: func(dirFD int, _ string) (*os.File, string, error) {
			tmpName, err := randomTempRegistryName()
			if err != nil {
				return nil, "", err
			}
			fd, err := syscall.Openat(dirFD, tmpName, syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
			if err != nil {
				return nil, "", err
			}
			var st syscall.Stat_t
			if fErr := syscall.Fstat(fd, &st); fErr != nil {
				_ = syscall.Close(fd)
				_ = unlinkatFile(dirFD, tmpName)
				return nil, "", fErr
			}
			if (st.Mode&syscall.S_IFMT) != syscall.S_IFREG || (st.Mode&filePermForbiddenMask) != 0 || st.Uid != uint32(os.Geteuid()) {
				_ = syscall.Close(fd)
				_ = unlinkatFile(dirFD, tmpName)
				return nil, "", fmt.Errorf("%w: newly created temp file %q failed permission/type check", ErrInsecurePermissions, tmpName)
			}
			return os.NewFile(uintptr(fd), tmpName), tmpName, nil
		},
		writeAll: defaultWriteAll,
		syncFile: func(f *os.File) error {
			return f.Sync()
		},
		closeFile: func(f *os.File) error {
			return f.Close()
		},
		rename: func(dirFD int, _ string, oldName, newName string) error {
			return renameatFile(dirFD, oldName, dirFD, newName)
		},
		syncDir: func(dirFD int, _ string) error {
			return syscall.Fsync(dirFD)
		},
		remove: func(dirFD int, _ string, name string) error {
			return unlinkatFile(dirFD, name)
		},
	}
}

func randomTempRegistryName() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate temp registry name: %w", err)
	}
	return tempFilePrefix + hex.EncodeToString(b[:]) + tempFileSuffix, nil
}

func (s *Store) initPinPlatform() error {
	fd, st, exists, err := walkPathToDirFD(s.dir, false)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	_ = syscall.Close(fd)
	if err := checkDirPermissions(st, s.dir); err != nil {
		return err
	}
	s.pinnedDirID = &dirIdentity{dev: st.Dev, ino: st.Ino}
	return nil
}

func (s *Store) openExistingRegistryDirPlatform() (int, bool, func(), error) {
	fd, st1, exists, err := walkPathToDirFD(s.dir, false)
	if err != nil {
		return -1, false, nil, err
	}
	if !exists {
		if s.pinnedDirID != nil {
			return -1, false, nil, fmt.Errorf("%w: pinned registry directory %q no longer exists", ErrDirIdentityChanged, s.dir)
		}
		return -1, false, nil, nil
	}

	if err := checkDirPermissions(st1, s.dir); err != nil {
		_ = syscall.Close(fd)
		return -1, false, nil, err
	}
	if s.pinnedDirID != nil && (st1.Dev != s.pinnedDirID.dev || st1.Ino != s.pinnedDirID.ino) {
		_ = syscall.Close(fd)
		return -1, false, nil, fmt.Errorf("%w: expected dev=%d ino=%d, got dev=%d ino=%d",
			ErrDirIdentityChanged, s.pinnedDirID.dev, s.pinnedDirID.ino, st1.Dev, st1.Ino)
	}

	if s.hooks != nil && s.hooks.beforeDirVerify != nil {
		s.hooks.beforeDirVerify()
	}

	verifyFD, st2, exists2, err := walkPathToDirFD(s.dir, false)
	if err != nil {
		_ = syscall.Close(fd)
		return -1, false, nil, err
	}
	if !exists2 {
		_ = syscall.Close(fd)
		return -1, false, nil, fmt.Errorf("%w: registry directory disappeared during validation", ErrDirIdentityChanged)
	}
	_ = syscall.Close(verifyFD)

	if st2.Dev != st1.Dev || st2.Ino != st1.Ino {
		_ = syscall.Close(fd)
		return -1, false, nil, fmt.Errorf("%w: changed during validation", ErrDirIdentityChanged)
	}

	if s.pinnedDirID == nil {
		s.pinnedDirID = &dirIdentity{dev: st1.Dev, ino: st1.Ino}
	}
	return fd, true, func() { _ = syscall.Close(fd) }, nil
}

func (s *Store) ensureRegistryDirPlatform() (int, func(), error) {
	if s.pinnedDirID != nil {
		fd, exists, closeDir, err := s.openExistingRegistryDirPlatform()
		if err != nil {
			return -1, nil, err
		}
		if !exists {
			return -1, nil, fmt.Errorf("%w: pinned registry directory missing", ErrDirIdentityChanged)
		}
		return fd, closeDir, nil
	}

	fd, st1, _, err := walkPathToDirFD(s.dir, true)
	if err != nil {
		return -1, nil, err
	}
	if err := checkDirPermissions(st1, s.dir); err != nil {
		_ = syscall.Close(fd)
		return -1, nil, err
	}

	if s.hooks != nil && s.hooks.beforeDirVerify != nil {
		s.hooks.beforeDirVerify()
	}

	verifyFD, st2, exists2, err := walkPathToDirFD(s.dir, false)
	if err != nil {
		_ = syscall.Close(fd)
		return -1, nil, err
	}
	if !exists2 {
		_ = syscall.Close(fd)
		return -1, nil, fmt.Errorf("%w: registry directory disappeared during creation validation", ErrDirIdentityChanged)
	}
	_ = syscall.Close(verifyFD)

	if st2.Dev != st1.Dev || st2.Ino != st1.Ino {
		_ = syscall.Close(fd)
		return -1, nil, fmt.Errorf("%w: changed during creation validation", ErrDirIdentityChanged)
	}

	s.pinnedDirID = &dirIdentity{dev: st1.Dev, ino: st1.Ino}
	return fd, func() { _ = syscall.Close(fd) }, nil
}

// walkPathToDirFD traverses "/" -> absPath strictly with O_NOFOLLOW|O_DIRECTORY|O_CLOEXEC.
// If createMissing is false and a trailing path component does not exist, it verifies
// no symlink exists in any existing prefix and returns (-1, Stat_t{}, false, nil).
func walkPathToDirFD(absPath string, createMissing bool) (int, syscall.Stat_t, bool, error) {
	var empty syscall.Stat_t
	if !strings.HasPrefix(absPath, "/") {
		return -1, empty, false, fmt.Errorf("%w: path %q is not absolute", ErrInvalidBaseDir, absPath)
	}
	trimmed := strings.TrimPrefix(filepath.Clean(absPath), "/")
	if trimmed == "" {
		return -1, empty, false, fmt.Errorf("%w: filesystem root is not permitted", ErrInvalidBaseDir)
	}

	curFD, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, empty, false, fmt.Errorf("%w: open filesystem root: %v", ErrInvalidBaseDir, err)
	}

	parts := strings.Split(trimmed, "/")
	for i, part := range parts {
		if !isSafeEntryName(part) {
			_ = syscall.Close(curFD)
			return -1, empty, false, fmt.Errorf("%w: unsafe path component %q", ErrInvalidBaseDir, part)
		}

		nextFD, openErr := openDirNoFollow(curFD, part)
		if openErr != nil {
			if isSymlinkOpenError(curFD, part, openErr) {
				_ = syscall.Close(curFD)
				return -1, empty, false, fmt.Errorf("%w: path component %q is a symlink", ErrSymlinkEscape, part)
			}
			if errors.Is(openErr, syscall.ENOENT) {
				if !createMissing {
					// Check remaining components are not dangling symlinks? Wait: parent doesn't exist,
					// so trailing components cannot exist; verify curFD itself is valid dir and return !exists.
					_ = syscall.Close(curFD)
					return -1, empty, false, nil
				}
				if mkErr := mkdirAt(curFD, part, 0o700); mkErr != nil && !errors.Is(mkErr, syscall.EEXIST) {
					_ = syscall.Close(curFD)
					return -1, empty, false, fmt.Errorf("%w: create directory component %q: %v", ErrInvalidBaseDir, part, mkErr)
				}
				nextFD, openErr = openDirNoFollow(curFD, part)
				if openErr != nil {
					if isSymlinkOpenError(curFD, part, openErr) {
						_ = syscall.Close(curFD)
						return -1, empty, false, fmt.Errorf("%w: path component %q became a symlink", ErrSymlinkEscape, part)
					}
					_ = syscall.Close(curFD)
					return -1, empty, false, fmt.Errorf("%w: open created component %q: %v", ErrInvalidBaseDir, part, openErr)
				}
			} else {
				_ = syscall.Close(curFD)
				if i == len(parts)-1 && errors.Is(openErr, syscall.ENOTDIR) {
					return -1, empty, false, fmt.Errorf("%w: registry path %q is not a directory", ErrInvalidBaseDir, absPath)
				}
				return -1, empty, false, fmt.Errorf("%w: open path component %q: %v", ErrInvalidBaseDir, part, openErr)
			}
		}
		_ = syscall.Close(curFD)
		curFD = nextFD
	}

	var st syscall.Stat_t
	if err := syscall.Fstat(curFD, &st); err != nil {
		_ = syscall.Close(curFD)
		return -1, empty, false, fmt.Errorf("%w: stat registry directory: %v", ErrInvalidBaseDir, err)
	}
	return curFD, st, true, nil
}

func checkDirPermissions(st syscall.Stat_t, dirPath string) error {
	if (st.Mode & syscall.S_IFMT) != syscall.S_IFDIR {
		return fmt.Errorf("%w: %q is not a directory", ErrInvalidBaseDir, dirPath)
	}
	if st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%w: directory %q uid=%d does not match effective uid=%d", ErrInsecurePermissions, dirPath, st.Uid, os.Geteuid())
	}
	if (st.Mode & dirPermForbiddenMask) != 0 {
		return fmt.Errorf("%w: directory %q has permissive mode %#o (expected owner-only <= 0700)", ErrInsecurePermissions, dirPath, st.Mode&0o7777)
	}
	return nil
}

func checkRegularFilePermissions(st syscall.Stat_t, name string) error {
	modeType := st.Mode & syscall.S_IFMT
	if modeType == syscall.S_IFLNK {
		return fmt.Errorf("%w: %q is a symlink", ErrSymlinkEscape, name)
	}
	if modeType != syscall.S_IFREG {
		return fmt.Errorf("%w: %q is not a regular file (mode %#o)", ErrNotRegularFile, name, modeType)
	}
	if st.Nlink != 1 {
		return fmt.Errorf("%w: file %q has unexpected link count %d (expected 1)", ErrInsecurePermissions, name, st.Nlink)
	}
	if st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%w: file %q uid=%d does not match effective uid=%d", ErrInsecurePermissions, name, st.Uid, os.Geteuid())
	}
	if (st.Mode & filePermForbiddenMask) != 0 {
		return fmt.Errorf("%w: file %q has permissive mode %#o (expected owner-only <= 0600)", ErrInsecurePermissions, name, st.Mode&0o7777)
	}
	return nil
}

func (s *Store) loadLockedPlatform(dirFD int) (RegistryFile, bool, error) {
	if s.hooks != nil && s.hooks.beforeReadFile != nil {
		s.hooks.beforeReadFile(DefaultRegistryFilename)
	}

	data, exists, err := readRegularFileBoundedAt(dirFD, DefaultRegistryFilename, s.maxFileBytes)
	if err != nil {
		return RegistryFile{}, true, err
	}
	if !exists {
		return RegistryFile{}, false, nil
	}

	reg, err := validateRegistryBytes(data)
	if err != nil {
		return RegistryFile{}, true, err
	}
	return reg, true, nil
}

func readRegularFileBoundedAt(dirFD int, name string, maxBytes int64) ([]byte, bool, error) {
	st, err := fstatatNoFollow(dirFD, name)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, false, nil
		}
		return nil, true, fmt.Errorf("inspect %q: %w", name, err)
	}
	if err := checkRegularFilePermissions(st, name); err != nil {
		return nil, true, err
	}

	fd, err := syscall.Openat(dirFD, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, false, nil
		}
		if isSymlinkOpenError(dirFD, name, err) {
			return nil, true, fmt.Errorf("%w: %q is a symlink", ErrSymlinkEscape, name)
		}
		if errors.Is(err, syscall.ENXIO) {
			return nil, true, fmt.Errorf("%w: %q cannot be opened as a regular file", ErrNotRegularFile, name)
		}
		return nil, true, fmt.Errorf("open %q: %w", name, err)
	}

	var fdStat syscall.Stat_t
	if fErr := syscall.Fstat(fd, &fdStat); fErr != nil {
		_ = syscall.Close(fd)
		return nil, true, fmt.Errorf("fstat %q: %w", name, fErr)
	}
	if err := checkRegularFilePermissions(fdStat, name); err != nil {
		_ = syscall.Close(fd)
		return nil, true, err
	}
	if maxBytes > 0 && fdStat.Size > maxBytes {
		_ = syscall.Close(fd)
		return nil, true, fmt.Errorf("%w: %q size %d exceeds %d bytes", ErrRegistryTooLarge, name, fdStat.Size, maxBytes)
	}

	f := os.NewFile(uintptr(fd), name)
	defer f.Close()

	var r io.Reader = f
	if maxBytes > 0 {
		r = io.LimitReader(f, maxBytes+1)
	}
	data, readErr := io.ReadAll(r)
	if readErr != nil {
		return nil, true, fmt.Errorf("read %q: %w", name, readErr)
	}
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		return nil, true, fmt.Errorf("%w: %q exceeds %d bytes", ErrRegistryTooLarge, name, maxBytes)
	}
	return data, true, nil
}

func (s *Store) recoverPlatform(allowDelete bool) (RecoveryReport, error) {
	var report RecoveryReport

	dirFD, existsDir, closeDir, err := s.openExistingRegistryDirPlatform()
	if err != nil {
		return report, err
	}
	if !existsDir {
		return report, nil
	}
	defer closeDir()

	unlock, lockID, err := s.acquireFileLockChecked(dirFD)
	if err != nil {
		return report, fmt.Errorf("acquire registry lock: %w", err)
	}
	defer unlock()

	entries, err := readDirEntriesFD(dirFD, s.dir, s.maxDirEntries, s.hooks)
	if err != nil {
		return report, err
	}
	if err := verifyLockDuringScan(dirFD, lockID, entries); err != nil {
		return report, err
	}

	liveReg, liveExists, liveErr := s.loadLockedPlatform(dirFD)
	liveValid := liveExists && liveErr == nil

	var tempNames []string
	for _, entry := range entries {
		name := entry.Name()
		if isTempRegistryFileName(name) {
			tempNames = append(tempNames, name)
		}
	}
	sort.Strings(tempNames)

	unlinkedAny := false
	for _, tmpName := range tempNames {
		if s.hooks != nil && s.hooks.beforeReadFile != nil {
			s.hooks.beforeReadFile(tmpName)
		}
		finding, canDelete := inspectTempFileFD(dirFD, tmpName, s.maxFileBytes, liveReg, liveValid)
		if allowDelete && canDelete {
			if s.hooks != nil && s.hooks.beforeTempUnlink != nil {
				s.hooks.beforeTempUnlink(tmpName)
			}
			if lErr := verifyRegistryLockEntry(dirFD, lockID); lErr != nil {
				return RecoveryReport{}, lErr
			}
			if uErr := unlinkatFile(dirFD, tmpName); uErr != nil && !errors.Is(uErr, syscall.ENOENT) {
				return report, fmt.Errorf("remove superseded temp file %q: %w", tmpName, uErr)
			}
			unlinkedAny = true
			report.CleanedTempFiles = append(report.CleanedTempFiles, tmpName)
		} else {
			if canDelete {
				finding.Status = TempPreservedAmbiguous
				finding.Reason = "temp snapshot identically matches live registry.json (read-only inspection)"
			}
			report.PreservedTempFiles = append(report.PreservedTempFiles, tmpName)
		}
		report.TempFiles = append(report.TempFiles, finding)
	}

	if unlinkedAny {
		if sErr := syscall.Fsync(dirFD); sErr != nil {
			return report, fmt.Errorf("fsync registry directory after temp cleanup: %w", sErr)
		}
	}
	if lErr := verifyRegistryLockEntry(dirFD, lockID); lErr != nil {
		return RecoveryReport{}, lErr
	}

	if liveExists && liveErr != nil {
		return report, liveErr
	}
	return report, nil
}

func inspectTempFileFD(dirFD int, tmpName string, maxBytes int64, liveReg RegistryFile, liveValid bool) (TempFileFinding, bool) {
	data, exists, readErr := readRegularFileBoundedAt(dirFD, tmpName, maxBytes)
	return evaluateTempFileBytes(tmpName, data, exists, readErr, liveReg, liveValid)
}

func readDirEntriesFD(dirFD int, dirName string, maxEntries int, hooks *registryHooks) ([]os.DirEntry, error) {
	dupRaw, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(dirFD), uintptr(syscall.F_DUPFD_CLOEXEC), 0)
	if errno != 0 {
		return nil, errno
	}
	dupFD := int(dupRaw)

	if _, seekErr := syscall.Seek(dupFD, 0, io.SeekStart); seekErr != nil {
		_ = syscall.Close(dupFD)
		return nil, seekErr
	}

	if hooks != nil && hooks.whileReadingDir != nil {
		hooks.whileReadingDir()
	}

	f := os.NewFile(uintptr(dupFD), dirName)
	var all []os.DirEntry
	remaining := maxEntries
	for {
		batchLimit := dirReadBatchSize
		if maxEntries > 0 {
			avail := remaining + 1
			if avail < batchLimit {
				batchLimit = avail
			}
			if batchLimit < 1 {
				batchLimit = 1
			}
		}

		chunk, readErr := f.ReadDir(batchLimit)
		if len(chunk) > 0 {
			if maxEntries > 0 && len(chunk) > remaining {
				_ = f.Close()
				return nil, fmt.Errorf("%w: reading %q exceeded limit of %d entries", ErrTooManyEntries, dirName, maxEntries)
			}
			remaining -= len(chunk)
			all = append(all, chunk...)
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			_ = f.Close()
			return nil, readErr
		}
	}
	if closeErr := f.Close(); closeErr != nil {
		return nil, closeErr
	}
	return all, nil
}

func isSafeEntryName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsRune(name, '/') && !strings.ContainsRune(name, 0)
}

func openDirNoFollow(parentFD int, name string) (int, error) {
	return syscall.Openat(parentFD, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
}

func isSymlinkOpenError(parentFD int, name string, openErr error) bool {
	if errors.Is(openErr, syscall.ELOOP) {
		return true
	}
	if errors.Is(openErr, syscall.ENOTDIR) {
		st, statErr := fstatatNoFollow(parentFD, name)
		if statErr == nil && (st.Mode&syscall.S_IFMT) == syscall.S_IFLNK {
			return true
		}
	}
	return false
}

func fstatatNoFollow(dirFD int, name string) (syscall.Stat_t, error) {
	var st syscall.Stat_t
	namePtr, err := syscall.BytePtrFromString(name)
	if err != nil {
		return st, err
	}
	_, _, errno := syscall.Syscall6(
		syscall.SYS_NEWFSTATAT,
		uintptr(dirFD),
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(&st)),
		uintptr(atSymlinkNoFollow),
		0,
		0,
	)
	if errno != 0 {
		return st, errno
	}
	return st, nil
}

func mkdirAt(dirFD int, name string, mode uint32) error {
	namePtr, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall(
		syscall.SYS_MKDIRAT,
		uintptr(dirFD),
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(mode),
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func unlinkatFile(dirFD int, name string) error {
	namePtr, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall(
		syscall.SYS_UNLINKAT,
		uintptr(dirFD),
		uintptr(unsafe.Pointer(namePtr)),
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func renameatFile(oldDirFD int, oldName string, newDirFD int, newName string) error {
	oldPtr, err := syscall.BytePtrFromString(oldName)
	if err != nil {
		return err
	}
	newPtr, err := syscall.BytePtrFromString(newName)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall6(
		syscall.SYS_RENAMEAT,
		uintptr(oldDirFD),
		uintptr(unsafe.Pointer(oldPtr)),
		uintptr(newDirFD),
		uintptr(unsafe.Pointer(newPtr)),
		0,
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func platformSupported() error {
	return nil
}
