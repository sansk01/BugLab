# BugLab Firecracker/Jailer Phase 1 Host Inventory

Date: 2026-11-25

## Scope

This report records the read-only Phase 1 host inventory for the current
Windows 11 host and Ubuntu distribution under WSL2. It does not install,
download, execute, or configure Firecracker or Jailer. It does not create or
modify cgroups, permissions, WSL settings, namespaces, directories, or
security policy.

The status values in this report are evidence classifications:

- **PASS**: the inspected capability or value was observed.
- **FAIL**: the read-only evidence shows that a required precondition or
  candidate mechanism is absent or currently ineffective.
- **PARTIAL**: only part of the capability was observed.
- **UNKNOWN**: the evidence is insufficient to determine support or behavior.

No missing capability is assumed to be supported.

## 1. Windows and WSL environment

### Windows build

Read-only commands:

```powershell
cmd.exe /d /c ver
Get-ComputerInfo | Select-Object WindowsProductName,WindowsEditionId,OsVersion,OsBuildNumber,OsArchitecture
```

Observed result:

- `cmd.exe /d /c ver` returned
  `Microsoft Windows [Version 10.0.26300.9974]`.
- `Get-ComputerInfo` reported:
  - `OsVersion: 10.0.26300`
  - `OsBuildNumber: 26300`
  - `OsArchitecture: 64-bit`
  - `WindowsProductName: Windows 10 Home Single Language`
  - `WindowsEditionId: CoreSingleLanguage`

Status: **PASS**

Meaning: A concrete Windows build was identified, but the Windows product
name output is inconsistent with the numeric build and edition naming. It is
not treated as evidence of WSL or Firecracker compatibility.

### WSL version

Read-only commands:

```powershell
wsl.exe --status
wsl.exe --version
wsl.exe -l -v
```

Observed result:

- WSL status reported the default distribution as Ubuntu and default version
  2.
- WSL version:
  - WSL `2.6.3.0`
  - WSL kernel package `6.6.87.2-1`
  - WSLg `1.0.71`
  - MSRDC `1.2.6353`
  - Direct3D `1.6.611.1-81528511`
  - DXCore `10.0.26100.1-240331-1435.ge-release`
  - Windows version `10.0.26300.9974`
- Ubuntu was listed as running under WSL2.
- Docker Desktop was also listed as stopped under WSL2.

Status: **PASS**

Meaning: WSL2 is active and its version is recorded. The exact pinned
Firecracker/Jailer release has not yet been checked against this WSL or kernel
combination.

## 2. Ubuntu and kernel information

Read-only commands:

```text
wsl.exe -d Ubuntu -- cat /etc/os-release
wsl.exe -d Ubuntu -- uname -m
wsl.exe -d Ubuntu -- uname -r
wsl.exe -d Ubuntu -- uname -v
```

Observed result:

- Distribution: Ubuntu 24.04.4 LTS (Noble Numbat)
- Architecture: `x86_64`
- Kernel release: `6.6.87.2-microsoft-standard-WSL2`
- Kernel build string:
  `#1 SMP PREEMPT_DYNAMIC Thu Jun 5 18:30:46 UTC 2025`

Status: **PASS**

Meaning: The POC can use an architecture-matched x86_64 kernel and artifacts.
Compatibility with the Microsoft kernel build remains UNKNOWN until the exact
Firecracker/Jailer release is pinned and its release metadata is reviewed.

## 3. CPU architecture and virtualization evidence

Read-only commands:

```text
wsl.exe -d Ubuntu -- lscpu
wsl.exe -d Ubuntu -- grep -m1 -E "vmx|svm" /proc/cpuinfo
```

Observed result:

- Architecture: `x86_64`
- CPU vendor: GenuineIntel
- Model: 13th Gen Intel(R) Core(TM) i7-1355U
- 12 CPUs visible, 6 cores, 2 threads per core
- Hypervisor vendor: Microsoft
- Virtualization type: full
- `lscpu` reported virtualization: `VT-x`
- `/proc/cpuinfo` exposed Intel `vmx`-related CPU flags

Status: **PASS**

Meaning: VT-x is visible inside the WSL2 environment and nested virtualization
appears exposed. This establishes CPU/hypervisor evidence only; it does not
prove that `/dev/kvm` operations or Firecracker can launch successfully.

## 4. KVM device permissions and access

Read-only commands:

```text
wsl.exe -d Ubuntu -- ls -l /dev/kvm
wsl.exe -d Ubuntu -- sh -c 'test -e /dev/kvm && echo exists=yes || echo exists=no'
wsl.exe -d Ubuntu -- sh -c 'test -r /dev/kvm && echo readable=yes || echo readable=no'
wsl.exe -d Ubuntu -- sh -c 'test -w /dev/kvm && echo writable=yes || echo writable=no'
```

Observed result:

- `/dev/kvm` exists.
- Device entry: `crw-rw---- 1 root kvm 10, 232`
- The current process reported readable and writable access.

Status: **PASS**

Meaning: Positive `/dev/kvm` access evidence is available for the current
launch identity. No KVM ioctl test or VM launch was performed. Jailer, `/dev/kvm`
use after privilege drop, and the dedicated runtime identity remain UNVERIFIED.

## 5. cgroup v2 mount, controllers and resource-limit evidence

Read-only commands:

```text
wsl.exe -d Ubuntu -- findmnt -t cgroup2 -o TARGET,FSTYPE,OPTIONS
wsl.exe -d Ubuntu -- cat /sys/fs/cgroup/cgroup.controllers
wsl.exe -d Ubuntu -- cat /sys/fs/cgroup/cgroup.subtree_control
wsl.exe -d Ubuntu -- ls -l /sys/fs/cgroup
wsl.exe -d Ubuntu -- cat /proc/self/cgroup
wsl.exe -d Ubuntu -- ls -l /sys/fs/cgroup/init.scope
wsl.exe -d Ubuntu -- ls -l /sys/fs/cgroup/user.slice
wsl.exe -d Ubuntu -- ls -l /sys/fs/cgroup/user.slice/user-1000.slice
wsl.exe -d Ubuntu -- cat /sys/fs/cgroup/init.scope/cpu.max
wsl.exe -d Ubuntu -- cat /sys/fs/cgroup/init.scope/memory.max
wsl.exe -d Ubuntu -- cat /sys/fs/cgroup/init.scope/memory.swap.max
wsl.exe -d Ubuntu -- cat /sys/fs/cgroup/init.scope/pids.max
```

Observed result:

- cgroup mount:
  `/sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime,nsdelegate`
- Available controllers:
  `cpuset cpu io memory hugetlb pids rdma`
- Current root `cgroup.subtree_control`:
  `cpu memory pids`
- The current process is in `0::/init.scope`.
- Resource-limit files exist under observed child cgroups:
  - `/sys/fs/cgroup/init.scope/cpu.max`: `max 100000`
  - `/sys/fs/cgroup/init.scope/memory.max`: `max`
  - `/sys/fs/cgroup/init.scope/memory.swap.max`: `max`
  - `/sys/fs/cgroup/init.scope/pids.max`: `9303`
- The `init.scope` and `user.slice` hierarchies expose CPU, memory, swap, and
  PID control files.

Status: **PASS** for cgroup v2, controller, and limit-file availability;
**UNKNOWN** for POC enforcement.

Meaning: cgroup v2 and the required controller families are visible. A
dedicated POC parent and per-VM child cgroup do not exist yet, and Jailer has
not been used to create or apply limits. Mount and delegation observations do
not prove write access or effective enforcement.

## 6. Host vsock and vhost-vsock findings

Read-only commands:

```text
wsl.exe -d Ubuntu -- zgrep CONFIG_VHOST_VSOCK /proc/config.gz
wsl.exe -d Ubuntu -- zgrep CONFIG_VSOCK /proc/config.gz
wsl.exe -d Ubuntu -- ls -l /sys/module/vsock
wsl.exe -d Ubuntu -- ls -l /sys/module/vhost_vsock
wsl.exe -d Ubuntu -- ls -l /dev/vsock
wsl.exe -d Ubuntu -- modinfo vsock
```

Observed result:

- Kernel config contains `CONFIG_VHOST_VSOCK=m`.
- Kernel config contains `CONFIG_VSOCKETS=y`.
- Kernel config also lists `CONFIG_VSOCKETS_DIAG=m`,
  `CONFIG_VSOCKETS_LOOPBACK=m`, and `CONFIG_VSOCKMON=m`.
- `/sys/module/vsock` exists and `modinfo vsock` identified the built/builtin
  `vsock` module.
- `/dev/vsock` exists as `crw-rw-rw- 1 root root 10,124`.
- `/sys/module/vhost_vsock` was absent from `/sys/module`.
- `/sys/bus/vsock/devices` and `/sys/class/vsock` were absent.

Status: **PARTIAL**

Meaning: Generic host kernel vsock support and `/dev/vsock` are positively
observed. `CONFIG_VHOST_VSOCK=m` provides kernel configuration evidence, but
the visible absence of `/sys/module/vhost_vsock` means host vhost-vsock loading
and operation remain unverified. No host-initiated vsock handshake was
performed.

## 7. Guest virtio-vsock status

Read-only commands:

```text
wsl.exe -d Ubuntu -- zgrep CONFIG_VIRTIO_VSOCKETS /proc/config.gz
wsl.exe -d Ubuntu -- zgrep CONFIG_VIRTIO_VSOCKETS_COMMON /proc/config.gz
wsl.exe -d Ubuntu -- ls -l /sys/module/vmw_vsock_virtio_transport
```

Observed result:

- Kernel config contains `CONFIG_VIRTIO_VSOCKETS=m`.
- Kernel config contains `CONFIG_VIRTIO_VSOCKETS_COMMON=m`.
- `/sys/module/vmw_vsock_virtio_transport` was absent.

Status: **UNKNOWN** for guest support

Meaning: The host WSL kernel config indicates module-capable virtio-vsock
support. A guest kernel has not been obtained or configured. Guest
virtio-vsock support, guest CID behavior, listening-port behavior, and
host-guest communication remain unverified.

## 8. Disk and filesystem information

Read-only commands:

```text
wsl.exe -d Ubuntu -- df -hT
wsl.exe -d Ubuntu -- df -ih
wsl.exe -d Ubuntu -- findmnt -T / -o TARGET,SOURCE,FSTYPE,OPTIONS
wsl.exe -d Ubuntu -- findmnt -T /mnt/c -o TARGET,SOURCE,FSTYPE,OPTIONS
wsl.exe -d Ubuntu -- lsblk -f
```

Observed result:

- Primary root filesystem:
  - Source: `/dev/sdd`
  - Filesystem: ext4
  - Size: 1007G
  - Used: 2.3G
  - Available: 954G
  - Mount: `/`
  - Mount options:
    `rw,relatime,discard,errors=remount-ro,data=ordered`
- `/mnt/c`:
  - Filesystem: 9p
  - Source: `C:\`
  - Size: 476G
  - Used: 287G
  - Available: 190G
  - Mount options include
    `rw,noatime,aname=drvfs;path=C:\;uid=1000;gid=1000`
- `lsblk` showed `/dev/sdd` as ext4 and a separate swap device `/dev/sdc`.
- Inode inventory reported 64M inodes on the root ext4 filesystem, with 49K
  used and 64M free.

Status: **PASS** for disk and filesystem visibility

Meaning: Apparent storage is available on the WSL ext4 root. `/mnt/c` is 9p
and is not a candidate for a private root-owned jail base. The measured free
space does not establish bounded per-run storage enforcement.

## 9. Storage quota findings

Read-only commands:

```text
wsl.exe -d Ubuntu -- findmnt -t ext4 -o SOURCE,TARGET,FSTYPE,OPTIONS
wsl.exe -d Ubuntu -- which quota
wsl.exe -d Ubuntu -- which xfs_quota
```

Observed result:

- The root ext4 mount showed no quota-related mount options.
- `quota` was not found.
- `xfs_quota` was not found.

Status: **FAIL** / **UNKNOWN**

Meaning: No verified per-project or per-directory aggregate storage quota
mechanism was found. The plan's proposed 256 MiB run quota and bounded log,
serial, and core artifacts cannot be claimed to be enforceable until a
mechanism is selected and verified in a later approved phase.

## 10. Namespace, privilege and security-policy findings

Read-only commands:

```text
wsl.exe -d Ubuntu -- cat /proc/self/status
wsl.exe -d Ubuntu -- ls -l /proc/self/ns
wsl.exe -d Ubuntu -- cat /proc/self/mountinfo
wsl.exe -d Ubuntu -- cat /proc/1/status
wsl.exe -d Ubuntu -- cat /proc/self/attr/current
wsl.exe -d Ubuntu -- ls -ld /sys/fs/selinux
wsl.exe -d Ubuntu -- cat /proc/sys/kernel/unprivileged_userns_clone
wsl.exe -d Ubuntu -- cat /proc/sys/kernel/apparmor_restrict_unprivileged_unconfined
wsl.exe -d Ubuntu -- cat /proc/sys/kernel/yama/ptrace_scope
wsl.exe -d Ubuntu -- cat /proc/sys/fs/protected_hardlinks
wsl.exe -d Ubuntu -- cat /proc/sys/fs/protected_symlinks
```

Observed result:

- Current user: UID/GID `1000`
- Relevant groups: `adm`, `cdrom`, `dip`, `plugdev`, `users`, `kvm`, `docker`,
  and primary group `sansk`
- Current process effective capability mask:
  `0000000000000000`
- `NoNewPrivs: 0`
- Namespace links were visible for cgroup, IPC, mount, network, PID, time, user,
  and UTS namespaces.
- PID 1 was `systemd`, running as UID/GID 0.
- `/proc/self/attr/current` read `kernel`.
- `/sys/fs/selinux` existed.
- `/proc/sys/kernel/unprivileged_userns_clone` was absent.
- `/proc/sys/kernel/apparmor_restrict_unprivileged_unconfined` was absent.
- Ptrace scope: `1`
- Protected hardlinks: `1`
- Protected symlinks: `1`
- The mount namespace showed `/`, `/sys`, `/proc`, `/dev`, `/run`,
  `/sys/fs/cgroup`, `/mnt/c`, and `/mnt/wslg`.

Status:

- **PASS** for current identity and namespace metadata.
- **UNKNOWN** for privileged Jailer namespace, chroot, and privilege-drop
  behavior.
- **UNKNOWN** for AppArmor/SELinux policy impact.

Meaning: The current shell is unprivileged and no privilege probe or namespace
creation was performed. UID/GID membership does not prove Jailer can enter a
mount namespace, pivot/chroot, apply cgroups, or drop privileges. Ptrace and
file-protection restrictions are visible, but are not enough to characterize
the complete host security policy.

## 11. Core dump configuration

Read-only commands:

```text
wsl.exe -d Ubuntu -- cat /proc/sys/kernel/core_pattern
wsl.exe -d Ubuntu -- cat /proc/self/status
```

Observed result:

- Current process `CoreDumping: 0`.
- Kernel core pattern:
  `|/wsl-capture-crash %t %E %p %s`

Status: **FAIL** for POC default, **UNKNOWN** for enforceable cleanup

Meaning: Core dumps are not yet disabled or directed into a bounded POC
artifact directory. The existing WSL crash-capture pipeline may handle crash
artifacts outside the proposed per-run quota. Phase 1 makes no claim that core
dumps can be reliably prevented or contained.

## 12. Proposed jail-base location

Read-only commands:

```text
wsl.exe -d Ubuntu -- ls -ld /opt /var /var/lib /srv /home/sansk
wsl.exe -d Ubuntu -- ls -ld /opt/buglab /var/lib/buglab /var/lib/buglab/firecracker-poc /srv/buglab
```

Observed result:

- `/opt`: `root:root 0755`
- `/var`: `root:root 0755`
- `/var/lib`: `root:root 0755`
- `/srv`: `root:root 0755`
- `/home/sansk`: `sansk:sansk 0750`
- Candidate `/var/lib/buglab/firecracker-poc` was absent.
- Candidate `/opt/buglab`, `/srv/buglab`, and `/var/lib/buglab` were absent.

The proposed location, without creating it, is:

```text
/var/lib/buglab/firecracker-poc
```

Status: **PASS** for candidate inspection, **UNKNOWN** for ownership and
enforcement

Meaning: The location is outside the developer home directory and is a
possible private jail base. It was not created. Final ownership, dedicated
UID/GID, directory modes, Jailer layout, quota placement, and privileged setup
remain decisions.

## 13. Confirmed capabilities

- Windows build `10.0.26300.9974` was identified.
- WSL `2.6.3.0` and WSL2 Ubuntu were observed.
- Ubuntu 24.04.4 LTS x86_64 is active.
- Kernel `6.6.87.2-microsoft-standard-WSL2` was observed.
- VT-x and a Microsoft full hypervisor environment are visible.
- `/dev/kvm` exists with `root:kvm`, mode `crw-rw----`, and appears
  readable/writable by the current UID.
- cgroup v2 is mounted with namespace delegation.
- CPU, memory, hugetlb, PIDs, cpuset, io, and rdma controllers are visible.
- Root `cgroup.subtree_control` exposes `cpu`, `memory`, and `pids`.
- CPU, memory, swap, and PID limit files exist in the observed cgroups.
- Generic kernel vsock support, `/dev/vsock`, and kernel virtio-vsock
  configuration evidence are present.
- The primary root filesystem is ext4 with substantial apparent free space.
- The current shell is unprivileged and has no effective capability mask.
- Namespace identities and basic mount namespace metadata are visible.
- A possible jail base outside `/home` can be proposed without creating it.

## 14. Unsupported and unverified capabilities

- Jailer compatibility with the observed Microsoft WSL2 kernel.
- Privileged Jailer chroot, mount namespace, socket, and privilege-drop behavior.
- Creation of a dedicated cgroup parent and per-VM cgroup child.
- Effective Jailer application and read-back of CPU, memory, swap, and PID limits.
- Actual vhost-vsock module loading and use.
- Guest virtio-vsock support.
- Host-initiated versus guest-responder communication.
- Jailer jail and socket path mapping.
- Dedicated UID/GID and final socket/directory permissions.
- Per-run aggregate storage quota enforcement.
- Jailer/jail base support on the selected root filesystem.
- AppArmor or SELinux restrictions affecting Jailer.
- Core-dump containment and cleanup.
- Independent lifecycle manager and watchdog behavior.

## 15. WSL2 limitations

- WSL2 remains a feasibility candidate, not a verified Firecracker/Jailer host.
- Privileged Jailer setup was not attempted.
- The absence of `/sys/module/vhost_vsock` cannot be assumed to prove that
  vhost-vsock is unsupported, but it remains unverified.
- The generic `/dev/vsock` device does not prove that host-initiated vsock or
  guest virtio-vsock will work.
- WSL2 cgroup mount/delegation evidence does not prove Jailer can write limits.
- The `nsdelegate` mount and writable user-cgroup capability have not been
  used or tested for Jailer.
- No verified project-quota mechanism was found.
- Core dumps use `|/wsl-capture-crash`, rather than a bounded POC-owned artifact
  path.
- `/mnt/c` is a 9p Windows mount and is unsuitable as an assumed jail location.
- Jailer and VM behavior have not been demonstrated in this environment.

## 16. Remaining decisions before installation

Before downloading or installing Firecracker or Jailer:

1. Pin a stable Firecracker/Jailer release and determine its supported host
   kernel range.
2. Confirm release compatibility with
   `6.6.87.2-microsoft-standard-WSL2`.
3. Decide whether WSL2 or native Linux/KVM will be the POC feasibility host.
4. Define the narrowly scoped privileged launcher and explicit privilege model.
5. Choose `/var/lib/buglab/firecracker-poc` or a separately approved jail base.
6. Define dedicated UID/GID, ownership, directory modes, and socket modes.
7. Select a dedicated cgroup parent and verify controller delegation.
8. Decide whether `memory.swap.max=0` is required or whether swap limiting is
   unsupported.
9. Select and verify an aggregate storage quota mechanism.
10. Resolve host vhost-vsock loading and guest virtio-vsock support.
11. Confirm Jailer jail layout and jailed versus host-visible socket paths.
12. Choose serial-console capture and output-capping behavior.
13. Choose lifecycle-manager/watchdog implementation and persistent run-registry
    format.
14. Decide and verify core-dump disablement or containment.
