# Firecracker + Jailer Feasibility POC Plan

## 1. Purpose and scope

This plan defines a controlled feasibility test for running one minimal Linux
microVM through Firecracker and Jailer. It is an infrastructure POC, not a code
runner implementation.

The POC must demonstrate that:

1. Firecracker starts under Jailer with the expected isolation configuration.
2. A minimal guest kernel and root filesystem boot.
3. The guest emits a unique boot-success marker that the host can observe.
4. The host and guest exchange a fixed, non-executable health message through
   virtio-vsock, with no virtual network device.
5. The guest and Firecracker process stop, and per-VM resources are removed,
   after normal shutdown, cancellation/timeout, and lifecycle-manager failure
   scenarios exercised with an independent watchdog.

**Out of scope:** JavaScript, user-submitted code, challenge inputs, backend
integration, runner HTTP endpoints, multiple concurrent VMs, networking,
production hardening, and any claim that a boot-only POC proves the sandbox
secure.

The existing backend already queues submissions and calls an external runner;
this POC does not change that flow. See the [runner contract](./code-runner-contract.md).

## 2. Preconditions and stop/go gates

Perform the read-only host inventory before installing or downloading
Firecracker, Jailer, a guest kernel, or a root filesystem. Treat privileged
Jailer setup as a separate gate: it requires explicit operator approval and
must be tested only after artifact verification and review of the pinned
release's exact behavior. Do not try to make a failed environment pass by
disabling host security controls or relaxing shared-host policy.

### Host and KVM requirements

- Linux host, x86_64 for the current POC; use an architecture-matched release
  and guest kernel if the target is later changed to aarch64.
- A host kernel supported by the exact pinned Firecracker release.
- Hardware virtualization enabled and available to the Linux host:
  - Intel VT-x or AMD-V in firmware/hypervisor.
  - KVM kernel support loaded (`kvm` plus `kvm_intel` or `kvm_amd` as
    applicable).
  - `/dev/kvm` exists and the account that launches the controlled POC can
    open it read/write.
- cgroup v2 mounted, with CPU, memory, pids, and (where available) swap
  controllers exposed at a dedicated parent hierarchy. Read-only inspection
  can establish availability, not that Jailer can configure the limits.
- Required kernel facilities for Jailer must work in the chosen launch
  context, including chroot setup, privilege drop, namespaces, and seccomp.
  Their operation remains unverified until the separately approved privileged
  Jailer gate. A failed unprivileged `unshare` is not proof that privileged
  Jailer setup will fail.
- For the primary communication test, host kernel vhost-vsock support and
  guest virtio-vsock support are required. If unavailable, record that
  communication as blocked; do not silently substitute guest networking.
- No active host policy or resource contention that would make the results
  unreliable. Record host kernel, distribution, WSL version if applicable,
  CPU, memory, cgroup mount/delegation, and KVM device ownership/mode.

**Read-only inventory stop condition:** If `/dev/kvm` is absent, the host
kernel is unsupported, required cgroup controllers are unavailable, vsock is
unavailable, or the approved privilege model is not defined, stop before
artifact installation and record the gap. A passing inventory does not prove
Jailer can create the jail or apply cgroups. The approved privileged gate must
pass before the guest is booted. Do not run Firecracker directly as a
workaround for a Jailer failure.

### Artifacts

- Pin one stable Firecracker release version before the run.
- Obtain the Firecracker and Jailer binaries from the same official release.
  Confirm they are the matching architecture and supported build (the Jailer
  documentation requires a compatible Firecracker binary; use the release's
  recommended statically linked build).
- Verify release checksums against the official release metadata before
  installation; retain the version, source URL, checksum, and verification
  output. Do not use an unpinned `latest` download.
- Obtain a guest kernel compatible with the host's supported Firecracker
  device model. Record source, version, architecture, and checksum.
- Build or obtain a minimal root filesystem from a trusted source. It should
  contain only the kernel-required init, a fixed marker/health responder, and
  necessary device support. Record its build inputs and checksum.
- Do not put credentials, SSH keys, API tokens, application data, or
  user-submitted source in either guest artifact.

### Cgroups and resource bounds

Use cgroup v2. Pin the Firecracker release before selecting the Jailer
arguments; re-check the exact flag syntax and cgroup behavior against that
release's official Jailer documentation. For releases supporting the current
Jailer interface, use `--cgroup-version 2`, a dedicated relative
`--parent-cgroup` path, and one `--cgroup <file>=<value>` argument for each
limit. With cgroup v2, specifying `--cgroup` values causes Jailer to create a
per-VM child named for the VM ID beneath the parent and write the requested
values before it execs Firecracker. Do not rely on `--cgroup-version 2` alone:
if no `--cgroup` values are given, current Jailer behavior does not create a
child cgroup.

The approved parent hierarchy must exist and be dedicated to this POC. Its
`cgroup.subtree_control` must enable the controllers that will be applied to
the child (`cpu`, `memory`, and `pids`; `memory` also provides
`memory.swap.max` on kernels that expose it). Observe the cgroup v2
no-internal-process constraint when enabling domain controllers: configure
controllers at an appropriate parent with no processes in it, and do not move
unrelated processes. Delegation and `Delegate=yes` are not proof that the
requested controllers are enabled or that Jailer can write the child limits.

For the initial ceilings below, the Jailer argument values are:

```text
--cgroup-version 2
--parent-cgroup buglab-poc
--cgroup memory.max=536870912
--cgroup memory.swap.max=0
--cgroup 'cpu.max=100000 100000'
--cgroup pids.max=64
```

These are argument examples, not a command to run. Confirm that the pinned
Jailer release accepts each cgroup v2 file, the parent path is relative to the
unified hierarchy as expected, and the host kernel exposes `memory.swap.max`.
If swap limiting is unsupported, document the host behavior and do not claim a
swap bound. `--resource-limit no-file=1024` separately bounds the process file
descriptor limit; it does not replace cgroup limits. The pinned release's
`--resource-limit fsize=<bytes>` can cap individual files created by
Firecracker, but it does not enforce an aggregate runtime-directory quota.

Before any VM boot, verify the resulting per-VM cgroup path and process
membership, and read back effective `memory.max`, `memory.swap.max` (where
available), `cpu.max`, and `pids.max`. Check that the values match the approved
configuration and that the Firecracker PID is already in that cgroup. If any
file is missing, differs, or cannot be verified before guest execution, fail
the gate and do not boot.

Initial POC ceilings (adjust only before a run and record why):

| Resource | Initial bound | Verification |
|---|---:|---|
| Guest vCPUs | 1 | Firecracker VM configuration |
| Guest memory | 256 MiB | Firecracker VM configuration |
| Firecracker host cgroup memory | 512 MiB | `memory.max` and observed cgroup membership |
| Firecracker host CPU | 1 CPU equivalent | `cpu.max`, e.g. `100000 100000` |
| Firecracker host processes/threads | 64 | `pids.max` |
| Firecracker file descriptors | 1,024 | Jailer `no-file` resource limit and `/proc` |
| Guest root disk | 128 MiB fixed-size image, attached read-only | Image capacity and effective Firecracker drive configuration |
| Guest writable scratch | None for the boot test; if required, a small fixed-size tmpfs | Guest mount table and configured size |
| Per-run staged artifacts and runtime directory | 256 MiB aggregate quota | Dedicated filesystem/project quota and directory usage |
| Firecracker/Jailer diagnostic logs | 1 MiB per stream; 2 MiB total per run | Bounded rotating/capped log sink |
| Guest serial capture | 64 KiB per run | Capped supervisor output capture |
| Core/crash dumps | Disabled; zero bytes retained | Service/launcher core limit and host coredump policy |

These are conservative test starting points, not production sizing
recommendations. Ensure the cgroup memory limit leaves enough headroom for
Firecracker overhead as well as guest memory. Do not add a writable host
directory or dynamically growing host-backed disk to the guest. The
per-run aggregate quota must include staged copies of the Firecracker binary,
kernel, root image, configuration, sockets, logs, and crash artifacts; if the
filesystem cannot enforce or reliably measure this limit, stop before launch.

### Jailer layout, permissions, and ownership

Use a dedicated, empty base directory, not a developer home directory or a
directory containing unrelated data. Jailer typically creates a VM-specific
chroot beneath the base directory; confirm the exact layout for the pinned
release before preparing it.

The intended ownership model is:

- A tightly controlled privileged launcher performs only Jailer setup and
  cgroup placement. Do not expose a general-purpose privileged HTTP service or
  grant the runner unrestricted `sudo`.
- Firecracker runs under a dedicated, non-login, unprivileged UID/GID, not as
  root after setup.
- The jail base and parent directories are owned by the administrative
  account/root and are not writable by the guest or untrusted users.
- Stage only the exact Firecracker executable, guest kernel, read-only guest
  root image, and minimum required runtime files inside the jail. Avoid broad
  host filesystem access.
- The jail root, API socket parent, and per-VM runtime directory are private
  (target mode `0700`); the Firecracker API Unix socket is accessible only to
  the dedicated Firecracker UID and the controlled test operator.
- A separate lifecycle manager owns each VM's record (VM ID, exact PID/cgroup,
  runtime paths, start time, and state) from launch through cleanup. A bounded
  supervisor owns normal timeout and cancellation handling; an independent
  watchdog/service manager monitors that supervisor and the dedicated cgroup
  so the supervisor is not responsible for cleaning up after its own death.
- Record owner, group, mode, symlink targets, and file hashes before launch.
  Do not follow attacker-controlled symlinks during staging or cleanup.

### Networking and vsock

- Configure **no Firecracker network interface** and do not create a TAP
  device, bridge, NAT, port forward, or guest network namespace for the guest.
- Use virtio-vsock only for the fixed health protocol described in Phase 6.
  The guest responder must not interpret messages as commands or accept
  arbitrary file/content transfer.
- Configure a unique guest CID (for example, `3`) and one guest listening
  port (for example, `5000`) per run. Firecracker exposes host-initiated
  vsock through a host Unix socket (`uds_path`); the host connects to that
  socket and sends `CONNECT 5000\n`, then reads `OK <host-port>\n` before
  sending the application-level PING. Keep this socket inside the private
  runtime directory, at the exact path visible inside the Jailer chroot, and
  permit only the Firecracker UID and test operator to access it. Verify the
  pinned Jailer/Firecracker path-mapping behavior; do not make the socket
  world-accessible to work around chroot path issues.
- Do not pass guest-vsock traffic to a general host service. Do not configure
  a guest IP address.

## 3. Test sequence

Every phase is a separate recorded run. Save command lines with secrets
redacted, tool versions, timestamps, exit status, relevant logs, and checksums.
Use a unique VM ID per run. Do not collect or store secret values.

### Phase 1: Environment readiness

**Objective:** Complete a read-only inventory of host capabilities and decide
whether it is reasonable to prepare a controlled POC. This phase does not
perform privileged Jailer operations or prove they will succeed.

**Prerequisites:** Approved Linux environment and permission to inspect host
capabilities. No Firecracker artifacts installed. No privilege elevation,
permission changes, controller changes, namespace creation, or cgroup writes
in this phase.

**Actions:**

1. Record OS/distribution, architecture, kernel version, CPU virtualization
   flags, available memory, and whether the host is WSL2 or native Linux.
2. Read KVM module state and `/dev/kvm` existence, ownership/mode, and
   permissions for the planned launch identity. Do not change permissions.
3. Read cgroup v2 mount information, available controllers, delegation
   hierarchy, and current `cgroup.subtree_control`. Do not create cgroups,
   write controller values, or assume writable user cgroups are sufficient.
4. Record host security policy and whether Jailer namespace/chroot operations
   are known to be allowed. Do not run `unshare`, Jailer, or a privileged
   capability probe in this phase.
5. Inspect host and guest vsock prerequisites from kernel configuration/module
   metadata. Record any unknown capability as unknown, not as a pass.
6. Select a proposed private jail base, artifact source policy, resource
   quota mechanism, lifecycle manager, and cleanup owner; inspect their
   existing ownership/modes without creating or changing them.

**Expected result:** A read-only inventory records available and unknown
capabilities and identifies a proposed safe POC host and privilege model. It
does not claim that privileged Jailer setup, cgroup writes, or VM boot works.

**Failure conditions:** Missing KVM access, unsupported host kernel, absent
required controllers/vsock, unsafe proposed ownership, no bounded storage
quota mechanism, no independent lifecycle owner, or a requirement to disable
host security controls. Unknown privileged capability is a hold for a later
approved gate, not permission to bypass Jailer.

**Evidence to collect:** Host/kernel details; `/dev/kvm` metadata and access
metadata; relevant kernel config/module evidence; cgroup mount/controllers and
delegation path; known security policy; vsock support; proposed directory
ownership/modes; storage quota and lifecycle-manager design. Clearly label
read-only observations versus unverified capabilities.

**Cleanup:** None; this phase is read-only. Stop before artifact acquisition if
a required precondition is absent or the privilege/cleanup/storage model is
not approved.

### Phase 2: Firecracker/Jailer artifact verification

**Objective:** Install only verified, compatible Firecracker and Jailer
artifacts.

**Prerequisites:** Phase 1 passes; release/version selected; official artifact
source and checksum metadata available.

**Actions:**

1. Download the pinned release over HTTPS from the official Firecracker
   release source.
2. Verify checksums against official release metadata before extraction or
   execution. Record the verifier output and artifact hashes.
3. Confirm architecture, binary identity, release version, and Firecracker /
   Jailer version pairing. Reject debug/experimental builds for the POC.
4. Install copies in a root-owned, non-writable-to-the-runtime-user directory.
5. Pin the exact Firecracker/Jailer release, build type, source URLs, kernel
   and rootfs versions, and all checksums in a run manifest. Do not use
   unpinned CI artifacts or `latest`.
6. Inspect that release's `--help`, Jailer source/release documentation, API
   schema, and security notes to confirm the exact cgroup-v2 arguments,
   resource-limit flags, jail path mapping, config-file path behavior,
   foreground process behavior, and supported VM fields. Do not infer the
   semantics from a different release.

**Expected result:** Both binaries are verified and version-matched; the
runtime identity cannot replace or modify them; the run manifest and
release-specific configuration draft are reproducible and reviewed before
privileged operations.

**Failure conditions:** Checksum mismatch, untrusted source, unsupported
architecture/build, mismatched versions, missing Jailer, or unexpected CLI
behavior.

**Evidence to collect:** Release URL/version; official checksum file; local
hashes; binary version/help output; ownership/mode; pinned release docs.

**Cleanup:** On any verification failure, remove only the downloaded
unverified files from the dedicated staging directory. Do not execute them.
Apply the approved artifact retention period in the run manifest; do not retain
unverified binaries.

### Phase 3: Minimal guest kernel and root filesystem preparation

**Objective:** Prepare a minimal, reproducible guest capable of booting,
printing a marker, and running the fixed vsock health responder.

**Prerequisites:** Phase 2 passes; trusted kernel/rootfs source selected; no
secrets or user code included.

**Actions:**

1. Obtain or reproducibly build a guest kernel and verify its architecture and
   checksum. Confirm it includes the required virtio block, serial console,
   ext4, init, and virtio-vsock support. Record the exact source, version,
   configuration, toolchain, and build inputs.
2. Build or obtain a minimal root filesystem with a fixed `/sbin/init` as PID
   1, required device nodes, and only the reviewed init and vsock responder.
   Record the source revision, build recipe, tools, inputs, and output hashes.
3. The fixed init mounts only required pseudo-filesystems, verifies its
   expected devices, starts the fixed responder directly (without a shell or
   command interpreter), and prints the exact marker
   `BUGLAB_POC_BOOT_OK:<run-id>` to `/dev/console` only after initialization
   and responder startup succeed. It then waits for the fixed health/shutdown
   protocol. The run ID is a bounded, syntax-validated value supplied by the
   test configuration, not user input.
4. The responder listens only on the configured vsock port (default `5000`).
   It accepts only `PING:<run-id>\n`, replies `PONG:<run-id>\n`, and may accept
   one fixed `SHUTDOWN:<run-id>\n` message that invokes the guest's fixed
   shutdown path. Reject all other messages, cap message length, and never
   spawn a shell, run commands, or accept files or submitted source.
5. Build a fixed-size 128 MiB ext4 root image with no host credentials,
   SSH keys, package manager, network startup, interactive shell, login
   service, or other unnecessary daemon. The image is mounted read-only by
   Firecracker; the guest must not require writes to its root filesystem.
   Record image format, capacity, mount settings, and hash.
6. Review and retain the complete guest file inventory, init/responder source,
   build/configuration manifest, and artifact hashes. Confirm no user-submitted
   code or general-purpose execution facility is present.

**Expected result:** Reproducible, checksummed guest artifacts boot directly
to the reviewed PID 1; it emits the unique marker only after the fixed
responder is ready and provides only the fixed vsock health/shutdown protocol.

**Failure conditions:** Unverified artifacts; missing required kernel
features; rootfs larger or writable beyond the configured bound; unexpected
services, credentials, host mounts, network setup, or command execution
facility.

**Evidence to collect:** Kernel/rootfs source and checksums; build recipe or
artifact provenance; kernel config; rootfs inventory; filesystem type and
capacity; reviewed init/responder behavior.

**Cleanup:** Keep only approved, checksummed shared artifacts in the dedicated
staging path for the approved retention period. Remove failed builds and
per-run guest copies according to the storage policy. Never copy host
credentials into the rootfs.

### Phase 4: Jailer configuration

**Objective:** Prepare a per-VM jail and resource boundary before Firecracker
starts.

**Prerequisites:** Phases 1-3 pass; dedicated UID/GID, jail base, cgroup
delegation, private API/vsock socket paths, unique VM ID, run quota, and
independent lifecycle manager assigned. The operator has explicitly approved
the Jailer privilege test. This is the first phase that may perform privileged
Jailer setup; it must not boot a guest until all pre-boot checks pass.

**Actions:**

1. The lifecycle manager creates a unique run record and per-run directories
   under the approved quota, verifies their resolved paths are beneath the
   dedicated base, and confirms no pre-existing VM ID, cgroup, socket, or
   symlink collision.
2. Stage only the verified, release-matched Firecracker binary, guest kernel,
   fixed-size rootfs, and minimum runtime files. Keep the kernel and rootfs
   paths and the API/vsock socket paths valid from inside the Jailer chroot.
3. Use the pinned Jailer interface. For releases supporting the documented
   flags, the reviewed argument set includes `--id <run-id>`,
   `--exec-file <firecracker-binary>`, `--uid <dedicated-uid>`,
   `--gid <dedicated-gid>`, `--cgroup-version 2`,
   `--parent-cgroup buglab-poc`, one `--cgroup <file>=<value>` argument for
   each required controller file from the cgroup section (including
   `memory.swap.max=0` when supported),
   `--chroot-base-dir <dedicated-base>`, and
   `--resource-limit no-file=1024`, followed by `--` and the Firecracker
   arguments, including `--api-sock run/api.sock`. Keep Jailer
   foreground-supervised; do not use `--daemonize`.
   Adapt only after checking the exact pinned release documentation and
   recording the resulting reviewed arguments.
4. Provide a release-compatible Firecracker config equivalent to this minimal
   shape (paths are relative to the jail root; confirm schema and path
   semantics for the pinned release). Apply the corresponding settings through
   the private API Unix socket while Firecracker is waiting for VM start:

   ```json
   {
     "boot-source": {
       "kernel_image_path": "vmlinux",
       "boot_args": "console=ttyS0 panic=1 reboot=k init=/sbin/init"
     },
     "drives": [{
       "drive_id": "rootfs",
       "path_on_host": "rootfs.ext4",
       "is_root_device": true,
       "is_read_only": true
     }],
     "machine-config": {
       "vcpu_count": 1,
       "mem_size_mib": 256
     },
     "vsock": {
       "guest_cid": 3,
       "uds_path": "run/vsock.sock"
     }
   }
   ```

   There must be no network interface, TAP device, extra drive, writable host
   mount, or guest scratch drive. Do not add a writable guest scratch mount for
   this POC. Apply and verify the release-supported machine configuration,
   boot source, read-only root drive, and vsock device through the API. Do not
   use a configuration-file startup mode unless the pinned release explicitly
   guarantees it cannot start the guest before Phase 5.
5. Set a private API Unix socket path inside the jail. Verify the API socket
   parent, API socket, vsock UDS path, and runtime directory permissions are
   restricted to the Firecracker UID and lifecycle manager. Never configure a
   TCP API listener.
6. Before sending the VM start action, read back and verify the actual cgroup files
   and process placement, dedicated UID/GID plan, per-run quota, disabled core
   dumps, effective config schema, read-only root-drive flag, socket paths,
   and staged-file hashes. Confirm the watchdog is active and knows the exact
   run ID, PID/cgroup, and cleanup paths. Confirm Firecracker is still waiting
   for the start action. If any verification is unavailable or mismatched,
   stop before VM boot.

**Expected result:** The Jailer has successfully established the jail, applied
the cgroup values, and started Firecracker under the dedicated identity with
its VM configured but waiting for the start action. Effective limits are
verified before any guest instruction runs.

**Failure conditions:** Jailer setup requires bypassing the jail; a requested
cgroup controller/limit is unsupported or differs on read-back; the process
is not in the intended cgroup; API/vsock socket path or permissions are
unsafe; config contains networking, writable drives, or host mounts; root
drive is not read-only; quota/watchdog is unavailable; or the runtime account
can modify binaries, config, or jail parent directories.

**Evidence to collect:** Redacted effective command/config; file hashes;
directory and socket ownership/modes; Jailer version; cgroup settings and
delegation and read-back values; UID/GID; quota and core-dump settings;
watchdog registration; pre-boot review checklist; Jailer setup result.

**Cleanup:** If setup fails before the VM start action, the lifecycle manager
removes only the unique run's empty/partial cgroup, sockets, and jail after
checking resolved paths and process membership. Preserve shared verified
binaries and the bounded failure record. Never clean up by broad process-name
matching.

### Phase 5: Minimal VM boot

**Objective:** Demonstrate that Firecracker starts through Jailer and the
minimal guest reaches init.

**Prerequisites:** Phase 4 configuration reviewed and approved.

**Actions:**

1. Confirm the Phase 4 boot-source includes `console=ttyS0` and
   `init=/sbin/init`. After Phase 4 verification, the lifecycle manager sends
   the release-documented `InstanceStart` action to Firecracker through the
   private API Unix socket (for current API schemas, `PUT /actions` with
   `{"action_type":"InstanceStart"}`). Do not expose the API over TCP.
2. Confirm the pinned Firecracker release routes the guest serial console to
   the Firecracker process output. The lifecycle manager captures that stream
   to a per-run file capped at 64 KiB; configure Firecracker structured logs
   separately through a capped 1 MiB sink. Do not assume structured API logs
   contain guest serial bytes. If the pinned release uses a different serial
   capture mechanism, document and test it before boot.
3. Wait no more than 30 seconds from the start action for the exact line
   `BUGLAB_POC_BOOT_OK:<run-id>`. On timeout, treat boot as failed and have
   the still-running lifecycle manager request stop, then terminate the exact
   run cgroup if needed. The independent watchdog handles a lifecycle-manager
   failure.
4. Attribute the marker to the guest by verifying the kernel/rootfs hashes
   and config used for this run, and that fixed PID 1 emitted it only after
   validating its startup and responder readiness. Also verify the fixed
   responder returns the run-specific PONG. A marker alone is not proof of
   isolation or a secure guest.
5. Verify the private API socket exists at the expected jailed path and is
   owned by the dedicated UID/GID with restricted permissions. Query only the
   minimum non-sensitive VM state required to confirm the VM is running. Do
   not expose the API socket to other users or processes.
6. Check actual run-directory usage against the quota and verify the serial
   capture, structured logs, and crash/core output limits are active.

**Expected result:** Jailer launches Firecracker; the guest boots before the
30-second deadline; fixed PID 1 emits the exact
`BUGLAB_POC_BOOT_OK:<run-id>` line to the captured serial console; the fixed
responder is ready; the VM is reported running; and all output/artifact bounds
are effective.

**Failure conditions:** Jailer setup error; Firecracker exits; boot timeout;
marker absent or mismatched; API socket missing or over-permissive; guest
unexpectedly configures networking or mounts a host path; marker cannot be
attributed to the reviewed guest artifacts; disk is writable; quota or log
cap is ineffective.

**Evidence to collect:** Timestamped launch/exit status; redacted logs;
serial output with marker; VM state; socket path/owner/mode; cgroup membership.

**Cleanup:** On timeout or failure, the lifecycle manager attempts a bounded
graceful stop if the pinned release provides one, then terminates only the
recorded Jailer/Firecracker process tree or dedicated cgroup, waits for exit,
and runs the Phase 7 reconciliation. The watchdog handles lifecycle-manager
failure. Do not use broad process-name kills.

### Phase 6: Host-guest communication

**Objective:** Verify a narrow, bidirectional host-to-guest communication
channel without guest networking.

**Prerequisites:** Phase 5 passes; host/guest vsock support verified; the
fixed health responder is reviewed.

**Actions:**

1. Confirm the effective Firecracker configuration has one vsock device with
   guest CID `3`, jail-relative `uds_path` `run/vsock.sock` (and record its
   corresponding host path beneath the Jailer root), guest listening port
   `5000`, and no network device. Verify socket permissions before connecting.
2. From the host, connect to the private host UDS. Send the exact
   Firecracker host-initiated handshake `CONNECT 5000\n`; read and validate
   `OK <host-port>\n` before exchanging application data. Reject unexpected
   responses and close the connection on a fixed timeout.
3. Send only `PING:<run-id>\n` and verify the guest returns exactly
   `PONG:<run-id>\n`. Do not send code, shell text, arbitrary files, or
   secrets. Bound both request and response lengths and use a fixed I/O
   deadline.
4. After the other checks are complete, send only
   `SHUTDOWN:<run-id>\n` through the same established channel if testing the
   guest shutdown path. It must invoke the guest's fixed shutdown behavior,
   not a command interpreter. The host lifecycle manager still owns the
   authoritative VM termination and cleanup.
5. Inspect guest interfaces/routes and mounts from the captured console or
   fixed diagnostic output. Confirm there is no network interface/IP route,
   no host filesystem mount, and no unexpected writable device.
6. Confirm the UDS path is private both in the host runtime directory and as
   resolved inside the Jailer chroot. The host client must not require making
   the socket or parent directories world-accessible.

**Expected result:** The host performs the documented `CONNECT`/`OK`
handshake, then exchanges the exact run-specific PING/PONG over vsock; no
guest IP networking or host filesystem mount is present.

**Failure conditions:** Vsock cannot connect; reply is not run-specific;
listener/socket is accessible outside the approved operator; any network
device, guest IP route, general-purpose command service, or host mount is
present.

**Evidence to collect:** Firecracker device configuration; redacted request /
response and timestamps including handshake; guest port/CID; guest interface,
route, mount, and block-device inventory; host and jailed socket paths and
permissions.

**Cleanup:** Close the host vsock connection after the test. The lifecycle
manager removes the per-run UDS only after Firecracker exits and confirms no
other process owns it. If vsock is unavailable or the handshake fails, record
this phase as blocked/failed; do not enable guest networking as a fallback.

### Phase 7: Shutdown and cleanup

**Objective:** Verify orderly shutdown and reliable cleanup after success and
failure.

**Prerequisites:** A running VM from Phase 5; Phase 6 result recorded; the
lifecycle manager and independent watchdog are active and have the same
run-specific process/cgroup/path record.

**Actions:**

1. The lifecycle manager owns VM state transitions. On normal completion, it
   may ask the fixed guest init to shut down over vsock, then terminates only
   the recorded Firecracker process or run-specific cgroup using the
   supervisor's documented signal/termination mechanism. Do not assume a
   Firecracker API shutdown endpoint exists. On cancellation or the 30-second
   boot timeout, stop accepting work for that run, use the same bounded
   termination path, wait a short configured grace period (for example,
   5 seconds), then force-terminate only that process/cgroup if needed. All
   stop paths are idempotent.
2. Keep the watchdog/service manager independent of the lifecycle-manager
   process. It monitors the manager and each registered run. If the manager
   exits or fails its heartbeat, the watchdog freezes new launches, uses the
   recorded run ID/PID/cgroup to terminate only that run, waits for the
   cgroup to empty, and marks the run for reconciliation. The manager must
   not be expected to execute its own failure handler after it has stopped.
3. Test a manager failure safely in a disposable host/run: deliberately stop
   the manager after the watchdog has recorded the active VM, then verify the
   independent watchdog performs termination and cleanup. Do not crash the
   host or stop the watchdog/service manager itself as part of this POC.
4. On manager/watchdog restart, reconcile the persistent run registry with
   the dedicated POC cgroup subtree, known Jailer IDs, and private runtime
   directories. Detect orphan candidates by exact run ID, recorded PID
   identity/start time, cgroup membership, and expected socket/jail paths;
   never use process-name-only matching. Terminate only a process proven to
   belong to the run. If identity is ambiguous, quarantine the run directory,
   stop new launches, and require operator review rather than deleting it.
5. After termination, verify Firecracker/Jailer descendants are gone, the
   run cgroup has no processes, and API/vsock sockets are no longer active.
   Remove sockets, cgroup, staged per-run binaries/kernel/rootfs/config, and
   runtime directory only after proving the processes exited and paths resolve
   beneath the dedicated base.
6. Preserve the bounded run manifest, artifact hashes, phase outcomes, and
   cleanup audit record for 30 days; retain redacted diagnostic logs for at
   most 7 days. Delete the guest image and per-run staged artifacts after
   successful evidence collection. Run the cleanup routine a second time to
   confirm it is safe and idempotent.

**Expected result:** Normal and failure shutdown complete within the configured
deadline; a lifecycle-manager failure is handled by the independent watchdog;
no VM/cgroup process or active socket remains; artifact removal is scoped and
idempotent.

**Failure conditions:** Process survives cleanup; stale cgroup or socket
remains; watchdog cannot identify/reap its registered run; orphan detection
relies only on process names; cleanup affects another VM or unrelated path;
timeout is unbounded; ambiguous paths are deleted; or a second cleanup run
errors destructively.

**Evidence to collect:** Shutdown timestamps; supervisor/Jailer exit status;
manager/watchdog records and heartbeat; process identity/start time and cgroup
checks before/after; socket and per-run directory inventory; quota usage;
cleanup logs; evidence retention/deletion result; second-run cleanup result.

**Cleanup:** The lifecycle manager owns normal, timeout, and cancellation
cleanup; the independent watchdog owns recovery if the manager fails. Remove
only the resolved unique per-run directory and resources after confirming
process exit, cgroup emptiness, VM identity, and containment beneath the
dedicated POC base. Preserve the run manifest, artifact hashes, outcomes, and
cleanup audit record for 30 days; retain redacted logs for at most 7 days,
then delete them. Delete the guest image and staged per-run artifacts at the
end of each run. Keep verified shared binaries only for the separately
approved artifact-retention period.

### Phase 8: Isolation and resource-limit verification

**Objective:** Perform configuration and resource-boundary validation and
verify that the observed guest surface matches the minimal design. This is
not adversarial security testing, a penetration test, or a sandbox
certification.

**Prerequisites:** One successful boot-and-cleanup cycle; approved initial
resource bounds; no user code in the guest; lifecycle manager/watchdog and
storage quota evidence available. Run Phase 8 checks on a new disposable VM
while it is running, then clean it up through Phase 7.

**Actions:**

1. While the VM is running, verify the Firecracker PID is in the intended
   per-VM cgroup and record effective `memory.max`, `memory.swap.max` (where
   available), `cpu.max`, and `pids.max`. Confirm they match the values
   specified to Jailer and were in effect before guest boot.
2. Verify the Firecracker configuration exposes only one vCPU, bounded guest
   memory, one fixed-size **read-only** root block device, serial console, and
   vsock; verify no network device or extra drive. Query the effective
   Firecracker drive state and retain that evidence.
3. Verify Firecracker runs as the dedicated non-root UID/GID after Jailer
   setup; verify API socket ownership/mode and that it is not reachable over
   TCP.
4. Inspect the guest's mount table, block devices, interfaces, routes, running
   services, and visible files. Confirm no host mount or secret is present.
5. Confirm the root image is exactly the declared fixed capacity and its
   effective drive setting is read-only. Confirm no host-backed writable path
   or scratch volume is attached.
6. Verify the per-run filesystem/project quota, log caps, serial capture cap,
   disabled core dumps, artifact usage, and 7-day redacted-log retention
   policy. Confirm cleanup deletes guest images and staged per-run artifacts.
7. Optionally, run only a reviewed, deterministic, prebuilt guest probe to
   verify configured limits with low, bounded load. It must not accept user
   input or execute arbitrary code; stop immediately on unexpected host
   pressure. Do not run denial-of-service, escape, exploit, or unbounded stress
   tests as part of this POC.
8. Re-run Phase 7 cleanup after verification.

**Expected result:** Effective cgroup values and VM config match the approved
bounds; the process is unprivileged after setup; the API is private; guest
devices, mounts, and services are minimal; cleanup still succeeds.

**Failure conditions:** Limits are missing or ineffective; process remains
root; API socket is exposed; network/host mounts/secrets appear; root drive is
writable; host storage/log/core bounds are ineffective; or a probe causes
unexpected host resource use.

**Evidence to collect:** Cgroup files and process membership; effective VM
configuration including effective root-drive read-only setting; UID/GID and
socket mode; guest mount/block/interface/service inventory; disk capacity;
quota and bounded log/core evidence; probe limits/results if run; final
cleanup verification.

**Cleanup:** Stop the VM through the Phase 7 path; remove only its cgroup,
socket, and resolved per-run jail. Preserve evidence and report any anomaly
without attempting an unreviewed host policy change.

## 4. Separate host execution plans

### Current WSL2 Ubuntu environment

The current investigation has reported Ubuntu under WSL2, x86_64, accessible
`/dev/kvm`, cgroup v2, `Delegate=yes`, and a writable user cgroup. Unprivileged
mount and PID namespace probes failed with `Operation not permitted`. Those
probes do **not** establish that the privileged Jailer launch will fail.
Firecracker and Jailer have not yet been installed or run, so WSL2 feasibility
remains inconclusive.

1. Perform Phase 1 as a read-only inventory. Record exact WSL/kernel version,
   launch identities, `/dev/kvm` access metadata, cgroup delegation and
   enabled controllers, vsock support, host policy, storage quota capability,
   and proposed lifecycle manager. Do not change WSL settings, permissions,
   controllers, or cgroups.
2. Do not treat KVM access, `Delegate=yes`, or a writable user cgroup as proof
   that Jailer can enter its mount namespace, pivot root, apply cgroup values,
   drop privileges, or create the required sockets.
3. Only after a separate review authorizes Phases 2-4, attempt the actual
   pinned-release Jailer setup through the approved privileged launcher. First
   verify its jail and cgroup placement/limits without booting a guest. If any
   required operation is blocked by WSL2, stop, record the operation and
   error, and move the VM boot POC to native Linux. Do not disable WSL/host
   controls, bypass Jailer, or run Firecracker unsandboxed.
4. If the privileged setup gate passes, execute Phases 5-8 unchanged, using
   separate WSL2-only artifact/runtime directories and the independent
   lifecycle watchdog. Treat the results as WSL2 feasibility evidence, not
   production deployment evidence.

**WSL2 decision:** A full POC passes only if Jailer setup, cgroups, KVM, vsock,
boot, communication, and cleanup all pass in WSL2. A boot without Jailer, a
boot without vsock, or a read-only/unprivileged inventory is not a full pass.
Unprivileged namespace-test failures remain inconclusive about privileged
Jailer behavior.

### Native Linux/KVM host

Use a dedicated, disposable native Linux x86_64 machine or VM whose hypervisor
supports nested virtualization and exposes KVM. Prefer a supported Ubuntu LTS
host for the initial reproducible run; confirm the pinned Firecracker release
supports the actual kernel. Do not use a shared production host.

1. Complete the read-only Phase 1 inventory before installing artifacts.
   Verify firmware/hypervisor virtualization, KVM device access, cgroup v2
   controller availability/delegation, vsock, storage quota, and an approved
   lifecycle/watchdog design.
2. Use a dedicated test account and root-controlled fixed-purpose launcher.
   Grant only the minimum KVM access required; Firecracker itself must drop to
   the dedicated non-root identity. Do not run a long-lived runner or
   unrestricted service as root.
3. After the separate review authorizes privileged operations, execute Phases
   2-8 with pinned artifacts, the exact Jailer cgroup configuration, bounded
   storage, independent cleanup ownership, and the same evidence/acceptance
   criteria used for WSL2.
4. If testing inside a nested VM, record the hypervisor layer and verify that
   it exposes usable `/dev/kvm`. If not, use a physical native Linux host or
   approved KVM-capable instance instead.

**Native Linux decision:** This is the reference feasibility environment.
Passing here establishes only that this pinned minimal Jailer/Firecracker
configuration can boot and communicate on that host. It does not by itself
qualify a production runner.

## 5. Future backend integration constraints

This POC does not change or exercise the backend contract. The existing
[runner contract](./code-runner-contract.md) and backend client/worker remain
the integration boundary:

- The backend calls `POST /v1/execute` with bearer authentication,
  JavaScript source, input, and `timeoutMs`; expected output remains on the
  backend. Do not add a direct backend-to-Firecracker API path.
- `codeRunnerClient.js` enforces a 5-second HTTP request timeout, while the
  worker can retry infrastructure failures and supports up to five active
  submissions. A later runner must bound VM startup plus work so the complete
  response fits the HTTP timeout, or the contract/backend timeout policy must
  be separately reviewed before implementation.
- Client timeout, HTTP disconnect, cancellation, worker lease loss, process
  restart, and retry must all map to a single run identity. The runner must
  terminate or reconcile that run before considering it cleaned up; retries
  must not leave the prior VM alive or permit two uncontrolled executions for
  one logical test.
- Enforce limits across the whole runner, not just per-VM: at most the
  backend-supported active count, bounded queue and host capacity, and
  independent cleanup/reconciliation after runner restart.
- The backend awards XP only after verified completion of all tests through
  its existing submission transaction. Runner infrastructure failure,
  cancellation, timeout, malformed response, or uncertain VM state must
  never be reported as a successful execution or cause XP to be awarded.
- A future implementation must run each test in a fresh isolated job as the
  contract requires, use the backend-provided timeout as an execution limit
  enforced independently of submitted code, return only bounded output/error
  data, and keep hidden expected outputs in the backend.

Do not implement these integration behaviors as part of the boot-only POC.

## 6. Security requirements and claims

### Required controls for this POC

- Never place, submit, or execute user-submitted code. The only guest logic is
  fixed, reviewed boot/health/shutdown behavior.
- Keep credentials and secrets out of guest images, kernel command lines,
  environment variables, logs, API requests, and vsock messages.
- Do not attach guest networking, host directories, shared folders, host
  sockets other than the private Firecracker API / controlled vsock forwarding
  paths, or any unrelated host device.
- Bound vCPU, guest memory, host cgroup CPU/memory/pids/swap where supported,
  process file descriptors, fixed read-only guest disk capacity, per-run
  storage, logs, serial output, and crash output.
- Keep the Firecracker API Unix socket private and short-lived. Do not expose
  the API on a TCP interface.
- Use Jailer and a dedicated unprivileged Firecracker UID/GID. Privileged
  setup must be a narrowly controlled, fixed-purpose launcher, not an
  unrestricted privileged daemon or broad sudo rule.
- Supervise the complete process/cgroup lifecycle and ensure bounded
  termination plus per-run cleanup on success, timeout, and failure.
- Assign normal timeout/cancellation cleanup to the lifecycle manager and
  launcher-failure recovery to an independent watchdog/service manager.
- Preserve default Firecracker seccomp behavior; do not disable seccomp for a
  passing result.

### What a minimal boot test can establish

A successful POC can establish, for the tested host, versions, and exact
configuration, that:

- Jailer was used to start the matching Firecracker binary.
- The VM booted the selected guest and produced the expected marker.
- The configured vsock path carried the fixed health exchange.
- The tested process identity, cgroup values, VM devices, socket permissions,
  disk capacity, and cleanup behavior matched observed evidence.

### What it cannot establish

A minimal boot test does **not** prove:

- Absence of Firecracker, KVM, host-kernel, guest-kernel, Jailer, or
  configuration vulnerabilities.
- Resistance to malicious JavaScript, guest kernel exploitation, VM escape,
  side channels, resource-exhaustion attacks, or adversarial inputs.
- Correctness of a future JavaScript runtime, execution wrapper, result
  serialization, output truncation, timeout enforcement, or test isolation.
- Security of a privileged production orchestration service, multi-tenant
  scheduling, concurrency, retries, or cleanup under host crash/power loss.
- Production-grade network isolation, because this POC intentionally has no
  guest network and does not test a production network design.
- Production latency, throughput, availability, or scaling.

Any later user-code execution milestone requires a separate threat model,
security review, adversarial testing plan, crash/power-loss testing, and
production operational design. A boot marker is not a sandbox certification.

## 7. POC exit criteria

Report one of **PASS**, **PARTIAL**, or **FAIL** separately for WSL2 and native
Linux:

- **PASS:** All eight phases pass; Jailer is used; marker and vsock exchange
  succeed; limits and isolation configuration are evidenced; normal and
  failure cleanup pass; no user code or secrets are present.
- **PARTIAL:** A specific capability such as privileged Jailer setup or vsock
  is unavailable, but the reason and exact phase are evidenced. No bypass or
  unsupported execution path was used.
- **FAIL:** An artifact/configuration/boot/cleanup requirement fails, or an
  isolation requirement is violated. Stop and retain bounded diagnostic
  evidence; do not proceed to code execution.

The final report should include host details, pinned artifact versions and
hashes, phase-by-phase outcomes, deviations, cleanup evidence, unresolved
risks, and an explicit statement that JavaScript execution was not tested.

## 8. Final review checklist

Complete this checklist during the separate plan review before any privileged
Jailer operation or VM boot. An unchecked item is a hold; this document does
not approve execution.

- [ ] **Cleanup ownership:** A lifecycle manager owns VM state, IDs, PIDs,
  cgroups, paths, timeout/cancellation, and normal cleanup; an independent
  watchdog/service manager handles manager failure and orphan reconciliation.
- [ ] **cgroup limits:** The pinned-release Jailer flags, parent cgroup,
  controller delegation, `memory.max`, `memory.swap.max` (where supported),
  `cpu.max`, `pids.max`, and pre-boot read-back are documented and verified.
- [ ] **Vsock handshake:** Guest CID/port and jailed UDS path are fixed;
  host sends `CONNECT <guest-port>\n`, validates `OK <host-port>\n`, then
  performs bounded PING/PONG; socket permissions are verified.
- [ ] **Serial boot marker:** Pinned VM config includes the serial console and
  init path; a bounded capture path and fixed deadline are defined; only the
  reviewed fixed PID 1 emits the run-specific marker after responder startup.
- [ ] **Read-only guest disk:** The effective Firecracker root drive is
  verified `is_read_only: true`; there are no other drives or host mounts.
- [ ] **Host-side storage bounds:** Aggregate per-run quota, log/serial caps,
  disabled core dumps, artifact deletion, and 7-day redacted-log retention
  are verifiable.
- [ ] **Reproducible guest artifacts:** Release/source versions, hashes,
  kernel/rootfs configs, minimal init/responder source, build inputs, and
  Firecracker config are pinned and recorded.
- [ ] **Backend compatibility:** Existing HTTP route/auth/payload/timeout and
  backend success semantics remain unchanged; future cancellation, retries,
  concurrency, orphan cleanup, bounded results, fresh-VM-per-test behavior,
  hidden-output handling, and XP-after-verified-success are accounted for.

## 9. References

- [Firecracker getting started](https://github.com/firecracker-microvm/firecracker/blob/main/docs/getting-started.md)
- [Firecracker Jailer](https://github.com/firecracker-microvm/firecracker/blob/main/docs/jailer.md)
- [Firecracker virtio-vsock](https://github.com/firecracker-microvm/firecracker/blob/main/docs/vsock.md)
- [Firecracker seccomp](https://github.com/firecracker-microvm/firecracker/blob/main/docs/seccomp.md)
- [BugLab runner contract](./code-runner-contract.md)
