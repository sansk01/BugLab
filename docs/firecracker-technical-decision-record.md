# BugLab Firecracker/Jailer Technical Decision Record

Date: 2026-11-25

## Decision status definitions

- **DECIDED:** Explicitly approved by the project owner.
- **PROPOSED:** Recommended by the POC plan or technical review, but not
  approved as an owner decision.
- **UNRESOLVED:** Requires investigation or an explicit decision.
- **BLOCKED:** Cannot proceed until a dependency is satisfied.

This record does not approve installation or privileged operations.

## 1. Project objective and POC scope

**Status: DECIDED**

The objective is a controlled infrastructure feasibility POC for one fixed
Linux guest running through Firecracker and Jailer. The POC must establish:

- Jailer starts the matching Firecracker binary.
- A minimal guest kernel and root filesystem boot.
- Fixed PID 1 prints the exact marker
  `BUGLAB_POC_BOOT_OK:<run-id>` after responder startup.
- A host and guest exchange a fixed PING/PONG health protocol over
  virtio-vsock.
- Normal, timeout, cancellation, lifecycle-manager-failure, and orphan
  cleanup paths terminate and remove the VM resources.

The first POC is limited to:

- A fixed, reviewed guest image.
- A fixed init and vsock responder.
- A fixed run ID supplied by test configuration.
- One VM per disposable run.
- No guest network interface.
- No user-submitted JavaScript.
- No challenge input or expected output.
- No backend integration or runner HTTP endpoint.
- No production-hardening or concurrency claims.

JavaScript execution and malicious-guest testing require a later threat model
and security milestone.

## 2. Current BugLab architecture and runner boundary

**Status: DECIDED**

The existing architecture is unchanged:

- React frontend polls submission status.
- Express validates submissions and stores `QUEUED` jobs.
- PostgreSQL and workers handle leasing, retries, progress, and XP.
- Workers call a separate runner through the existing
  `POST {CODE_RUNNER_URL}/v1/execute` HTTP protocol.
- The backend sends JavaScript source and one test input per runner request.
- Hidden expected outputs remain in PostgreSQL and are never sent to the
  runner.

The runner contract requires:

- Bearer authentication.
- 1-second backend execution limit and 5-second HTTP timeout per test.
- Fresh isolated execution for each test in a future production runner.
- Independent timeout enforcement.
- CPU, memory, and process limits.
- An unprivileged execution identity.
- Read-only filesystem and bounded scratch.
- No network, host mounts, or secrets.
- 8 KiB bounded output and 1 KiB bounded error.
- Independent termination and per-job cleanup.
- Runner infrastructure failure reported as infrastructure failure, never as
  solve success or XP.

This POC does not exercise or modify that contract.

## 3. Host environment decision: WSL2 vs native Linux

**Status: UNRESOLVED**

WSL2 is not approved as the final POC or production host, and native Linux is
not yet selected.

### Phase 1 evidence

The current environment has observed:

- Windows build `10.0.26300.9974`.
- WSL `2.6.3.0`.
- Ubuntu 24.04.4 LTS on x86_64.
- Kernel
  `6.6.87.2-microsoft-standard-WSL2`.
- VT-x visible with Microsoft full virtualization.
- `/dev/kvm` present as `root:kvm`, mode `crw-rw----`, readable/writable by
  UID 1000.
- cgroup v2 mounted with CPU, memory, and PIDs available.
- Generic vsock configuration and `/dev/vsock`.

This evidence does not prove Jailer namespace/chroot behavior, cgroup writes,
vhost-vsock operation, guest virtio-vsock operation, or cleanup.

### Options

1. Use WSL2 Ubuntu as the first feasibility environment.
2. Use a dedicated disposable native Linux x86_64 host or VM.
3. Use WSL2 only as a gate and require native Linux as the reference evidence.

### Proposed recommendation

**Status: PROPOSED**

Use WSL2 as an experimental first candidate only if the pinned release and
storage/quota strategy support it. Require a dedicated native Linux/KVM host
for reproducible reference evidence if WSL2 blocks Jailer, cgroup, vsock,
storage, or cleanup requirements.

Native Linux is preferred for the reference environment because kernel,
cgroup, `/dev/kvm`, and privileged setup behavior are easier to control.
It is not required as the only POC environment until WSL2 evidence fails or
human approval chooses native Linux.

## 4. Firecracker/Jailer release selection requirements

**Status: BLOCKED**

No Firecracker or Jailer version is selected.

Selection requirements:

- One stable official release for both Firecracker and Jailer.
- Matching architecture, build, and Firecracker/Jailer version pairing.
- Official artifact source and official checksum metadata.
- Recorded source URL, version, build type, checksum, and verification output.
- No unpinned `latest`, CI, or experimental binary.
- Architecture-matched x86_64 Firecracker and guest kernel.
- Supported host-kernel information for the exact release.
- Release-specific Jailer help and documentation.
- Release-specific API schema and supported VM fields.
- Release-specific cgroup v2 flag syntax and behavior.
- Release-specific jail layout and jailed/host socket path mapping.
- Release-specific foreground process behavior and no-`--daemonize` requirement.
- Release-specific supported resource-limit flags.
- Release-specific seccomp behavior.

No official URL or checksum is recorded by this TDR.

### Host compatibility gate

Before installation, confirm that the selected release supports:

- The exact host kernel in the chosen environment.
- WSL2 if WSL2 is the selected host.
- The exact cgroup v2 interface used by Jailer.
- Host vhost-vsock and guest virtio-vsock requirements.

Compatibility with a previous or unpinned release must not be assumed.

## 5. Privileged launcher and dedicated UID/GID strategy

**Status: UNRESOLVED**

### Proposed strategy

**Status: PROPOSED**

A fixed-purpose privileged launcher should perform only Jailer setup and
cgroup placement. It should accept validated run IDs and reviewed
configuration, not arbitrary paths or commands.

Firecracker should then run under a dedicated, non-login, unprivileged
UID/GID. The dedicated identity must not be root after Jailer setup.

The jail base and parent directories should be root/administratively owned
and non-writable by Firecracker or untrusted users.

### Rejected approaches

- A general-purpose privileged HTTP service.
- A broad or unrestricted `sudo` rule.
- A privileged runner that accepts arbitrary Jailer arguments or paths.
- Running Firecracker unsandboxed.
- Running Jailer or Firecracker as root without the planned privilege drop.

### Required approvals and evidence

- Dedicated UID/GID.
- Account lifecycle and ownership model.
- Jail-base ownership and final path.
- Privileged launcher owner and invocation boundary.
- Argument allowlist or fixed interface.
- Jailer setup and privilege-drop read-back.
- API/vsock socket ownership and modes.
- Runtime account write restrictions.
- Symlink and path containment checks.

The proposed jail-base location is `/var/lib/buglab/firecracker-poc`, but it
was not created and its final ownership and approval are unresolved.

## 6. cgroup v2 resource-limit strategy

**Status: PROPOSED**

The proposed POC ceiling is:

| Resource | Proposed bound | Verification |
|---|---:|---|
| Guest vCPU | 1 | Effective Firecracker machine config |
| Guest memory | 256 MiB | Effective Firecracker machine config |
| Firecracker host memory | 512 MiB | `memory.max` and PID membership |
| Firecracker host CPU | 1 CPU equivalent | `cpu.max` |
| Firecracker host threads/processes | 64 | `pids.max` |
| Firecracker file descriptors | 1,024 | Jailer resource limit and process evidence |
| Guest root disk | 128 MiB fixed image, read-only | Capacity and effective drive state |

The candidate Jailer arguments are illustrative only:

```text
--cgroup-version 2
--parent-cgroup buglab-poc
--cgroup memory.max=536870912
--cgroup memory.swap.max=0
--cgroup cpu.max=100000 100000
--cgroup pids.max=64
```

These values are not approved for execution and exact quoting/flags must come
from the pinned Jailer release.

### Required strategy

- Use cgroup v2.
- Use a dedicated POC parent hierarchy.
- Enable `cpu`, `memory`, and `pids` at the appropriate parent.
- Use Jailer `--cgroup` values so Jailer creates and populates a per-VM child.
- Do not rely on `--cgroup-version 2` alone.
- Limit swap only if `memory.swap.max` is exposed and the release accepts it.
- Verify effective values and PID membership before guest boot.
- Fail the gate on missing, mismatched, or unverifiable values.

### Verification blockers

- Exact pinned Jailer flag semantics.
- The parent path relative to the unified hierarchy.
- Controller availability and delegation.
- Existence of `memory.swap.max`.
- Ability to write and read back the per-VM cgroup.
- Firecracker process membership before guest execution.
- Enough memory headroom for Firecracker overhead beyond 256 MiB guest memory.

Mount/delegation evidence and available root controllers do not prove effective
per-VM enforcement.

## 7. Storage quota and disk-limit strategy

**Status: BLOCKED**

The Phase 1 inventory found no verified project/directory quota mechanism. The
root ext4 mount exposed no quota mount options, and neither `quota` nor
`xfs_quota` was found.

### Proposed limits

**Status: PROPOSED**

- Aggregate staged artifacts and runtime directory: 256 MiB.
- Structured/diagnostic logs: 1 MiB per stream, 2 MiB total per run.
- Serial capture: 64 KiB per run.
- Core/crash dumps: zero bytes retained.
- Fixed guest root disk: 128 MiB.
- No writable scratch drive for the boot POC.

### Storage options

1. Linux filesystem/project quota.
2. Directory usage accounting by the lifecycle manager.
3. Fixed-size files plus individual `RLIMIT_FSIZE`/`fsize` bounds.
4. Capped log and serial sink implementations.
5. Combined approach using fixed file limits plus a verified aggregate quota.

Directory accounting alone is not sufficient as an enforcement boundary.
Individual file limits do not enforce aggregate storage. Fixed-size guest
artifacts do not limit logs, sockets, binaries, or crash artifacts.

### Required evidence

- An enforceable mechanism supported by the selected host and filesystem.
- Aggregate usage test including staged binaries, kernel, rootfs,
  configuration, sockets, logs, and crash artifacts.
- Quota identity and ownership model.
- Behavior during quota exhaustion.
- Physical versus apparent/sparse usage.
- Cleanup verification and idempotent removal.
- WSL support if WSL2 is selected.

Installation must stop if the aggregate run directory cannot be enforced or
reliably measured.

## 8. Host/guest vsock communication

**Status: BLOCKED**

The POC should use no guest network and exclusively use virtio-vsock.

### Fixed protocol

**Status: PROPOSED**

- Guest CID: `3`.
- Guest listening port: `5000`.
- Host sends `CONNECT 5000\n`.
- Host reads and validates `OK <host-port>\n`.
- Host sends `PING:<run-id>\n`.
- Guest responds exactly `PONG:<run-id>\n`.
- Optional guest shutdown request:
  `SHUTDOWN:<run-id>\n`.
- All messages are bounded and use fixed I/O deadlines.
- The responder accepts only the fixed run-specific protocol and never spawns
  a shell or accepts submitted content.

### Required evidence

- Active host vhost-vsock support.
- A guest kernel with virtio-vsock support.
- Firecracker host UDS path and jailed UDS path.
- Release-specific jail path mapping.
- Private socket ownership and mode.
- Exact host handshake.
- Run-specific PING/PONG.
- No guest IP address, route, interface, TAP, bridge, NAT, or port forward.
- No general host service is exposed through the vsock path.

The inventory observed `CONFIG_VHOST_VSOCK=m`, generic vsock support,
`CONFIG_VIRTIO_VSOCKETS=m`, and `/dev/vsock`, but it did not verify loading or
communication. `/sys/module/vhost_vsock` was absent. Guest support remains
unknown because no guest artifact exists.

## 9. Lifecycle manager and independent watchdog

**Status: PROPOSED**

### Lifecycle manager

The lifecycle manager should own:

- Run ID and state transitions.
- PID and cgroup identity.
- Runtime paths and sockets.
- Normal timeout and cancellation cleanup.
- 30-second boot timeout handling.
- Bounded graceful stop and force-terminate path.
- Persistent run registry and reconciliation status.

### Independent watchdog

The watchdog or service manager should independently monitor the lifecycle
manager and registered runs. It should:

- Monitor manager heartbeat/process state.
- Freeze new launches if a manager failure is detected.
- Use exact run ID, PID identity/start time, cgroup, and path records.
- Wait for cgroup emptiness.
- Mark the run for reconciliation.
- Never use process-name-only matching.

### Orphan reconciliation

- Reconcile registry entries with cgroups and runtime directories after restart.
- Terminate only an exact run identity proven to belong to the run.
- Quarantine ambiguous directories.
- Stop new launches if identity is ambiguous.
- Require operator review before deleting uncertain paths.

### Implementation choice

**Status: UNRESOLVED**

Suitable implementation options include a dedicated Go supervisor, systemd
service units, or a separate watchdog process. The first POC does not require
the production runner implementation, but the watchdog must remain independent
of the lifecycle-manager process.

Required evidence:

- Heartbeat interval and failure threshold.
- Persistent registry format and crash-safe writes.
- Exact shutdown signals.
- Grace-period duration.
- cgroup-empty verification.
- Idempotent second cleanup.
- Deliberate lifecycle-manager-failure test.

## 10. Security and isolation requirements

**Status: PROPOSED**

The POC security boundary is Jailer plus Firecracker with no fallback to
direct, unjailed execution.

Required controls:

- Fixed-purpose privileged launcher.
- Dedicated non-root Firecracker UID/GID.
- Private, short-lived API Unix socket.
- Private jailed runtime directory.
- No TCP API listener.
- Jailer, dedicated cgroup, and read-only root drive.
- Default Firecracker seccomp behavior.
- No network interface, TAP, bridge, NAT, port forward, or guest IP.
- No host directory, shared folder, host socket, or extra drive.
- No credentials, SSH keys, API tokens, application data, or submitted source.
- No shell or command interpreter in the guest.
- Fixed 128 MiB ext4 root with effective read-only Firecracker drive.
- Bounded vCPU, guest memory, host CPU/memory/PID/swap limits, file
  descriptors, storage, serial, logs, and core dumps.
- Bounded symlink-safe staging and cleanup.
- Exact process/cgroup identity checks before termination or deletion.

The POC does not establish resistance to malicious JavaScript, VM escape,
side channels, guest-kernel exploitation, or hostile privileged orchestration.
A later code-execution milestone requires a separate threat model, adversarial
testing, and crash/power-loss testing.

## 11. Serial logging and core-dump policy

**Status: PROPOSED**

### Serial console

- Configure `console=ttyS0` and `init=/sbin/init`.
- Route and capture the pinned release's actual guest serial stream.
- Cap serial capture at 64 KiB per run.
- Do not assume structured Firecracker API logs contain guest serial bytes.
- Wait 30 seconds for the exact run-specific boot marker.
- Attribute the marker only to the reviewed kernel/rootfs and fixed init.

The exact pinned-release serial capture mechanism remains unresolved.

### Structured diagnostics

- 1 MiB per structured log stream.
- 2 MiB total per run.
- Redacted run records retained for at most 7 days where the POC plan
  specifies log retention.
- Run manifest, artifact hashes, outcomes, and cleanup audit retained for
  30 days.

### Core dumps

**Status: BLOCKED**

Current observed core pattern:

```text
|/wsl-capture-crash %t %E %p %s
```

The POC must:

- Disable core dumps or enforce an effective launcher/process limit.
- Confirm host policy and WSL crash-capture behavior.
- Retain zero core/crash bytes.
- Account for crash artifacts in the aggregate run quota.

The current setting is not a bounded POC-owned core dump policy.

## 12. Backend integration boundaries

**Status: DECIDED**

The POC does not alter [docs/code-runner-contract.md](./code-runner-contract.md).

Future runner integration must preserve:

- `POST {CODE_RUNNER_URL}/v1/execute`.
- Bearer authentication.
- Request fields: `language`, `code`, `input`, and `timeoutMs`.
- Backend-owned hidden expected output.
- 8 KiB output and 1 KiB error bounds.
- 5-second HTTP timeout and 1-second user-code limit.
- Fresh isolated job per test.
- Independent timeout and resource enforcement.
- A maximum of five active jobs and five queued jobs under existing backend
  behavior.
- Infrastructure failure and uncertain VM state as failure, never XP success.
- Worker lease and retry reconciliation.
- Sequential test execution and frontend polling.

Future implementation must address:

- Complete fresh-VM startup plus execution latency.
- HTTP disconnect and cancellation mapping to one run identity.
- Worker lease loss and runner restart reconciliation.
- Reconciled cleanup before retry or requeue.
- Whole-runner concurrency and queue-depth limits.
- Bounded requests, responses, queue, and host capacity.
- Secure and auditable per-job cleanup.

These are future integration risks, not POC implementation requirements.

## 13. Critical blockers before installation

**Status: BLOCKED**

Installation remains blocked until at least:

1. A Firecracker/Jailer release is pinned.
2. Official artifact source and checksums are identified.
3. Release compatibility with the selected host/kernel is documented.
4. WSL2 or native Linux is selected.
5. The privileged launcher and dedicated UID/GID are approved.
6. Jail-base ownership and private directory/socket modes are decided.
7. cgroup v2 parent, controller, swap, CPU, memory, PID, and read-back
   strategy is approved and release-compatible.
8. A verified aggregate storage quota mechanism is available.
9. Core-dump handling is bounded.
10. Host vhost-vsock support is verified.
11. A guest virtio-vsock kernel is defined and obtained.
12. Jailer versus host socket path mapping is verified.
13. Lifecycle manager and independent watchdog design is approved.
14. Serial capture and 30-second boot timeout implementation are defined.
15. Human approval is recorded for every required gate.

## 14. Human approval checklist

The following items require explicit project-owner or operator approval.

- [ ] Host selection: WSL2 first candidate or native Linux reference.
- [ ] Exact Firecracker/Jailer release and build.
- [ ] Official artifact URLs and checksum source.
- [ ] Privileged launcher implementation and invocation boundary.
- [ ] Dedicated UID/GID and jail-base path.
- [ ] Jailer/cgroup argument set and parent hierarchy.
- [ ] 512 MiB host memory, 1 CPU, 64 PID, 1,024 FD initial ceilings.
- [ ] Swap limit requirement or documented unsupported result.
- [ ] 256 MiB aggregate run quota mechanism.
- [ ] 128 MiB fixed read-only guest root image.
- [ ] Guest CID 3 and port 5000.
- [ ] 30-second boot timeout and 5-second graceful-stop target.
- [ ] Serial 64 KiB and log 2 MiB run limits.
- [ ] Core-dump disablement/containment policy.
- [ ] Lifecycle manager and independent watchdog implementation.
- [ ] Run registry, heartbeat, orphan, and ambiguous-identity behavior.
- [ ] 30-day evidence and 7-day log retention.
- [ ] Native Linux fallback if WSL2 is blocked.

Until this checklist is approved, the POC remains blocked from Phase 2.

## 15. Phase 2 entry criteria

**Status: BLOCKED**

Phase 2 may begin only after:

1. Phase 1 inventory is complete and retained.
2. A host environment is explicitly approved.
3. A stable Firecracker/Jailer release is selected.
4. Official checksum metadata is available.
5. The privileged launcher model is approved.
6. Dedicated UID/GID and jail-base model are approved.
7. cgroup v2 strategy and swap policy are approved.
8. A storage quota or stop condition is approved.
9. Host and guest vsock requirements are documented.
10. Lifecycle manager/watchdog implementation is assigned.
11. Serial and core-dump policies are approved.
12. The existing backend contract is confirmed unchanged.

Phase 2 is artifact verification only. It must not execute Jailer or Firecracker
and must not proceed to privileged setup until artifact verification and the
separate privileged gate are complete.
