# Local validator and opaque mailbox hosting

`python3 scripts/cec_host.py` is an explicit, default-off local host controller.
It uses the existing guarded `cec-lab` validator and the standalone
`cec-mailbox-host` service. It does not initialize a network, change membership,
provision wallet keys, open public admission, or discharge storage obligations.

Prerequisites: Linux, Bubblewrap with user/PID namespaces and seccomp, systemd
user services with memory/pids controllers and syscall filtering, Python3 and
the system `libseccomp.so.2`. This path refuses unavailable controls. The user
hierarchy on the qualification workstation does not expose effective cpuset
control to user services: CPU enforcement is explicit affinity plus inherited
`sched_setaffinity` denial. This reserves the declared CPU sets against the other
bounded role workload, not against unrelated host processes, shared caches, SMT,
whole-device I/O delays, or a hostile host administrator.

Keep the manifest and controller receipts in their own owner0700 directory;
manifest files are owner0600. Provider and validator trees must be disjoint from
that directory and from each other. No symlinks or private hard-link aliases are
accepted. The controller is trusted and can inspect the selected original role
inputs; actual service children receive only their positive-list mounts, fresh
process views, cleared environments, and reviewed worker settings. Mount FDs are
consumed by Bubblewrap. Spending/viewing/recovery/contact-client keys belong
outside both service sandboxes.

The additive manifest is `cec-host-v1` with these exact top-level fields:

```json
{
  "schema": "cec-host-v1",
  "enabled": false,
  "state_directory": "/ABS/controller",
  "disk_floor_bytes": 1073741824,
  "bounded_new_bytes": 2147483648,
  "roles": {
    "validator": {
      "run": "/ABS/retained-cec-lab-run",
      "operator_index": 0,
      "manifest_sha256": "EXACT_PIN_OF_ORIGINAL_RUN_MANIFEST",
      "budget": {
        "cpus": [0, 1, 2, 3],
        "memory_bytes": 4294967296,
        "tasks": 256,
        "file_descriptors": 4096
      }
    },
    "mailbox": {
      "root": "/ABS/provider",
      "control": "/ABS/provider/host.sock",
      "clock_file": null,
      "executable": {
        "path": "/ABS/frozen/cec-mailbox-host",
        "sha256": "EXACT_PUBLIC_EXECUTABLE_SHA256"
      },
      "budget": {
        "cpus": [4, 5],
        "memory_bytes": 536870912,
        "tasks": 64,
        "file_descriptors": 256
      }
    }
  }
}
```

Replace every placeholder and select budgets from current effective availability;
the sample CPU list is not a workstation allocation. Either role may be omitted
for a single-role installation. An absent role's private inputs are not loaded.
For a laboratory logical clock, use an owner0600 eight-byte big-endian positive
seconds file outside the writable provider root; only that file is mounted
read-only. Ordinary operation uses the existing host-clock and funded policy.

1. Provision a fresh signed provider policy with the maintained provider APIs.
   Freeze executable bytes through the artifact store. For validators, initialize
   only under separate financial authority using `cec-lab`; record its exact pins.
2. Run `python3 scripts/cec_host.py preflight /ABS/controller/manifest.json MODE`,
   where MODE is `validator-only`, `mailbox-only`, or `combined`. This checks selected
   immutable bindings, paths, aliases, role identities, ports, resources and history.
3. Set `enabled` true before the first start, then run `start MANIFEST MODE`.
   A retained host's manifest is pinned; do not edit it underneath a running host.
4. Use `status MANIFEST` for desired mode and separate effective role states.
   A live validator also reports `ready`; `RUNNING` alone does not assert consensus
   readiness. Start a fresh fixed roster concurrently because node API startup
   waits for native synchronization. The shared guard lock is acquired with a
   finite wait; quorum readiness is outside that critical section.
   `change MANIFEST MODE` adds/removes roles. A mailbox-disable request durably enters
   DRAINING, retains reads and already admitted work, and reports that effective state
   even if the requested mode is validator-only. It never claims a hidden daemon is
   stopped. There is no automatic admission re-enable on reopen.
5. Removing the validator preserves its exact native and CEC signing state, databases,
   journals and keys. This bounded host path permits one retained validator reopening;
   it debits before launch and requires the observed stopped guard. It does not create
   replacement state, change quorum or bypass native synchronization.
   The trusted controller API may receive an explicitly authorized limit of up to four
   retained starts; the ordinary CLI remains limited to one. After a diagnosed
   failed start, explicit acknowledgment requires an empty observed scope, dead
   original application identities, and a verified stopped native guard. It keeps
   the original failed receipt and does not itself grant a restart allowance.
6. `stop MANIFEST` is explicit **laboratory teardown of retained fixtures**. It stops
   the validator first and then the mailbox, preserving files. It is not an operational
   claim that funded service duties have ended. Real obligation discharge requires the
   existing verified-transfer/retirement rules, outside this teardown command.

Each validator node and its native guard share one private PID/user namespace so
authenticated local peer credentials retain a positive PID. Other validators and
the mailbox have separate namespaces. Positive mount lists remain role-specific;
namespace and mount descriptors are closed before application execution.

Services have finite one-hour maximum lifetimes and bounded graceful stop deadlines.
Any failed start retains diagnostic captures and refuses silently retrying failed
signing state. The trusted controller records private service identities and raw
streams in its protected directory; public status contains only fixed classes and
typed aggregates. Do not publish controller files or the generic lab process report.

Mailbox worker/body accounting remains the existing two-worker implementation.
The host adds a physical admission threshold equal to `disk_floor_bytes` plus the
declared conservative remaining task writes, including RocksDB overhead. It refuses
new obligations below that threshold without cutting off already admitted completion,
exact retries or reads. Signed staging/protected/restore policy capacities remain
independent limits. Arbitrary external writers are outside the finite local claim.

Combined hosting counts as **one operator/failure domain**, never two recovery replicas.
Public network admission remains disabled; private transport qualification and S23
are not authorized by this launcher. S22 acceptance requires its separate four-gate
evidence; component tests alone do not establish co-host qualification.
