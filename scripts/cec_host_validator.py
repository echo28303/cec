"""Private controller adapter for an exact retained, guarded cec-lab validator.

This module does not supervise or launch processes. The host controller owns
the role's OS sandbox, resource scope and child census. Mount specifications and
native-state observations are private controller data, never status output.
"""
import hashlib
import base64
import importlib.machinery
import importlib.util
import ipaddress
import os
from pathlib import Path
import re
import stat


class Refused(Exception):
    """Fixed-class refusal; never includes a runtime path or identity."""


def need(ok, code="VALIDATOR_HOST_REFUSED"):
    if not ok:
        raise Refused(code)


def canonical(path):
    path = Path(path)
    try:
        need(path.is_absolute() and path.resolve(strict=True) == path)
    except (OSError, RuntimeError):
        raise Refused("VALIDATOR_PATH_UNAVAILABLE") from None
    for ancestor in (path, *path.parents):
        need(not ancestor.is_symlink())
    return path


def load_lab():
    source = Path(__file__).resolve().with_name("cec-lab")
    loader = importlib.machinery.SourceFileLoader("cec_host_lab", str(source))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def loopback_port(address):
    try:
        host, port = address.rsplit(":", 1)
        need(ipaddress.ip_address(host.strip("[]")).is_loopback)
    except (ValueError, AttributeError):
        raise Refused("VALIDATOR_PORT_REFUSED") from None
    need(port.isascii() and port.isdigit() and 1 <= int(port) <= 65535)
    return int(port)


def private_tree(path, *, database=False):
    """Refuse private symlink/hard-link aliases before mounting a stopped tree.

    RocksDB creates its own directory/files beneath an owner-only validator
    parent; those ordinary DB permissions need not be rewritten to mount it.
    All entries must be owner-owned and never group/world writable.
    """
    path = canonical(path)
    metadata = path.stat()
    need(path.is_dir() and metadata.st_uid == os.geteuid())
    need(stat.S_IMODE(metadata.st_mode) & (0o022 if database else 0o077) == 0)
    count = 0
    def unreadable(_error):
        raise Refused("VALIDATOR_PRIVATE_TREE_UNREADABLE")
    for root, directories, files in os.walk(path, followlinks=False, onerror=unreadable):
        for name in (*directories, *files):
            count += 1
            need(count <= 65536, "VALIDATOR_PRIVATE_TREE_BOUND")
            item = Path(root) / name
            observed = item.lstat()
            need(observed.st_uid == os.geteuid()
                 and not stat.S_ISLNK(observed.st_mode), "VALIDATOR_PRIVATE_ALIAS")
            need(stat.S_IMODE(observed.st_mode) & (0o022 if database else 0o077) == 0)
            if stat.S_ISREG(observed.st_mode):
                need(observed.st_nlink == 1, "VALIDATOR_PRIVATE_ALIAS")
            else:
                # The guard's private synchronization socket is a runtime
                # endpoint, not a mount input; preflight requires stopped roles.
                need(stat.S_ISDIR(observed.st_mode), "VALIDATOR_PRIVATE_SPECIAL_FILE")


def private_file(path, maximum):
    path = canonical(path)
    observed = path.stat()
    need(stat.S_ISREG(observed.st_mode) and observed.st_uid == os.geteuid()
         and stat.S_IMODE(observed.st_mode) == 0o600 and observed.st_nlink == 1
         and observed.st_size <= maximum, "VALIDATOR_PRIVATE_INPUT")
    return path


def process_identity(pid, executable):
    """Capture the actual role executable, not the systemd/bwrap wrapper PID."""
    need(type(pid) is int and pid > 0)
    executable = canonical(executable)
    root = Path("/proc") / str(pid)
    try:
        before = (root / "stat").read_text().rsplit(")", 1)[1].split()
        need(before[0] != "Z" and (root / "exe").resolve(strict=True) == executable)
        after = (root / "stat").read_text().rsplit(")", 1)[1].split()
        need(before[19] == after[19])
        return {"pid": pid, "start_ticks": before[19], "executable": str(executable),
                "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip()}
    except (OSError, ValueError, IndexError):
        raise Refused("VALIDATOR_PROCESS_IDENTITY") from None


def process_alive(record):
    need(type(record) is dict and set(record) == {"pid", "start_ticks", "executable", "boot_id"})
    need(type(record["pid"]) is int and record["pid"] > 0)
    if record["boot_id"] != Path("/proc/sys/kernel/random/boot_id").read_text().strip():
        return False
    root = Path("/proc") / str(record["pid"])
    try:
        fields = (root / "stat").read_text().rsplit(")", 1)[1].split()
        if fields[0] == "Z" or fields[19] != record["start_ticks"]:
            return False
        need((root / "exe").resolve(strict=True) == Path(record["executable"]),
             "VALIDATOR_PROCESS_CHANGED")
        return True
    except FileNotFoundError:
        return False
    except (OSError, ValueError, IndexError):
        raise Refused("VALIDATOR_PROCESS_VISIBILITY") from None


class Validator:
    def __init__(self, run_path, operator_index, expected_manifest_sha256, *, lab=None,
                 runtime_selection=None, runtime_selection_sha256=None):
        need(re.fullmatch(r"[0-9a-f]{64}", expected_manifest_sha256 or "") is not None)
        self.lab = lab if lab is not None else load_lab()
        self.path = canonical(run_path)
        need(hashlib.sha256((self.path / "manifest.json").read_bytes()).hexdigest()
             == expected_manifest_sha256, "VALIDATOR_RUN_PIN")
        if runtime_selection is None and runtime_selection_sha256 is None:
            self.run = self.lab.Run(self.path)
        else:
            self.run = self.lab.Run(self.path, runtime_selection=runtime_selection,
                                    runtime_selection_sha256=runtime_selection_sha256)
        need(self.run.manifest_hash == expected_manifest_sha256, "VALIDATOR_RUN_PIN")
        roster = self.run.manifest["validators"]
        need(len(roster) == 4 and type(operator_index) is int and 0 <= operator_index < 4)
        need(self.run.manifest.get("native_signing_guard_version") == 1
             and self.run.manifest.get("guarded_engine") is not None)
        need("native_peer_proxies" not in self.run.manifest,
             "VALIDATOR_PROXY_LIFECYCLE_UNSUPPORTED")
        self.operator = roster[operator_index]
        self.config = self.lab.read_json(self.path / self.operator["node_config"])
        self._validate_layout()

    def _validate_layout(self):
        own = self.operator["operator_id"]
        need(type(own) is str and re.fullmatch(r"v[0-9]{3}", own) is not None)
        base = self.path / "validators" / own
        for key, expected in {
            "database": base / "cec-data", "identity": base / "identity",
            "transport_key": base / "transport-key.bin", "metrics_token": base / "metrics-token",
            "engine_genesis": self.path / "engine-genesis.json",
            "native_observer": Path(self.run.binary("helper")), "profile_dir": self.path / "profile",
        }.items():
            need(self.config.get(key) == str(expected), "VALIDATOR_CONFIG_PATH")
        need(self.config["anchor_sync"]["guard_directory"] == str(base / "native-guard"),
             "VALIDATOR_CONFIG_PATH")
        authorization = self.run.manifest.get("pndr_local_authorization")
        if authorization:
            need(authorization == "pndr-local-authorization.json"
                 and self.config.get("pndr_local_authorization") == str(self.path / authorization))
        else:
            need("pndr_local_authorization" not in self.config)
        metadata = canonical(base).stat()
        need(metadata.st_uid == os.geteuid() and stat.S_IMODE(metadata.st_mode) == 0o700)
        self.private_api_parent = None
        private_root = self.run.manifest.get("private_api_unix_root")
        if private_root is None:
            need("private_api_unix" not in self.config, "VALIDATOR_PRIVATE_API_SELECTION")
        else:
            need(type(private_root) is str, "VALIDATOR_PRIVATE_API_SELECTION")
            root = canonical(private_root)
            need(not root.is_relative_to(self.path) and not self.path.is_relative_to(root),
                 "VALIDATOR_PRIVATE_API_SELECTION")
            for parent in (root, canonical(root / own)):
                observed = parent.stat()
                need(parent.is_dir() and observed.st_uid == os.geteuid()
                     and stat.S_IMODE(observed.st_mode) == 0o700, "VALIDATOR_PRIVATE_API_SELECTION")
            expected = root / own / "api.sock"
            need(self.config.get("private_api_unix") == str(expected)
                 and len(os.fsencode(expected)) < 108, "VALIDATOR_PRIVATE_API_SELECTION")
            self.private_api_parent = expected.parent

    def _pinned(self, relative):
        path = canonical(self.path / relative)
        need(path.is_relative_to(self.path) and path.is_file())
        expected = self.run.manifest["immutable_files_sha256"].get(relative)
        need(expected and self.lab.digest(path) == expected, "VALIDATOR_MOUNT_PIN")
        return path

    def mounts(self):
        """Return exact role inputs. Never bind the whole run or wallet tree.

        PNDR startup checks all peer config.toml bytes; each is projected alone.
        The host creates empty namespace parents and mounts only these entries.
        All runtime directories already belong to the original initializer.
        Missing databases/signing directories are refused, never recreated.
        """
        own = self.operator["operator_id"]
        base = f"validators/{own}"
        public = ["engine-genesis.json"] + ["profile/" + x for x in self.lab.PROFILE_FILES]
        public += [f"validators/{row['operator_id']}/comet-home/config/config.toml"
                   for row in self.run.manifest["validators"]]
        public += [f"{base}/comet-home/config/genesis.json", self.operator["node_config"]]
        authorization = self.run.manifest.get("pndr_local_authorization")
        if authorization:
            public.append(authorization)
        readonly = [self._pinned(relative) for relative in public]
        for role in ("node", "engine_guard", "helper"):
            path = canonical(self.run.binary(role))
            need(self.lab.digest(path) == self.run.binary_sha256(role))
            readonly.append(path)
        # These are private group inputs, despite being read-only mounts.
        for key in ("transport_key", "metrics_token"):
            path = private_file(self.config[key], 4096)
            need(path.parent == self.path / base, "VALIDATOR_PRIVATE_INPUT")
            readonly.append(path)
        for name in ("priv_validator_key.json", "node_key.json"):
            readonly.append(private_file(self._pinned(f"{base}/comet-home/config/{name}"), 16384))
        writable = [self.path / base / part for part in
                    ("cec-data", "identity", "comet-home/data", "native-guard")]
        for path in writable:
            need(path == Path(os.path.abspath(path)) and path.is_relative_to(self.path / base))
        if self.private_api_parent is not None:
            # Only this validator's dedicated public API parent is writable.
            # No transport actor receives the validator's other private mounts.
            writable.append(self.private_api_parent)
        return {"readonly_files": list(dict.fromkeys(map(str, readonly))),
                "writable_directories": list(map(str, writable)),
                "network": "existing_loopback", "inherited_fds": []}

    def prepare_directories(self):
        """Compatibility name for validation only; never creates missing state."""
        for item in self.mounts()["writable_directories"]:
            path = Path(item)
            private_tree(path, database=path.name == "cec-data")

    def private_identity_fingerprints(self):
        """Private duplicate-seed preflight input; NEVER include in status/export.

        Native/CEC cryptographic identity and history checks remain in the lab
        guard and actual DurableWriter open. These domainless hashes only catch
        accidental reuse of one seed across the independent role identities.
        """
        import json
        base = self.path / "validators" / self.operator["operator_id"]
        native = json.loads(private_file(base / "comet-home/config/priv_validator_key.json", 16384).read_bytes())
        key = base64.b64decode(native["priv_key"]["value"], validate=True)
        native_transport = json.loads(private_file(base / "comet-home/config/node_key.json", 16384).read_bytes())
        native_transport_key = base64.b64decode(native_transport["priv_key"]["value"], validate=True)
        transport = private_file(self.config["transport_key"], 4096).read_bytes()
        cec = private_file(base / "identity/cec-signing-key.bin", 32).read_bytes()
        need(len(key) == 64 and len(native_transport_key) == 64
             and len(transport) == 68 and transport[:4] == b"\x08\x01\x12\x40"
             and len(cec) == 32, "VALIDATOR_IDENTITY_ENCODING")
        result = {name: hashlib.sha256(seed).hexdigest() for name, seed in
                  (("native", key[:32]), ("native_transport", native_transport_key[:32]),
                   ("transport", transport[4:36]), ("cec", cec))}
        need(len(set(result.values())) == 4, "VALIDATOR_DUPLICATE_SIGNING_IDENTITY")
        return result

    def ports(self):
        import tomllib
        native = tomllib.loads(self._pinned(
            f"{self.operator['engine_home']}/config/config.toml").read_text())
        own_peer = self._transport_identity()
        matches = [row["address"] for row in self.config["routes"] if row["peer_id"] == own_peer]
        need(len(matches) == 1, "VALIDATOR_TRANSPORT_BIND")
        transport = matches[0]
        match = re.fullmatch(r"/ip4/(127(?:\.\d{1,3}){3})/tcp/(\d+)", transport)
        need(match is not None, "VALIDATOR_TRANSPORT_BIND")
        keys = ("abci_address", "engine_rpc") if self.private_api_parent is not None else (
            "api_address", "abci_address", "engine_rpc")
        values = [loopback_port(self.config[key]) for key in keys]
        values += [loopback_port(native["p2p"]["laddr"].removeprefix("tcp://")),
                   loopback_port(match[1] + ":" + match[2])]
        need(len(set(values)) == len(values), "VALIDATOR_PORT_CONFLICT")
        return values

    def _transport_identity(self):
        generated = self.lab.read_json(self._pinned("generated-public.json"))
        matches = [row["libp2p_peer_id"] for row in generated["validators"]
                   if row["operator_id"] == self.operator["operator_id"]]
        need(len(matches) == 1, "VALIDATOR_TRANSPORT_IDENTITY")
        return matches[0]

    def preflight_arguments(self):
        return [self.run.binary("node"), "--config", str(self.path / self.operator["node_config"]), "--preflight"]

    def launch_arguments(self, kind):
        need(kind in ("node", "engine"))
        return self.run.launch_arguments(self.operator, kind)

    def before_start(self, *, scope_empty):
        """Call with the run operation lock, before the supervised role starts."""
        need(callable(scope_empty) and scope_empty() is True, "VALIDATOR_SCOPE_NOT_EMPTY")
        self.run.require_reference_signing()
        self.prepare_directories()
        state = self.run.native_preflight(self.operator)
        self.private_identity_fingerprints()
        self.run.save_native_guard(self.operator, state, True, "before_owned_host_launch")
        return {"status": "PREPARED", "signing_history_checked": True}

    def after_stopped(self, process_records, *, scope_empty):
        """Caller first stops its authenticated scope, including observer children.

        scope_empty is a callable that checks the actual resource scope census;
        its positive result is required in addition to native PID identities.
        The caller retains those observations privately and holds operation.lock.
        """
        need(callable(scope_empty) and type(process_records) is list and len(process_records) >= 2)
        expected = {str(canonical(self.run.binary(role))) for role in ("node", "engine_guard")}
        need(expected <= {row.get("executable") for row in process_records})
        need(all(not process_alive(row) for row in process_records), "VALIDATOR_STILL_RUNNING")
        need(scope_empty() is True, "VALIDATOR_SCOPE_NOT_EMPTY")
        state = self.run.native_preflight(self.operator)
        self.run.save_native_guard(self.operator, state, False, "observed_owned_host_stop")
        return {"status": "STOPPED", "signing_history_preserved": True}

    def before_rejoin(self, *, scope_empty):
        """No initialize/create/reset path: reopen the original retained state."""
        # The retained lab guard survives controller/CLI exit. Its native
        # preflight requires exact state/journal equality when signing is false.
        guard = self.lab.read_json(self.run.guard_path(self.operator))
        need(guard.get("engine_may_have_signed") is False
             and guard.get("event") == "observed_owned_host_stop",
             "VALIDATOR_REJOIN_REQUIRES_OBSERVED_STOP")
        return self.before_start(scope_empty=scope_empty)

    def public_status(self):
        return {"role": "validator", "configured": True,
                "signing_history": "GUARDED_RETAINED", "public_network_admission": False}
