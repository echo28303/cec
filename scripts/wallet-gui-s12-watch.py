#!/usr/bin/env python3
"""Collect independent observations for one S12 desktop fixture."""

import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import stat
import subprocess
import sys
import time


SCRIPTS = Path(__file__).resolve().parent
CHECKOUT = SCRIPTS.parent
spec = importlib.util.spec_from_file_location(
    "s12_native_operator", SCRIPTS / "w21-s12-local-operator.py",
)
operator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(operator)
need, read, save, digest = operator.need, operator.read, operator.save, operator.digest


def matches_snapshot(projection, facts):
    health = projection["health"]
    if health is None:
        return False
    observed = health["chain"]["observed"]
    signer = health["signer"]["current"]
    writer = health["financial"]
    return (bool(observed) and bool(signer) and facts["joined_journal_read"]
            and observed["height"] == writer["writer_height"] == str(facts["writer"]["height"])
            and observed["state"] == writer["writer_state"] == facts["writer"]["state_hash_hex"]
            and writer["durable_sequence"] == str(facts["writer"]["durable_sequence"])
            and signer["journal_tip"] == facts["tail"])


def bracket(request, complete, before, after, namespace, metadata_absent):
    same_scope = all(request[name] == complete[name] for name in ("generation", "context", "app"))
    need(same_scope, "S12_WATCH_CROSSED_PASSIVE_SCOPE")
    need(metadata_absent, "S12_WATCH_METADATA_ALREADY_EFFECTIVE")
    first, second = complete["first"], complete["second"]
    same_cut = complete["same_cut"]
    matched = (same_cut and before == after
               and matches_snapshot(first, before) and matches_snapshot(second, after)
               and first["health"]["chain"]["observed"]["block"]
               == second["health"]["chain"]["observed"]["block"])
    return {
        "result": "PASS" if matched else "REOBSERVE",
        "before": before, "after": after, "same_wallet_scope": same_scope,
        "same_application_cut": same_cut, "namespace": namespace,
        "effective_metadata_marker_absent": metadata_absent,
    }


class Observer:
    def __init__(self, args, auditor):
        ready = args.ready.resolve(strict=True)
        need(digest(ready) == args.ready_sha256, "S12_WATCH_READY_DIGEST")
        self.receipt = read(ready)
        self.wallet = ready.parent
        self.root = Path(self.receipt["operator_root"])
        need(ready.name == "desktop-ready.json"
             and self.wallet == CHECKOUT / ".local/s12" / self.root.name
             and self.root == CHECKOUT / ".local/dpos-s01" / self.root.name,
             "S12_WATCH_PAIRED_FIXTURE_ROOTS")
        for directory in (self.wallet, self.root):
            info = directory.lstat()
            need(directory.resolve(strict=True) == directory and stat.S_ISDIR(info.st_mode)
                 and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0,
                 "S12_WATCH_PRIVATE_DIRECTORY")
        need(all(self.receipt[f"{kind}_namespace"] == os.readlink(f"/proc/self/ns/{kind}")
                 for kind in ("user", "net")), "S12_WATCH_CROSSED_NAMESPACE")
        pid = self.receipt["pid"]
        need(type(pid) is int and pid > 1, "S12_WATCH_CONTROLLER_ID")
        self.controller = Path("/proc") / str(pid)
        need(self.receipt["boot_id"] == Path("/proc/sys/kernel/random/boot_id").read_text().strip()
             and self.current(), "S12_WATCH_CONTROLLER_IDENTITY")
        self.net = str(Path("/proc/self/ns/net").stat().st_ino)
        self.auditor = auditor.fileno()
        info = os.fstat(self.auditor)
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
             and stat.S_IMODE(info.st_mode) == 0o500
             and hashlib.file_digest(auditor, "sha256").hexdigest() == args.auditor_sha256,
             "S12_WATCH_AUDITOR_DIGEST")
        selection = Path(self.receipt["selection"])
        need(selection == self.wallet / "desktop-selection.json"
             and digest(selection) == self.receipt["selection_sha256"], "S12_WATCH_SELECTION_DIGEST")
        self.selection = read(selection)
        self.manifest = digest(self.root / "s12-operator.json")
        need(self.selection["operator_root"] == str(self.root)
             and self.selection["wallet_root"] == str(self.wallet)
             and self.manifest == self.selection["operator_manifest_sha256"], "S12_WATCH_INSTALLATION")
        self.live = operator.s01.Live(self.root, self.wallet)
        self.journal = self.live.role_home(operator.MANAGED) / "guard/journal.bin"

    def current(self):
        try:
            fields = (self.controller / "stat").read_text().rsplit(")", 1)[1].split()
        except FileNotFoundError:
            return False
        return fields[0] != "Z" and int(fields[19]) == self.receipt["start_ticks"]

    def wait(self, filename, *, needs_live=True):
        path = self.wallet / filename
        while not path.is_file():
            need(not any((self.wallet / marker).exists() for marker in (
                "fixture-abort.json", "desktop-aborted.json",
            )), f"S12_WATCH_ABORTED_BEFORE_{filename}")
            need(not needs_live or self.current(), f"S12_WATCH_CONTROLLER_EXITED_BEFORE_{filename}")
            time.sleep(0.1)
        return path

    def audit(self, command, output, *options):
        subprocess.run([
            sys.executable, "-B", SCRIPTS / "wallet-gui-s12-audit.py", command,
            "--net-namespace-inode", self.net, "--root", self.root,
            "--output", self.wallet / output, *options,
        ], check=True)

    def stop(self, marker, output, form, compare=None):
        options = [form, "--custody", self.wallet / "custody", "--stop", marker]
        if compare is not None:
            options.extend(("--compare", self.wallet / compare))
        self.audit("stopped", output, *options)

    def read_originals(self, option):
        subprocess.run([
            f"/proc/self/fd/{self.auditor}", self.root, self.wallet, self.manifest, option,
        ], pass_fds=(self.auditor,), check=True)

    def snapshot(self):
        facts = operator.passive_cut(self.live)
        fd = os.open(self.journal, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            tail = os.pread(fd, 32, os.fstat(fd).st_size - 32)
        finally:
            os.close(fd)
        same_file = facts["journal_identity"] == operator.s10.file_identity(self.journal)
        return facts | {"tail": tail.hex(), "joined_journal_read": same_file and len(tail) == 32}

    def passive(self):
        attempt = 1
        while True:
            name = f"passive-{attempt:02d}"
            request = read(self.wait(f"desktop-{name}-request.json"))
            before = self.snapshot()
            save(self.wallet / f"{name}-before.json", before)
            complete = read(self.wait(f"desktop-{name}-complete.json"))
            after = self.snapshot()
            result = bracket(request, complete, before, after, self.receipt["net_namespace"],
                             not (self.wallet / "desktop-metadata.json").exists())
            save(self.wallet / f"{name}-audit.json", result)
            if result["result"] == "PASS":
                return
            attempt += 1

    def run(self):
        self.audit("endpoints", "independent-endpoints-before-enable.json")
        self.passive()
        metadata = read(self.wait("desktop-metadata.json"))["effective"]
        need(metadata["status"] == "effective" and metadata["id"]["pool"] == self.selection["pool"]
             and metadata["administrator"] == self.selection["administrator"]
             and metadata["feeAtoms"] == "0", "S12_WATCH_CROSSED_METADATA")
        save(self.wallet / "audit-public-request.json", {
            "accepted_height": int(metadata["effectiveHeight"]),
            "pool": metadata["id"]["pool"], "transaction": metadata["transaction"],
        })
        self.read_originals("--audit-public")

        first = "initial-stop-audit.json"
        last = "final-stop-audit.json"
        self.stop(self.wait("desktop-stopped.json"), first, "--projected")
        final = self.wait("desktop-final-stopped.json")
        self.wait("desktop-closed.json")
        self.stop(final, last, "--projected")
        self.wait("desktop-cold-complete.json", needs_live=False)
        self.stop(final, "cold-stop-audit.json", "--projected", compare=last)
        save(self.wallet / "audit-stop-originals-request.json", {
            "first": read(self.wallet / first)["original"],
            "last": read(self.wallet / last)["original"],
        })
        self.read_originals("--audit-stop-originals")
        self.stop(self.wallet / "audit-stop-originals-result.json", "cold-exact-stop-audit.json",
                  "--cold-last", compare=last)
        while self.current() and not (self.wallet / "result.json").is_file():
            time.sleep(0.5)
        self.audit("endpoints", "independent-endpoints-final.json")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ready", type=Path, required=True)
    parser.add_argument("--ready-sha256", required=True)
    parser.add_argument("--auditor", type=Path, required=True)
    parser.add_argument("--auditor-sha256", required=True)
    args = parser.parse_args()
    descriptor = os.open(args.auditor, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(descriptor, "rb") as auditor:
        Observer(args, auditor).run()


if __name__ == "__main__":
    main()
