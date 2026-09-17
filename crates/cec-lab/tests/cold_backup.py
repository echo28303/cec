"""Test-only stopped whole-run copy/restore primitives; no process launcher.

The independent owner-only inventory is outside source and backup. Restoration
is latest-state at the exact original path, with no intervening signing. It does
not detect coordinated rollback of every trusted copy and is not a recovery CLI.
All paths and copied histories are private. Callers must not export inventories.
"""
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import struct

MAX_COPY_BYTES = 8 * 1024**3
RESERVE_BYTES = 16 * 1024**3
MAX_FILES = 20000
MAX_JOURNAL = 64 * 1024**2
FAMILIES = ["meta", "tx", "reserve_history", "reserve_votes", "certified_owner", "rc",
            "publish_votes", "receipts", "checkpoint_spends", "checkpoint_tx", "commitments",
            "tree_state", "checkpoint_blocks", "prepared", "outbox", "evidence"]
FAST_FAMILIES = ["tx", "reserve_history", "reserve_votes", "certified_owner", "rc",
                 "publish_votes", "receipts", "outbox", "evidence"]


class BackupFailure(Exception):
    pass


def require(value, code):
    if not value:
        raise BackupFailure(code)


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "DUPLICATE_JSON_FIELD")
        result[key] = value
    return result


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)+"\n").encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_new(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())
    sync_directory(path.parent)


def private(path, directory=False):
    info = path.lstat()
    require(path.resolve(strict=True) == path and info.st_uid == os.getuid() and info.st_mode & 0o077 == 0,
            "OWNER_ONLY_CANONICAL_PATH")
    require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
            "REGULAR_SINGLE_LINK_OR_DIRECTORY_REQUIRED")
    return info


def read(path, maximum):
    before = private(path)
    require(before.st_size <= maximum, "PRIVATE_INPUT_BOUND")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        require(stat.S_ISREG(opened.st_mode) and opened.st_nlink == 1
                and (opened.st_dev, opened.st_ino) == (before.st_dev, before.st_ino), "PRIVATE_FILE_CHANGED")
        raw = stream.read(maximum+1)
        after = os.fstat(stream.fileno())
    require(len(raw) == before.st_size and (before.st_size, before.st_mtime_ns) == (after.st_size, after.st_mtime_ns),
            "PRIVATE_FILE_CHANGED")
    return raw


@contextlib.contextmanager
def file_lock(path):
    before = private(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        actual = os.fstat(fd)
        require(stat.S_ISREG(actual.st_mode) and actual.st_nlink == 1
                and (before.st_dev,before.st_ino) == (actual.st_dev,actual.st_ino), "LOCK_FILE_CHANGED")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def stopped(run):
    """Do not trust a stored terminal flag to establish kernel absence."""
    rows = run.processes()
    require(len(rows) <= 1000, "PROCESS_HISTORY_BOUND")
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    for row in rows:
        require(type(row.get("pid")) is int and row["pid"] > 1
                and isinstance(row.get("start_ticks"), str), "COMPLETE_PROCESS_RECORD_REQUIRED")
        if row["boot_id"] != boot:
            continue
        try:
            fields = Path(f"/proc/{row['pid']}/stat").read_text().rsplit(")", 1)[1].split()
            require(fields[19] != row["start_ticks"], "LIVE_COPY_REFUSED")
        except FileNotFoundError:
            pass
    return rows


def lock_paths(run):
    paths = [Path("operation.lock")]
    for node in run.manifest["validators"]:
        base = Path("validators")/node["operator_id"]
        paths += [base/"identity/cec-continuity.bin", Path(node["native_guard_directory"])/"owner.lock",
                  Path(node["engine_home"])/"config/priv_validator_key.json"]
    for path in sorted((run.path/"keyrings").glob("*/writer.lock")):
        paths.append(path.relative_to(run.path))
    require(len(paths) <= 128, "LOCK_COUNT_BOUND")
    return paths


def domain(label, fields):
    h = hashlib.sha256(label)
    for field in fields:
        h.update(struct.pack("<Q",len(field)))
        h.update(field)
    return h.digest()


class Cursor:
    def __init__(self, raw):
        self.raw, self.offset = raw, 0
    def take(self, size):
        require(0 <= size <= len(self.raw)-self.offset, "PRIVATE_FRAME_TRUNCATED")
        out=self.raw[self.offset:self.offset+size]; self.offset+=size
        return out
    def number(self, form):
        return struct.unpack(form,self.take(struct.calcsize(form)))[0]
    def blob(self):
        n=self.number("<I");require(n<=MAX_JOURNAL,"PRIVATE_BLOB_BOUND")
        return self.take(n)
    def finish(self):
        require(self.offset==len(self.raw),"PRIVATE_FRAME_TRAILING")


def cec_journal(path):
    """Read-only exact framing/reconstructed rows; no repair or signing authority.

    The separate fixture helper reopens the production writer only after this
    complete/pending-free check, verifies its full DB/ledger and requires this
    file's hash unchanged. Do not use this parser to admit a payment or sign.
    """
    raw=read(path,MAX_JOURNAL); cursor=Cursor(raw)
    require(cursor.take(16)==b"CEC-CONTINUITY1\0", "CEC_HEADER")
    identity=cursor.take(64); seq=0; tip=bytes(32); pending=None; image={}; frames=0
    while cursor.offset<len(raw):
        n=cursor.number("<I");require(9<=n<=MAX_JOURNAL,"CEC_FRAME_BOUND")
        body=cursor.take(n);checksum=cursor.take(32);frames+=1
        require(frames<=131072 and domain(b"CEC-GUARD-FRAME-1",[body])==checksum,"CEC_FRAME_CHECKSUM_OR_BOUND")
        record=Cursor(body);kind=record.number("<B");current=record.number("<Q")
        if kind==1:
            require(pending is None and current==seq+1,"CEC_PREPARE_SEQUENCE")
            previous=record.take(32); event_hash=record.take(32); rows=record.blob();record.finish()
            require(previous==tip and domain(b"CEC-GUARD-EVENT-1",[struct.pack("<Q",current),previous,rows])==event_hash,
                    "CEC_EVENT_HASH")
            values=Cursor(rows);require(values.number("<B")==1,"CEC_ROWS_VERSION")
            count=values.number("<I");require(count<=1000000 and count<=len(rows)//9,"CEC_ROWS_BOUND")
            batch=[]
            for _ in range(count):
                family=values.number("<B");require(family<len(FAMILIES),"CEC_COLUMN_FAMILY")
                batch.append(((FAMILIES[family],values.blob()),values.blob()))
            values.finish();pending=(current,event_hash,batch)
        elif kind==2:
            commit_hash=record.take(32);record.finish()
            require(pending is not None and pending[:2]==(current,commit_hash),"CEC_COMMIT_SEQUENCE")
            image.update(pending[2]);seq,tip=current,commit_hash;pending=None
        else:
            raise BackupFailure("CEC_UNKNOWN_RECORD")
    require(seq>0 and pending is None,"CEC_INCOMPLETE_INTENT_NO_RECOVERY")
    image[("meta",b"continuity")]=b"\x01"+struct.pack("<Q",seq)+tip
    family_hashes={}
    for family in FAMILIES:
        rows=sorted((key,value) for (name,key),value in image.items() if name==family)
        body=b"".join(struct.pack("<I",len(k))+k+struct.pack("<I",len(v))+v for k,v in rows)
        family_hashes[family]={"rows":len(rows),"sha256":sha(body)}
    counters={name:int.from_bytes(image[("meta",name.encode())],"little")
              for name in ["reserve_count","reserve_budget","signing_halted"]}
    return {"sha256":sha(raw),"bytes":len(raw),"sequence":seq,"identity_sha256":sha(identity),
            "families":family_hashes,"counters":counters,"image":image}


def native_complete(run, node):
    """Eligibility framing only; unchanged native guard validates all semantics."""
    home=run.path/node["engine_home"]; guard=run.path/node["native_guard_directory"]
    raw=read(guard/"journal.bin",MAX_JOURNAL);cursor=Cursor(raw)
    seq=0;tip="00"*32;pending=None;expected=None;bound=None
    while cursor.offset<len(raw):
        n=cursor.number(">I");require(0<n<=65536 and seq<131072,"NATIVE_FRAME_BOUND")
        body=cursor.take(n);checksum=cursor.take(32)
        require(hashlib.sha256(body).digest()==checksum,"NATIVE_JOURNAL_CHECKSUM")
        row=json.loads(body,object_pairs_hook=pairs);seq+=1
        require(set(row)=={"sequence","previous","kind","data"} and row["sequence"]==seq and row["previous"]==tip,
                "NATIVE_JOURNAL_SEQUENCE")
        data=row["data"];kind=row["kind"]
        if kind=="CREATE":
            require(seq==1 and data["home"]==str(home) and data["guard_directory"]==str(guard),"NATIVE_IDENTITY_PATH")
            require(data["key_sha256"]==sha(read(home/"config/priv_validator_key.json",65536))
                    and data["node_key_sha256"]==sha(read(home/"config/node_key.json",65536)),"NATIVE_IDENTITY_KEYS")
            expected=bytes.fromhex(data["initial_state_hex"])
        elif kind=="BIND":
            require(seq==2 and expected is not None,"NATIVE_BIND_SEQUENCE")
            require(data["run_id"]==run.manifest["run_id"] and data["cec_config_hash"]==run.manifest["config_hash_hex"]
                    and data["genesis_sha256"]==run.manifest["engine_genesis_sha256"]
                    and data["native_config_sha256"]==sha(read(home/"config/config.toml",1024*1024)),"NATIVE_BOUND_CONTEXT")
            bound=data
        elif kind=="PREPARE":
            require(bound is not None and pending is None and data["previous_state_sha256"]==sha(expected),"NATIVE_PREPARE")
            pending=seq
        elif kind in ["COMMIT","REJECT"]:
            require(pending is not None and data["intent_sequence"]==pending,"NATIVE_RESULT_SEQUENCE")
            if kind=="COMMIT":
                expected=bytes.fromhex(data["native_state_hex"])
            else:
                require(data["state_sha256"]==sha(expected),"NATIVE_REJECT_STATE")
            pending=None
        else:
            raise BackupFailure("NATIVE_UNKNOWN_RECORD")
        tip=checksum.hex()
    require(bound is not None and pending is None,"NATIVE_INCOMPLETE_INTENT_NO_RECOVERY")
    require(read(home/"data/priv_validator_state.json",65536)==expected,"NATIVE_STATE_JOURNAL_MISMATCH")
    return {"journal_sha256":sha(raw),"journal_bytes":len(raw),"records":seq,"state_sha256":sha(expected),
            "scope":"complete hash-linked framing/context/state equality; production native signer verifies signatures/HRS on restart"}


def inventory(root):
    root=Path(root);private(root,True);result=[];total=0
    paths=[root]
    for path in root.rglob("*"):
        require(len(paths)<MAX_FILES and len(path.relative_to(root).parts)<=32,"SNAPSHOT_FILE_OR_DEPTH_BOUND")
        paths.append(path)
    paths.sort()
    for path in paths:
        metadata=path.lstat();directory=stat.S_ISDIR(metadata.st_mode);private(path,directory)
        row={"path":str(path.relative_to(root)),"kind":"directory" if directory else "file",
             "mode":stat.S_IMODE(metadata.st_mode),"size":0,"sha256":None}
        if not directory:
            total+=metadata.st_size;require(total<=MAX_COPY_BYTES,"SNAPSHOT_BYTE_BOUND")
            h=hashlib.sha256();fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,"rb",buffering=0) as stream:
                before=os.fstat(stream.fileno())
                require(stat.S_ISREG(before.st_mode) and before.st_nlink==1
                        and (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns)
                            ==(metadata.st_dev,metadata.st_ino,metadata.st_size,metadata.st_mtime_ns),"SNAPSHOT_FILE_CHANGED")
                consumed=0
                while piece:=stream.read(min(65536,before.st_size-consumed+1)):
                    consumed+=len(piece)
                    require(consumed<=before.st_size,"SNAPSHOT_FILE_GREW")
                    h.update(piece)
                after=os.fstat(stream.fileno())
            require(consumed==before.st_size
                    and (before.st_size,before.st_mtime_ns)==(after.st_size,after.st_mtime_ns),"SNAPSHOT_FILE_CHANGED")
            row.update(size=before.st_size,sha256=h.hexdigest())
        result.append(row)
    return {"schema":"cec-private-cold-inventory-v0","bytes":total,"entries":result}


class CopyBudget:
    def __init__(self):self.bytes=0
    def reserve(self, size, parent):
        require(size<=MAX_COPY_BYTES-self.bytes,"TOTAL_COPY_BYTE_BOUND")
        stats=os.statvfs(parent)
        require(stats.f_bavail*stats.f_frsize>=2*size+RESERVE_BYTES,"COPY_SPACE_RESERVE")
        self.bytes+=size


def copy_tree(source, destination, expected, budget):
    require(not destination.exists() and not destination.is_symlink(),"COPY_REQUIRES_ABSENT_DESTINATION")
    private(destination.parent,True)
    require(inventory(source)==expected,"SOURCE_CHANGED_BEFORE_COPY")
    budget.reserve(expected["bytes"],destination.parent)
    destination.mkdir(mode=0o700)
    directories=[]
    for entry in expected["entries"]:
        target=destination/entry["path"]
        if entry["kind"]=="directory":
            if entry["path"]!=".":target.mkdir(mode=0o700)
            directories.append((target,entry["mode"]))
        else:
            fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            h=hashlib.sha256();size=0
            with os.fdopen(fd,"wb") as output:
                source_fd=os.open(source/entry["path"],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
                with os.fdopen(source_fd,"rb") as input_file:
                    opened=os.fstat(input_file.fileno())
                    require(stat.S_ISREG(opened.st_mode) and opened.st_nlink==1,"COPY_SOURCE_REGULAR")
                    while piece:=input_file.read(65536):
                        size+=len(piece);require(size<=entry["size"],"COPY_SOURCE_GREW")
                        output.write(piece);h.update(piece)
                require(size==entry["size"] and h.hexdigest()==entry["sha256"],"COPY_SOURCE_CONTENT_CHANGED")
                output.flush();os.fchmod(output.fileno(),entry["mode"]);os.fsync(output.fileno())
    for path,mode in reversed(directories):
        path.chmod(mode);sync_directory(path)
    sync_directory(destination.parent)
    require(inventory(destination)==expected and inventory(source)==expected,"COPIED_INVENTORY_MISMATCH")


class ColdTransaction:
    """Hold external, operation, native, CEC and wallet locks across the copy.

    Interrupted restore retains original/backup/staging and never repairs them.
    Only a complete successful exit permits the caller to start the original path.
    """
    def __init__(self, run, control, budget):
        self.run,self.control,self.budget=run,control,budget
        self.stack=contextlib.ExitStack();self.expected=None;self.trust=None
        self.original=run.path;self.backup=control/"latest-backup"
    def __enter__(self):
        require(not self.control.exists() and self.control.parent.resolve(strict=True)==self.control.parent
                and not self.control.is_relative_to(self.original) and not self.original.is_relative_to(self.control),"NEW_EXTERNAL_CONTROL_REQUIRED")
        private(self.control.parent,True);self.control.mkdir(mode=0o700)
        write_new(self.control/"operation.lock",b"")
        write_new(self.control/"CONTROL-SENTINEL.json",encoded({"schema":"cec-test-cold-control-v0",
                  "run_id":self.run.manifest["run_id"],"manifest_sha256":self.run.manifest_hash,"original_path":str(self.original)}))
        try:
            self.stack.enter_context(file_lock(self.control/"operation.lock"))
            self.stack.enter_context(file_lock(self.original/"operation.lock"))
            stopped(self.run)
            for relative in lock_paths(self.run)[1:]:self.stack.enter_context(file_lock(self.original/relative))
            for node in self.run.manifest["validators"]:
                native_complete(self.run,node)
                cec_journal(self.original/"validators"/node["operator_id"]/"identity/cec-continuity.bin")
            return self
        except BaseException:
            self.stack.close();raise
    def __exit__(self,*args):return self.stack.__exit__(*args)
    def capture(self):
        require(self.expected is None,"ONE_SNAPSHOT_ONLY")
        self.expected=inventory(self.original)
        raw=encoded(self.expected);require(len(raw)<=16*1024*1024,"PRIVATE_INVENTORY_BOUND")
        write_new(self.control/"trusted-inventory.json",raw)
        self.trust={"schema":"cec-test-trusted-cold-copy-v0","run_id":self.run.manifest["run_id"],
            "manifest_sha256":self.run.manifest_hash,"original_path":str(self.original),"inventory_sha256":sha(raw),
            "no_intervening_signing":"operation/private-writer locks retained from stopped check through restore"}
        write_new(self.control/"trusted-record.json",encoded(self.trust))
        copy_tree(self.original,self.backup,self.expected,self.budget)
        self.validate(self.backup,self.original)
    def validate(self, candidate, destination):
        require(self.trust is not None and destination==self.original,"RELOCATION_REFUSED")
        require(read(self.control/"trusted-record.json",65536)==encoded(self.trust),"EXTERNAL_TRUST_RECORD_CHANGED")
        raw=read(self.control/"trusted-inventory.json",16*1024*1024)
        require(sha(raw)==self.trust["inventory_sha256"] and raw==encoded(self.expected),"EXTERNAL_INVENTORY_CHANGED")
        require(inventory(candidate)==self.expected,"BACKUP_INVENTORY_MISMATCH")
    def restore(self):
        self.validate(self.backup,self.original);stopped(self.run)
        require(inventory(self.original)==self.expected,"SIGNING_OR_CHANGE_AFTER_SNAPSHOT")
        stage=self.control/"restore-staging";old=self.control/"quarantined-original"
        require(not old.exists() and self.original.parent.stat().st_dev==self.control.stat().st_dev,"RESTORE_SAME_FILESYSTEM_ABSENT_TARGET")
        copy_tree(self.backup,stage,self.expected,self.budget)
        # Old locked inodes move into quarantine. Lock the copied writer inodes
        # before their directory becomes the sole supported original path.
        for relative in lock_paths(self.run):self.stack.enter_context(file_lock(stage/relative))
        self.validate(stage,self.original)
        require(inventory(self.original)==self.expected,"SOURCE_CHANGED_BEFORE_QUARANTINE")
        write_new(self.control/"restore-intent.json",encoded({"original":str(self.original),"quarantine":str(old),
            "staging":str(stage),"inventory_sha256":self.trust["inventory_sha256"]}))
        os.rename(self.original,old);sync_directory(self.original.parent);sync_directory(self.control)
        os.rename(stage,self.original);sync_directory(self.original.parent);sync_directory(self.control)
        self.validate(self.original,self.original)
        write_new(self.control/"restore-complete.json",encoded({"status":"RESTORED_EXACT_ORIGINAL_PATH",
            "inventory_sha256":self.trust["inventory_sha256"],"copied_bytes":self.budget.bytes}))
        return {"status":"RESTORED_EXACT_ORIGINAL_PATH","inventory_sha256":self.trust["inventory_sha256"],
                "snapshot_bytes":self.expected["bytes"],"snapshot_entries":len(self.expected["entries"]),"copied_bytes":self.budget.bytes}
