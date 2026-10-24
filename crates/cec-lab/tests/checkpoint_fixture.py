"""Current binary checkpoint fixtures for structural tests, never authentication."""
import importlib.util
from pathlib import Path
import struct

_path = Path(__file__).resolve().parents[3] / "scripts/cec_checkpoints.py"
_spec = importlib.util.spec_from_file_location("current_checkpoint_fixture_decoder", _path)
cp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cp)


def replay(state="7", root="8", tree_size=2, engine="9"):
    return cp.Replay(bytes.fromhex(state * 64), bytes.fromhex(root * 64), tree_size,
                     bytes.fromhex(engine * 64))


def checkpoint(height=1, block=b"public-block", commit=b"public-commit", metadata=None):
    return cp.Checkpoint(height, block, commit, replay() if metadata is None else metadata)


def page(records, next_height, tip_height):
    return cp.Page(tuple(records), next_height, tip_height)


def frame(request, records=(), *, next_height=0, tip_height=0, code=None):
    """Author the sole current wire format; malformed tests mutate its bytes."""
    kind = 1 if request["operation"] == "get_checkpoint" else 2
    if code is not None:
        return struct.pack(">8sBBHHHQQ", b"CECCHK1\0", kind, 1, 0, cp.CODES.index(code), 0, 0, 0)
    raw = bytearray(struct.pack(">8sBBHHHQQ", b"CECCHK1\0", kind, 0, len(records), 0, 0,
                                next_height, tip_height))
    for row in records:
        raw.extend(struct.pack(">QII", row.height, len(row.block), len(row.commit)))
        raw.extend(row.replay.state_hash)
        raw.extend(row.replay.root)
        raw.extend(struct.pack(">Q", row.replay.tree_size))
        raw.extend(row.replay.engine_block_hash)
        raw.extend(row.block)
        raw.extend(row.commit)
    return bytes(raw)
