#!/usr/bin/env python3
"""Regression checks on BTLEAdvFixup/kern_start.cpp -btleadvswirk locking and fast paths.

Verifies:
- matchSnapshot / AES-128 RPA matching never runs while lengthLock is held
- rewriteCompletion skips acquiring lengthLock when !patchIrkList && !delayed->lengthWrapped
- swConnRewrote checks buffer->writeBytes(0, event, size) == size before bumping counter
- table-full add settles marker with 0x07 (Memory Capacity Exceeded) and bumps BTLEAdvSwIrkFull
"""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
src = (root / "BTLEAdvFixup/kern_start.cpp").read_text()

def extract(sig: str) -> str:
    pos = 0
    while True:
        start = src.index(sig, pos)
        semi = src.find(";", start)
        brace = src.find("{", start)
        if brace != -1 and (semi == -1 or brace < semi):
            break
        pos = start + len(sig)
    depth = 0
    for i in range(start, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[start:i + 1]
    raise RuntimeError(f"failed to extract {sig}")

rc = extract("static void rewriteCompletion(")

# 1. No observeAdvEvent or matchRpa under lengthLock in rewriteCompletion.
assert "observeAdvEvent(" not in rc, "observeAdvEvent must not be called in rewriteCompletion (use unlocked matchSnapshot)"
assert "matchSnapshot(" in rc
# Every matchSnapshot call in rewriteCompletion must happen when lengthLock is NOT held.
lock_depth = 0
for line in rc.splitlines():
    if "IOSimpleLockLock(lengthLock)" in line:
        lock_depth += 1
    if "matchSnapshot(" in line:
        assert lock_depth == 0, f"matchSnapshot called while lengthLock held: {line}"
    if "IOSimpleLockUnlock(lengthLock)" in line:
        lock_depth -= 1
        assert lock_depth >= 0

# 2. Fast-path: default -btleadv (!patchIrkList && !delayed->lengthWrapped) skips lengthLock.
assert "if (patchIrkList || delayed->lengthWrapped)" in rc
assert "bool look = delayed->lengthWrapped || ((patchScanning || patchSwIrk) && status == kIOReturnSuccess);" in rc

# 3. swConnRewrote checks writeBytes return value before bumping BTLEAdvSwIrkConnRewrites.
assert "if (buffer->writeBytes(0, event, size) == size)" in rc

# 4. Table-full handling and kIrkClear FAL cleanup in sendIrkTranslation.
sit = extract("static IOReturn sendIrkTranslation(")
assert "settleIrkMarker(irkQueue, slot, 0x07, BTLEAdv::kOpReadLocalVersion)" in sit
assert 'noteHook("BTLEAdvSwIrkFull", bumpCounter(swIrkFull))' in sit
assert sit.index("snapshotFalRpas(") < sit.index("swIrkTable.clear();")

# 5. FAL add uses prepareFalAdd / commitFalAdd and gates clearFalEntry on removedOld.
pdr = extract("static IOReturn patched_device_request(")
assert "swIrkTable.prepareFalAdd(" in pdr
assert "swIrkTable.commitFalAdd(" in pdr
assert "else if (needRemoveOld && removedOld)" in pdr

print("btleadv_swirk_locking: unlocked AES-128, fast-path lock skip, FAL state machine, table-full passed")
