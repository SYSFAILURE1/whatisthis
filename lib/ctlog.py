from __future__ import annotations
from typing import List, Tuple

# RFC6962 Merkle Tree Hash (MTH)
# leaf_hash = SHA256(0x00 || leaf)
# node_hash = SHA256(0x01 || left || right)

import hashlib

def _h(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()

def leaf_hash(leaf: bytes) -> bytes:
    return _h(b"\x00" + leaf)

def node_hash(left: bytes, right: bytes) -> bytes:
    return _h(b"\x01" + left + right)

def largest_power_of_two_less_than(n: int) -> int:
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k

def _mth_raw(leaves: List[bytes]) -> bytes:
    # Build MTH directly. Used by server for checkpointing; clients should not need leaves.
    if not leaves:
        return b"\x00" * 32
    level = [leaf_hash(x) for x in leaves]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            if i + 1 == len(level):
                nxt.append(level[i])
            else:
                nxt.append(node_hash(level[i], level[i+1]))
        level = nxt
    return level[0]

def mth_hex(leaves: List[bytes]) -> str:
    return _mth_raw(leaves).hex()

def inclusion_proof(leaves: List[bytes], index: int) -> List[bytes]:
    """Returns audit path hashes (siblings) for leaf at index, using RFC6962 domain separation."""
    if index < 0 or index >= len(leaves):
        raise IndexError("index out of range")
    level = [leaf_hash(x) for x in leaves]
    idx = index
    proof: List[bytes] = []
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i+1] if i+1 < len(level) else None
            if right is None:
                nxt.append(left)
                if i == idx:
                    idx = len(nxt) - 1
                continue
            nxt.append(node_hash(left, right))
            if i == idx:
                proof.append(right)
                idx = len(nxt) - 1
            elif i + 1 == idx:
                proof.append(left)
                idx = len(nxt) - 1
        level = nxt
    return proof

def verify_inclusion(index: int, tree_size: int, leaf: bytes, proof: List[bytes], expected_root: bytes) -> bool:
    """Proof-only inclusion verification (RFC6962-style)."""
    if tree_size <= 0 or index < 0 or index >= tree_size:
        return False
    # Build hash up the path guided by index bits; proof ordering corresponds to ascent.
    h = leaf_hash(leaf)
    idx = index
    size = tree_size
    for sib in proof:
        if idx % 2 == 1:
            h = node_hash(sib, h)
        elif idx < size - 1:
            h = node_hash(h, sib)
        # move up
        idx //= 2
        size = (size + 1) // 2
    return h == expected_root

def consistency_proof(leaves: List[bytes], m: int, n: int) -> List[bytes]:
    """Server-side consistency proof generation (reference; requires leaves)."""
    if m < 0 or n < 0 or m > n or n > len(leaves):
        raise ValueError("invalid sizes")
    if m == 0 or m == n:
        return []
    return _consistency(leaves[:n], m, n)

def _consistency(leaves_n: List[bytes], m: int, n: int) -> List[bytes]:
    if m == n:
        return []
    k = largest_power_of_two_less_than(n)
    if m <= k:
        # proof = consistency(left, m, k) + [hash(right)]
        right = _mth_raw(leaves_n[k:n])
        return _consistency(leaves_n[0:k], m, k) + [right]
    else:
        # proof = [hash(left)] + consistency(right, m-k, n-k)
        left = _mth_raw(leaves_n[0:k])
        return [left] + _consistency(leaves_n[k:n], m - k, n - k)

def verify_consistency(m: int, n: int, old_root: bytes, new_root: bytes, proof: List[bytes]) -> bool:
    """Proof-only consistency verification (RFC6962-style).
    
    This verifies that the tree of size m is a prefix of the tree of size n.
    """
    if m < 0 or n < 0 or m > n:
        return False
    if m == 0:
        # empty tree is prefix of any tree
        return True
    if m == n:
        return old_root == new_root and len(proof) == 0

    # Based on RFC6962 Section 2.1.2 (Consistency Proof)
    fn = m - 1
    sn = n - 1

    # Strip trailing ones
    while fn & 1:
        fn >>= 1
        sn >>= 1

    if not proof:
        return False

    fr = proof[0]
    sr = proof[0]
    pi = 1

    while sn:
        if pi >= len(proof) and (fn == 0 or (fn & 1) == 1):
            return False

        if fn == 0 or (fn & 1) == 1:
            # Node in old tree is a right child or we've exhausted old subtree: combine on the left for both.
            p = proof[pi]
            pi += 1
            fr = node_hash(p, fr)
            sr = node_hash(p, sr)
            while fn and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            # Node in new tree only: combine on the right for new.
            p = proof[pi]
            pi += 1
            sr = node_hash(sr, p)

        fn >>= 1
        sn >>= 1

    return (pi == len(proof)) and (fr == old_root) and (sr == new_root)
