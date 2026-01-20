from __future__ import annotations
from typing import List, Tuple, Dict
import hashlib

# RFC6962-style domain separation
def _h(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()

def leaf_hash(leaf: bytes) -> bytes:
    return _h(b"\x00" + leaf)

def node_hash(left: bytes, right: bytes) -> bytes:
    return _h(b"\x01" + left + right)

def merkle_root_from_leafhashes(level: List[bytes]) -> bytes:
    if not level:
        return b"\x00" * 32
    while len(level) > 1:
        nxt: List[bytes] = []
        for i in range(0, len(level), 2):
            if i + 1 == len(level):
                nxt.append(level[i])
            else:
                nxt.append(node_hash(level[i], level[i+1]))
        level = nxt
    return level[0]

def merkle_root(leaves: List[bytes]) -> bytes:
    return merkle_root_from_leafhashes([leaf_hash(x) for x in leaves])

def _next_level(nodes: List[bytes]) -> List[bytes]:
    out: List[bytes] = []
    for i in range(0, len(nodes), 2):
        if i+1 == len(nodes):
            out.append(nodes[i])
        else:
            out.append(node_hash(nodes[i], nodes[i+1]))
    return out

def _build_tree_leafhashes(leaves: List[bytes]) -> List[List[bytes]]:
    tree = [[leaf_hash(x) for x in leaves]]
    while len(tree[-1]) > 1:
        tree.append(_next_level(tree[-1]))
    return tree

def _cover_range_as_nodes(start: int, end: int, leaf_count: int) -> List[Tuple[int,int]]:
    """
    Decompose [start,end) into a minimal set of complete subtree nodes.
    Returns list of (level,index) in a conceptual full binary tree over leaves, where level=0 are leaves.
    """
    if start < 0 or end > leaf_count or start >= end:
        raise ValueError("invalid range")
    nodes: List[Tuple[int,int]] = []
    l = start
    r = end
    level = 0
    # Use classic segment decomposition by lifting where aligned.
    while l < r:
        if l & 1:
            nodes.append((level, l))
            l += 1
        if r & 1:
            r -= 1
            nodes.append((level, r))
        l >>= 1
        r >>= 1
        level += 1
    # nodes are not ordered; order not required for correctness if positions are included.
    return nodes

def range_proof_minimal(leaves: List[bytes], start: int, end: int) -> Dict:
    """
    Minimal proof for a contiguous range [start,end) using segment-cover nodes + needed sibling hashes.
    Returns:
      - leaf_count
      - start/end
      - cover_nodes: list of nodes (level,index) that cover the range (their hashes can be computed from provided leaves)
      - proof_nodes: list of sibling hashes needed to lift cover_nodes to root
    Verification requires: the actual leaves in [start,end) and this proof.
    """
    n = len(leaves)
    tree = _build_tree_leafhashes(leaves)
    height = len(tree)

    # Determine cover nodes in the "balanced index space" where leaf_count rounds up by carrying last.
    # Our tree builder carries last node up unchanged; that corresponds to "unbalanced" merkle.
    # For minimal correctness here, we build cover on the implicit complete tree of size pow2>=n
    # but compute hashes using the actual tree levels; so we constrain cover to leaf indices only.
    # We therefore compute proof using per-leaf coverage at level 0 and rely on sibling collection + dedupe.
    cover = [(0, i) for i in range(start, end)]

    # Collect needed sibling nodes per level for each covered node to reach root, deduped.
    needed = set()
    frontier = set(cover)  # set of (level,idx) nodes known
    for lvl in range(height-1):
        next_frontier = set()
        level_len = len(tree[lvl])
        for (cl, ci) in list(frontier):
            if cl != lvl: 
                continue
            parent = ci // 2
            sib = ci-1 if (ci % 2 == 1) else ci+1
            if sib < level_len and (lvl, sib) not in frontier:
                needed.add((lvl, sib))
            next_frontier.add((lvl+1, parent))
        frontier = next_frontier

    proof_nodes = []
    for (lvl, idx) in sorted(needed):
        proof_nodes.append({"level": lvl, "index": idx, "hash": tree[lvl][idx].hex()})

    return {
        "leaf_count": n,
        "start": start,
        "end": end,
        "proof_nodes": proof_nodes,
    }

def verify_range_proof_minimal(leaves_subset: List[bytes], start: int, end: int, proof: Dict, expected_root: bytes) -> bool:
    """
    Verify a minimal range proof produced by range_proof_minimal.
    leaves_subset must correspond exactly to leaves[start:end].
    """
    if int(proof.get("start", start)) != start or int(proof.get("end", end)) != end:
        return False
    n = int(proof["leaf_count"])
    if end - start != len(leaves_subset):
        return False

    # Sparse maps of hashes per level
    level_maps: List[Dict[int, bytes]] = []
    level0: Dict[int, bytes] = {}
    for j, leaf in enumerate(leaves_subset):
        level0[start + j] = leaf_hash(leaf)
    # add proof nodes at level0
    proof_by_level: Dict[int, Dict[int, bytes]] = {}
    for pn in proof.get("proof_nodes", []):
        lvl = int(pn["level"]); idx = int(pn["index"]); h = bytes.fromhex(pn["hash"])
        proof_by_level.setdefault(lvl, {})[idx] = h
        if lvl == 0:
            level0.setdefault(idx, h)
    level_maps.append(level0)

    # determine height for unbalanced tree based on n
    cur_size = n
    height = 1
    while cur_size > 1:
        cur_size = (cur_size + 1) // 2
        height += 1

    cur_size = n
    for lvl in range(height-1):
        cur = level_maps[lvl]
        # inject proof nodes for this level
        for i,h in proof_by_level.get(lvl, {}).items():
            cur.setdefault(i, h)

        parent_map: Dict[int, bytes] = {}
        parent_size = (cur_size + 1) // 2
        for p in range(parent_size):
            l = p*2
            r = l+1
            if l in cur and (r in cur or r >= cur_size):
                if r >= cur_size:
                    parent_map[p] = cur[l]
                else:
                    parent_map[p] = node_hash(cur[l], cur[r])
        level_maps.append(parent_map)
        cur_size = parent_size

    return level_maps[-1].get(0, b"") == expected_root
