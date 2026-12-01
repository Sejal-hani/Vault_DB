"""
VaultDB Cryptographic Merkle Tree Engine (RFC 6962 Standard)
Provides pure-Python cryptographic primitives for tamper-evident data structures.

Implements a binary Merkle tree with SHA-256 hashing, domain separation,
logarithmic inclusion proof generation (Merkle audit paths), and proof verification.
Runs natively across all operating systems without external native binaries.
"""

import hashlib
from dataclasses import dataclass
from typing import Dict, List, Optional


@dataclass
class _MerkleNode:
    """Internal node in an RFC 6962 binary Merkle hash tree."""
    hash: str
    size: int
    left: Optional["_MerkleNode"] = None
    right: Optional["_MerkleNode"] = None


class MerkleTree:
    """
    Binary Merkle Tree implementation adhering strictly to RFC 6962 Section 2.1.1.

    Unlike naive odd-node duplication (which allows [A, B, C] and [A, B, C, C]
    to collide on identical roots), RFC 6962 splits each range [0:n] at the
    largest power of two k < n:
        MTH(D[0:n]) = SHA256(0x01 || MTH(D[0:k]) || MTH(D[k:n]))

    Attributes:
        leaves: List of SHA-256 hex digests representing the base leaf nodes.
    """

    # Domain separation prefixes (RFC 6962 standard) to prevent second-preimage attacks:
    # 0x00 prefix for leaf node hashing
    # 0x01 prefix for internal (branch) node hashing
    LEAF_PREFIX: bytes = b"\x00"
    INTERNAL_PREFIX: bytes = b"\x01"

    def __init__(self, leaf_hashes: Optional[List[str]] = None) -> None:
        """
        Initializes the Merkle Tree with an optional list of precomputed leaf hashes.

        Args:
            leaf_hashes: Optional initial list of 64-character hex leaf hashes.
        """
        self.leaves: List[str] = list(leaf_hashes) if leaf_hashes else []
        self._root_node: Optional[_MerkleNode] = None
        if self.leaves:
            self._rebuild()

    @staticmethod
    def _largest_power_of_two_less_than(n: int) -> int:
        """Returns k = 2^p such that k < n <= 2*k for n > 1 (RFC 6962 Section 2.1.1)."""
        return 1 << ((n - 1).bit_length() - 1)

    @classmethod
    def hash_leaf(cls, data_bytes: bytes) -> str:
        """
        Computes the SHA-256 digest of raw leaf data with RFC 6962 leaf domain separator (0x00).

        Args:
            data_bytes: Serialized bytes of the payload record.

        Returns:
            64-character hexadecimal SHA-256 digest.
        """
        return hashlib.sha256(cls.LEAF_PREFIX + data_bytes).hexdigest()

    @classmethod
    def hash_internal(cls, left_hex: str, right_hex: str) -> str:
        """
        Combines two child node hashes with RFC 6962 internal domain separator (0x01).

        Args:
            left_hex: 64-character hex digest of the left child.
            right_hex: 64-character hex digest of the right child.

        Returns:
            64-character hexadecimal SHA-256 digest of the parent node.
        """
        combined_bytes = bytes.fromhex(left_hex) + bytes.fromhex(right_hex)
        return hashlib.sha256(cls.INTERNAL_PREFIX + combined_bytes).hexdigest()

    def append_leaf(self, leaf_hash: str) -> str:
        """
        Appends a new leaf hash to the tree and recomputes the state root.

        Args:
            leaf_hash: 64-character hex digest of the new leaf.

        Returns:
            The new 64-character hexadecimal Merkle Root Hash.
        """
        self.leaves.append(leaf_hash)
        self._rebuild()
        return self.get_root()

    def _build_subtree(self, start: int, end: int) -> _MerkleNode:
        """Recursively constructs an RFC 6962 Merkle subtree for leaves[start:end]."""
        count = end - start
        if count == 1:
            return _MerkleNode(hash=self.leaves[start], size=1)

        split = self._largest_power_of_two_less_than(count)
        left_node = self._build_subtree(start, start + split)
        right_node = self._build_subtree(start + split, end)
        parent_hash = self.hash_internal(left_node.hash, right_node.hash)
        return _MerkleNode(hash=parent_hash, size=count, left=left_node, right=right_node)

    def _rebuild(self) -> None:
        """
        Recomputes the RFC 6962 Merkle tree from the current leaf list without
        duplicating odd terminal leaves.
        """
        if not self.leaves:
            self._root_node = None
            return
        self._root_node = self._build_subtree(0, len(self.leaves))

    def get_root(self) -> str:
        """
        Returns the current master Merkle Root Hash.

        Returns:
            64-character hexadecimal string. Returns a deterministic genesis hash
            if the tree contains zero leaves.
        """
        if self._root_node is None:
            return hashlib.sha256(b"vaultdb:genesis:empty:merkle:tree").hexdigest()
        return self._root_node.hash

    def _collect_audit_path(self, node: _MerkleNode, index: int, proof: List[Dict[str, str]]) -> None:
        """Collects bottom-up RFC 6962 inclusion proof sibling hashes for index within node."""
        if node.size <= 1 or node.left is None or node.right is None:
            return

        left_size = node.left.size
        if index < left_size:
            self._collect_audit_path(node.left, index, proof)
            proof.append({"hash": node.right.hash, "direction": "right"})
        else:
            self._collect_audit_path(node.right, index - left_size, proof)
            proof.append({"hash": node.left.hash, "direction": "left"})

    def get_audit_path(self, index: int) -> List[Dict[str, str]]:
        """
        Generates an O(log N) RFC 6962 cryptographic inclusion proof (Merkle Audit Path).

        Args:
            index: Zero-based index of the target leaf.

        Returns:
            List of dictionaries specifying sibling 'hash' and 'direction' ('left' or 'right').
        """
        if self._root_node is None or index < 0 or index >= len(self.leaves):
            return []

        proof: List[Dict[str, str]] = []
        self._collect_audit_path(self._root_node, index, proof)
        return proof

    @classmethod
    def verify_proof(cls, leaf_hash: str, proof: List[Dict[str, str]], expected_root: str) -> bool:
        """
        Mathematically verifies an inclusion proof by hashing up the audit path.

        Args:
            leaf_hash: 64-character hex digest of the leaf being verified.
            proof: The list of sibling steps returned by get_audit_path().
            expected_root: The expected master Merkle Root hash.

        Returns:
            True if the recomputed root matches expected_root, False otherwise.
        """
        current = leaf_hash
        for step in proof:
            sibling = step["hash"]
            if step["direction"] == "left":
                current = cls.hash_internal(sibling, current)
            else:
                current = cls.hash_internal(current, sibling)
        return current.lower() == expected_root.lower()
