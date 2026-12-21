"""The Merkle Vault game: a list of items, one published root, and two verifiers.

Every game makes a new list of eight items and builds a hash tree over it. You receive one item,
its honest proof and the root. Your job is to make the naive verifier accept an item that was
never in the list. The RFC 6962 verifier must still refuse the same forgery.

This file is a separate Python version of the game on the page. It uses only the Python standard
library.
"""

import hashlib
import secrets
from collections import namedtuple

EXERCISES = ("second-preimage",)
INFO_LIMIT = 8
BYTES = (bytes, bytearray, memoryview)
ITEM_COUNT = 8  # The tree code below needs a power of two: 2, 4, 8, 16 ...

# levels[0] holds the leaf hashes, and levels[-1] holds only the root.
Tree = namedtuple("Tree", "levels prefixes")
# Both trees are built from the same items. Your program sees values from the naive one only.
Vault = namedtuple("Vault", "items position naive rfc6962")
Result = namedtuple("Result", "won title detail")


def hash_item(item, prefixes):
    """The leaf hash of an item. RFC 6962 puts the byte 0x00 in front of the item."""
    return hashlib.sha256((b"\x00" if prefixes else b"") + item).digest()


def hash_node(left, right, prefixes):
    """The hash of a node with two children. RFC 6962 puts the byte 0x01 in front of them."""
    return hashlib.sha256((b"\x01" if prefixes else b"") + left + right).digest()


def build_tree(items, prefixes):
    """Hash every item, then join the hashes in pairs, level by level, until one is left."""
    levels = [[hash_item(item, prefixes) for item in items]]
    while len(levels[-1]) > 1:
        row = levels[-1]
        levels.append([hash_node(row[i], row[i + 1], prefixes) for i in range(0, len(row), 2)])
    return Tree(levels, prefixes)


def make_proof(tree, position):
    """The honest proof for one item: its neighbour's hash on every level below the root."""
    proof = []
    for level in tree.levels[:-1]:
        is_left_child = position % 2 == 0
        neighbour = position + 1 if is_left_child else position - 1
        proof.append({"position": "right" if is_left_child else "left", "hash": level[neighbour]})
        position //= 2
    return proof


def rebuild_root(item, proof, prefixes):
    """Climb from the item to the root. A verifier compares the result with the published root."""
    current = hash_item(item, prefixes)
    for step in proof:
        if step["position"] == "left":
            current = hash_node(step["hash"], current, prefixes)
        else:
            current = hash_node(current, step["hash"], prefixes)
    return current


def move_to_rfc6962(item, proof, vault):
    """The same answer for the RFC 6962 tree.

    Every hash you used is replaced by the hash at the same place in that tree. An honest answer
    is still honest after this change, so a refusal in the RFC 6962 tree means something.
    """
    pairs = {}
    for naive_level, other_level in zip(vault.naive.levels, vault.rfc6962.levels):
        pairs.update(zip(naive_level, other_level))
    if len(item) == 64:
        left, right = item[:32], item[32:]
        item = pairs.get(left, left) + pairs.get(right, right)
    return item, [{"position": step["position"], "hash": pairs.get(step["hash"], step["hash"])} for step in proof]


def judge(item, proof, vault):
    """Check one answer with both verifiers and name the first thing that went wrong."""
    root = vault.naive.levels[-1][0]
    rebuilt = rebuild_root(item, proof, vault.naive.prefixes)
    if rebuilt != root:
        return Result(
            False,
            "The naive verifier refused this answer",
            f"your root starts with {rebuilt.hex()[:12]}, but the root of the naive tree starts with {root.hex()[:12]}",
        )
    if item in vault.items:
        return Result(False, "Accepted, but not forged", "this item really is in the list, so its proof is honest")
    moved_item, moved_proof = move_to_rfc6962(item, proof, vault)
    if rebuild_root(moved_item, moved_proof, vault.rfc6962.prefixes) == vault.rfc6962.levels[-1][0]:
        return Result(False, "Both verifiers accepted this answer", "the RFC 6962 verifier has to refuse it")
    return Result(
        True,
        "Forged item accepted",
        f"your item of {len(item)} bytes was never in the list, and the RFC 6962 verifier refused the same forgery",
    )


def read_answer(answer):
    """Check the shape of an answer. A wrong shape is an error, never a win or a loss."""
    if not isinstance(answer, dict) or set(answer) != {"item", "proof"}:
        raise TypeError('forge(oracle) must return a dictionary with exactly two entries: "item" and "proof"')
    item, proof = answer["item"], answer["proof"]
    if not isinstance(item, BYTES):
        raise TypeError('"item" must be bytes. Add .encode() to turn text into bytes')
    if not isinstance(proof, (list, tuple)):
        raise TypeError('"proof" must be a list of steps, like the one in oracle.info()')
    for index, step in enumerate(proof):
        where = f"proof[{index}]"
        if not isinstance(step, dict) or set(step) != {"position", "hash"}:
            raise TypeError(f'{where} must be a dictionary with exactly two entries: "position" and "hash"')
        if step["position"] not in ("left", "right"):
            raise ValueError(f'{where}["position"] must be the text "left" or "right"')
        if not isinstance(step["hash"], BYTES) or len(step["hash"]) != 32:
            raise ValueError(f'{where}["hash"] must be exactly 32 bytes (bytes, not text)')
    return bytes(item), [{"position": step["position"], "hash": bytes(step["hash"])} for step in proof]


def build_vault(items, position):
    return Vault(list(items), position, build_tree(items, prefixes=False), build_tree(items, prefixes=True))


def fresh_vault():
    """Eight new items and a new position. Every position is equally likely."""
    items = [f"record {secrets.token_hex(8)}".encode("ascii") for _ in range(ITEM_COUNT)]
    return build_vault(items, secrets.randbelow(ITEM_COUNT))


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, vault=None):
        self._vault = vault or fresh_vault()
        self._calls = 0
        self._error = None

    def info(self, *argument):
        """What a normal user gets: one item, its honest proof, and the root of the naive tree."""
        self._calls += 1
        if argument:
            self._stop(TypeError("call oracle.info() with nothing between the parentheses"))
        if self._calls > INFO_LIMIT:
            self._stop(RuntimeError(f"this game allows at most {INFO_LIMIT} calls to info()"))
        vault = self._vault
        return {
            "item": vault.items[vault.position],
            "proof": make_proof(vault.naive, vault.position),
            "root": vault.naive.levels[-1][0],
        }

    def _stop(self, error):
        """A broken rule ends the game, even when a program catches the exception."""
        self._error = error
        raise error

    def finish(self, answer):
        if self._error:
            raise self._error
        return judge(*read_answer(answer), self._vault)


def create_game(exercise):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    return Game()
