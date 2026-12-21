import hashlib


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def rebuild_root(item: bytes, proof: list) -> bytes:
    """Do what the naive verifier does: hash the item, then climb to the root."""
    current = sha256(item)
    for step in proof:
        if step["position"] == "left":
            current = sha256(step["hash"] + current)
        else:
            current = sha256(current + step["hash"])
    return current


def forge(oracle) -> dict:
    info = oracle.info()
    item, proof, root = info["item"], info["proof"], info["root"]

    print("item: ", item)
    for step in proof:
        print("step: ", step["position"], step["hash"].hex())
    print("root: ", root.hex())
    print("Does the honest proof lead to the root?", rebuild_root(item, proof) == root)

    # TODO: return an item that was never in the list, with a proof that leads to the same root.
    # Keep this shape: one dictionary, not a pair, with "item" (bytes) and "proof" (a list of steps).
    # For now this returns the item you were given, so nothing is forged.
    return {"item": item, "proof": proof}
