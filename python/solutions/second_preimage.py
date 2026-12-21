import hashlib


def forge(oracle) -> dict:
    info = oracle.info()
    item, proof = info["item"], info["proof"]

    # The node above our item has the hash SHA-256(left hash + right hash).
    # We know both hashes: one is our own, the other is in the first step of the proof.
    own = hashlib.sha256(item).digest()
    first = proof[0]
    if first["position"] == "left":
        forged = first["hash"] + own
    else:
        forged = own + first["hash"]

    # The naive verifier hashes an item in the same way as a node. So these 64 bytes,
    # used as an item, get exactly the hash of that node.
    # We now start one level higher, so the first step of the honest proof is left out.
    return {"item": forged, "proof": proof[1:]}
