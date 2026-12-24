# Merkle Vault Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-merkle-vault/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

Your goal is to make the naive verifier accept an item that was never in the list. There are two
verifiers. The naive verifier hashes an item and a node of the tree in the same way. The RFC 6962
verifier first puts the byte 0x00 in front of an item and the byte 0x01 in front of the two hashes
below a node. These two bytes are called prefixes.

## Start here

1. Open `starters/second_preimage.py` and read it. It already contains `rebuild_root`, which does
   what the naive verifier does.
2. Run it. It returns the item you were given, so it wins no games yet.

   ```sh
   python3 run_game.py starters/second_preimage.py
   ```

3. Change the program until it wins.

On Windows, type `py` instead of `python3`.

## The game

Every game makes a new list of eight items and builds a hash tree over it. `oracle.info()` gives you
a dictionary with three entries:

| Entry | What it is |
| --- | --- |
| `"item"` | one item from the list, as bytes |
| `"proof"` | the honest proof for that item: a list of three steps, from the item up to the root |
| `"root"` | the root of the naive tree (the tree without prefixes), 32 bytes |

Each step of a proof is a dictionary. `"hash"` holds 32 bytes, and `"position"` is `"left"` or
`"right"`: the side on which this hash goes when the two hashes are joined.

Return a dictionary with `"item"` (bytes) and `"proof"` (a list of steps in the same form).
You win when all three of these are true:

1. The naive verifier accepts your item and proof for the root of this game.
2. Your item was never in the list.
3. The RFC 6962 verifier refuses the same forgery.

For the third check, the game builds a second tree from the same list with the RFC 6962 prefixes. It
replaces every hash in your answer with the hash at the same place in that tree.

You may call `oracle.info()` up to 8 times per game, and you return one answer. A program that breaks
a rule stops with an error. That is not a win and not a loss.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/`: a program for you to finish.
- `solutions/`: one worked answer. Try it yourself first.
- `oracle.py`: the list, the two trees, the two verifiers and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: small helper functions. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The trees here are small teaching programs. Real systems should use a maintained and reviewed
library that follows RFC 6962 or a similar standard.
