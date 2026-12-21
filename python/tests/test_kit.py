"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "second-preimage.json").read_text(encoding="utf-8"))
SOLUTION = ROOT / "solutions" / "second_preimage.py"
STARTER = ROOT / "starters" / "second_preimage.py"


def fixture_vault(position=FIXTURE["position"]):
    return oracle.build_vault([bytes.fromhex(item) for item in FIXTURE["items_hex"]], position)


def steps(rows):
    return [{"position": row["position"], "hash": bytes.fromhex(row["hash"])} for row in rows]


def fixture_forgery(index=0):
    row = FIXTURE["forgeries"][index]
    return bytes.fromhex(row["item_hex"]), steps(row["proof"])


def control_program():
    """The solution without its key idea: it keeps the whole honest proof."""
    source = SOLUTION.read_text(encoding="utf-8")
    changed = source.replace('"proof": proof[1:]}', '"proof": proof}')
    assert changed != source
    namespace = {}
    exec(changed, namespace)
    return namespace["forge"]


class TreeTests(unittest.TestCase):
    def test_openssl_tree_and_published_rfc_6962_tree_are_reproduced(self):
        vault = fixture_vault()
        for tree, name in ((vault.naive, "naive_levels"), (vault.rfc6962, "rfc6962_levels")):
            self.assertEqual([[value.hex() for value in level] for level in tree.levels], FIXTURE[name], name)
        self.assertEqual(oracle.make_proof(vault.naive, vault.position), steps(FIXTURE["honest_proof"]))

    def test_every_honest_proof_is_accepted_in_both_trees(self):
        for position in range(oracle.ITEM_COUNT):
            vault = fixture_vault(position)
            item, proof = vault.items[position], oracle.make_proof(vault.naive, position)
            self.assertEqual(oracle.rebuild_root(item, proof, False), vault.naive.levels[-1][0])
            moved_item, moved_proof = oracle.move_to_rfc6962(item, proof, vault)
            self.assertEqual((moved_item, moved_proof), (item, oracle.make_proof(vault.rfc6962, position)))
            self.assertEqual(oracle.rebuild_root(moved_item, moved_proof, True), vault.rfc6962.levels[-1][0])


class GameTests(unittest.TestCase):
    def test_all_three_openssl_forgeries_win_and_the_prefixes_stop_them(self):
        vault = fixture_vault()
        for index, row in enumerate(FIXTURE["forgeries"]):
            item, proof = fixture_forgery(index)
            self.assertTrue(oracle.Game(vault).finish({"item": item, "proof": proof}).won, index)
            moved_item, moved_proof = oracle.move_to_rfc6962(item, proof, vault)
            self.assertEqual((moved_item.hex(), moved_proof), (row["rfc6962_item_hex"], steps(row["rfc6962_proof"])))
            self.assertEqual(oracle.rebuild_root(moved_item, moved_proof, True).hex(), row["rfc6962_rebuilt_root"])

    def test_each_win_condition_matters_on_its_own(self):
        vault = fixture_vault()
        item, proof = fixture_forgery()
        self.assertEqual(oracle.judge(item, proof, vault).title, "Forged item accepted")

        whole_proof = steps(FIXTURE["honest_proof"])
        wrong_side = [{**proof[0], "position": "left"}, *proof[1:]]
        for wrong_item, wrong_proof in ((item, whole_proof), (item, wrong_side), (item[::-1], proof), (item, [])):
            result = oracle.judge(wrong_item, wrong_proof, vault)
            self.assertEqual((result.won, result.title), (False, "The naive verifier refused this answer"))
        self.assertIn(vault.naive.levels[-1][0].hex()[:12], result.detail)

        # The second tree comes from another list here, so only the second rule can stop this answer.
        other = vault._replace(rfc6962=oracle.fresh_vault().rfc6962)
        result = oracle.judge(vault.items[vault.position], whole_proof, other)
        self.assertEqual((result.won, result.title), (False, "Accepted, but not forged"))
        # All eight items count as listed, not only the one that the program received.
        for position, listed in enumerate(vault.items):
            result = oracle.judge(listed, oracle.make_proof(vault.naive, position), other)
            self.assertEqual((result.won, result.title), (False, "Accepted, but not forged"), position)

        # A second verifier without prefixes accepts the forgery too, and that is not a win.
        result = oracle.judge(item, proof, vault._replace(rfc6962=vault.naive))
        self.assertEqual((result.won, result.title), (False, "Both verifiers accepted this answer"))

    def test_info_gives_three_values_and_every_game_is_new(self):
        vault = fixture_vault()
        self.assertEqual(oracle.Game(vault).info(), {
            "item": bytes.fromhex(FIXTURE["items_hex"][FIXTURE["position"]]),
            "proof": steps(FIXTURE["honest_proof"]),
            "root": bytes.fromhex(FIXTURE["naive_levels"][-1][0]),
        })
        vaults = [oracle.fresh_vault() for _ in range(200)]
        items = [item for vault in vaults for item in vault.items]
        self.assertEqual(len(set(items)), 200 * oracle.ITEM_COUNT)
        self.assertEqual({len(item) for item in items}, {23})
        # A position is missing from 200 games with probability below 8 * (7/8)**200.
        self.assertEqual({vault.position for vault in vaults}, set(range(oracle.ITEM_COUNT)))

    def test_wrong_answers_are_errors(self):
        item, proof = fixture_forgery()
        step = proof[0]
        rows = (
            (None, "exactly two entries"), (item, "exactly two entries"), ((item, proof), "exactly two entries"),
            ({"item": item}, "exactly two entries"), ({"item": item, "proof": proof, "root": item}, "exactly two entries"),
            ({"item": "text", "proof": proof}, '"item" must be bytes'),
            ({"item": item, "proof": item}, '"proof" must be a list'),
            ({"item": item, "proof": [step, item]}, r"proof\[1\] must be a dictionary"),
            ({"item": item, "proof": [{**step, "side": 1}]}, r"proof\[0\] must be a dictionary"),
            ({"item": item, "proof": [{**step, "position": "up"}]}, '"left" or "right"'),
            ({"item": item, "proof": [{**step, "hash": step["hash"][1:]}]}, "exactly 32 bytes"),
            ({"item": item, "proof": [{**step, "hash": step["hash"].hex()}]}, "exactly 32 bytes"),
        )
        for answer, says in rows:
            with self.assertRaisesRegex((TypeError, ValueError), says):
                oracle.Game(fixture_vault()).finish(answer)

    def test_every_bytes_type_is_the_same_answer(self):
        item, proof = fixture_forgery()
        for kind in (bytes, bytearray, memoryview):
            answer = {"item": kind(item), "proof": [{**step, "hash": kind(step["hash"])} for step in proof]}
            self.assertTrue(oracle.Game(fixture_vault()).finish(answer).won, kind)

    def test_a_broken_rule_ends_the_game_even_when_the_exception_is_caught(self):
        item, proof = fixture_forgery()
        winning = {"item": item, "proof": proof}
        self.assertTrue(oracle.Game(fixture_vault()).finish(winning).won)

        game = oracle.Game(fixture_vault())
        self.assertEqual(len([game.info() for _ in range(oracle.INFO_LIMIT)]), 8)
        for broken in (game.info, lambda: game.finish(winning)):
            with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
                broken()

        game = oracle.Game(fixture_vault())
        for broken in (lambda: game.info("item"), lambda: game.finish(winning)):
            with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
                broken()
        with self.assertRaises(ValueError):
            oracle.create_game("something-else")


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_every_game_and_the_control_none(self):
        start, control = run_game.load_program(SOLUTION), control_program()
        for position in range(oracle.ITEM_COUNT):
            game = oracle.Game(fixture_vault(position))
            self.assertTrue(game.finish(start()(game)).won, position)
            game = oracle.Game(fixture_vault(position))
            self.assertEqual(game.finish(control(game)).title, "The naive verifier refused this answer", position)
        for _ in range(20):
            self.assertTrue(run_game.play(start(), "second-preimage").won)
            self.assertFalse(run_game.play(control, "second-preimage").won)

    def test_the_command_line_runs_both_programs_and_counts(self):
        for path, line in ((SOLUTION, "second-preimage: 3/3 wins"), (STARTER, "second-preimage: 0/3 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(path), "--trials", "3"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)
        self.assertIn("Accepted, but not forged", done.stdout)
        self.assertIn("Does the honest proof lead to the root? True", done.stdout)


if __name__ == "__main__":
    unittest.main()
