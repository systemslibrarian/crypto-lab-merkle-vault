#!/usr/bin/env python3
"""Run your program against fresh games on your own computer and count the wins.

    python3 run_game.py starters/<exercise>.py
    python3 run_game.py solutions/<exercise>.py --trials 20

The exercise is read from the file name. Add --exercise to choose it yourself.
"""

import argparse
import copy
import inspect
import math
import sys
from pathlib import Path

import oracle as lab
from labkit import helpers

ENTRY_POINTS = ("adversary", "forge", "recover", "predict", "build_input", "attack")


def load_program(path):
    """Compile the program once. Every game then runs it again from a fresh start."""
    code = compile(Path(path).read_text(encoding="utf-8"), str(path), "exec")

    def start():
        namespace = {"__name__": "__student__"}
        namespace.update({name: getattr(helpers, name) for name in helpers.__all__})
        exec(code, namespace)
        for name in ENTRY_POINTS:
            if callable(namespace.get(name)):
                return namespace[name]
        raise SystemExit(f"{path}: define one of these functions: {', '.join(ENTRY_POINTS)}")

    return start


def choose_exercise(path, wanted):
    if wanted:
        return wanted
    if len(lab.EXERCISES) == 1:
        return lab.EXERCISES[0]
    name = Path(path).stem.replace("_", "-")
    if name in lab.EXERCISES:
        return name
    raise SystemExit(f"Which exercise is this? Add --exercise with one of: {', '.join(lab.EXERCISES)}")


def open_oracle(game):
    """Return the `oracle` that your program receives, and a list of the errors it causes.

    As on the page, `oracle` has the methods of this game and nothing else, and the first
    broken rule ends the game, even when your program catches the error.
    """
    names = [name for name in dir(game) if not name.startswith("_") and name != "finish" and callable(getattr(game, name))]
    errors = []

    class Oracle:
        __slots__ = ()

        def __getattr__(self, name):
            raise AttributeError(f"The oracle has no method {name!r}. This game offers: {', '.join(names)}.")

        def __repr__(self):
            return f"<oracle: {', '.join(names)}>"

    def add(name):
        method = getattr(game, name)

        def call(*arguments):
            if not errors:
                try:
                    return copy.deepcopy(method(*arguments))
                except Exception as error:
                    errors.append(error)
            raise errors[0]

        call.__name__, call.__doc__ = name, method.__doc__
        setattr(Oracle, name, staticmethod(call))

    for name in names:
        add(name)
    return Oracle(), errors


def play(program, exercise):
    """Play one fresh game and return its result."""
    game = lab.create_game(exercise)
    oracle, errors = open_oracle(game)
    if program.__name__ == "build_input" and not inspect.signature(program).parameters:
        program.__globals__["oracle"] = oracle
        answer = program()
    else:
        answer = program(oracle)
    if errors:
        raise errors[0]
    return game.finish(answer)


def wilson(wins, trials):
    """The 95% Wilson interval for the true success rate, as on the page."""
    z = 1.959963984540054
    rate = wins / trials
    scale = 1 + z * z / trials
    center = (rate + z * z / (2 * trials)) / scale
    radius = z * math.sqrt(rate * (1 - rate) / trials + z * z / (4 * trials * trials)) / scale
    return max(0.0, center - radius), min(1.0, center + radius)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("program", type=Path, help="the Python file with your attack")
    parser.add_argument("--exercise", choices=lab.EXERCISES, help="which game to play")
    parser.add_argument("--trials", type=int, default=10, help="how many fresh games to play (default 10)")
    args = parser.parse_args(argv)
    if not 1 <= args.trials <= 10_000:
        parser.error("--trials must be from 1 to 10000")

    exercise = choose_exercise(args.program, args.exercise)
    start = load_program(args.program)
    wins = 0
    for number in range(1, args.trials + 1):
        result = play(start(), exercise)
        wins += bool(result.won)
        if args.trials <= 20:
            print(f"game {number}: {'WIN ' if result.won else 'loss'}  {result.title} ({result.detail})")
    low, high = wilson(wins, args.trials)
    print(f"{exercise}: {wins}/{args.trials} wins, success rate {wins / args.trials:.2f}, 95% interval {low:.2f} to {high:.2f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
