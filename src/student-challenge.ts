import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import solution from '../python/solutions/second_preimage.py?raw';
import starter from '../python/starters/second_preimage.py?raw';
import { INFO_LIMIT, createSecondPreimageChallenge, type Forgery } from './challenge/second-preimage';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return {}; }';

const API_HINT =
  'def forge(oracle) -> dict. Call oracle.info() with nothing between the parentheses. It returns a dictionary with "item" (one item from the list), "proof" (the honest proof for that item, three steps) and "root" (the root of the naive tree).';

export const secondPreimage: StudentExercise<Forgery> = {
  id: 'merkle-second-preimage',
  label: 'Forge an item (second preimage)',
  description:
    'A verifier first hashes the item. Then, for every step of the proof, it joins the result with the hash in that step and hashes again. It accepts when the last hash equals the root. A second preimage is a different input that leads to the same hash.',
  inputHint:
    'Return a dictionary with two entries: "item", the forged item as bytes, and "proof", a list of steps. Each step has the same form as in the honest proof: a dictionary with "hash" (32 bytes) and "position" ("left" or "right", the side on which this hash goes).',
  apiHint: API_HINT,
  metric: {
    kind: 'forgery',
    explanation:
      'Success is the share of fresh games you won. A game counts as won only when the naive verifier accepts your item and proof, the item was never in the list, and the RFC 6962 verifier refuses the same forgery. The result is about this lab’s small tree without prefixes. It does not show a weakness in SHA-256 or in RFC 6962.',
  },
  card: {
    construction:
      'The naive tree has no domain separation. The hash of an item is the SHA-256 hash of its bytes, and the hash of a node is the SHA-256 hash of its two child hashes, joined together. The RFC 6962 tree first adds one byte, called a prefix: 0x00 in front of an item, and 0x01 in front of two child hashes.',
    game:
      'You receive one item from a list of eight, its honest proof (the real proof that this item is in the list) and the root of the naive tree. Return an item that was never in the list, with a proof that leads to the same root.',
    budget: `Reading the item, the proof and the root is free, and you may do it up to ${INFO_LIMIT} times. You get one answer per game.`,
    predict:
      'Before you run anything, decide how often this can work against the naive verifier: never, sometimes or always. Then decide the same for the RFC 6962 verifier.',
    notes: [
      'The function rebuild_root in the starter does what the naive verifier does. Use it to test your answer before you return it.',
    ],
    links: [
      {
        href: 'https://doi.org/10.17487/RFC6962',
        label: 'RFC 6962, section 2.1: how items and nodes are hashed, and why the two must differ',
      },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: solution,
    title: 'Use the two hashes below a node as an item',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'The node above your item gets its hash from 64 bytes: the hash of your item and the hash next to it. The program joins these two hashes in the right order and returns the 64 bytes as an item. The naive verifier hashes an item in the same way as a node, so it gets the hash of that node. The first step of the honest proof is left out, because the new item already contains that hash. The rest of the proof then leads to the root. Neither verifier in this game checks how many steps a proof has, so nobody notices the missing step. The RFC 6962 verifier puts 0x00 in front of an item and 0x01 in front of two child hashes. There the same forgery gets a different hash and leads to a different root. SHA-256 itself was not broken.',
  },
  createGame: () => createSecondPreimageChallenge(),
};

export function mountMerkleVaultChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [secondPreimage],
    kind: 'Forge',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Make the naive verifier accept an item that was never in the list.',
    intro:
      'Section B2 above forges an item for you, and now you write this forgery yourself in Python and measure how often it works. The naive verifier is the one that Section B2 calls “No domain separation”: it hashes an item and a node of the tree in the same way, so it can be fooled. The RFC 6962 verifier refuses the same forgery, because it first puts one byte in front of an item and a different byte in front of the two hashes below a node. Your program receives one item from a list, the proof that this item is in the list, and the root of the tree.',
    rules:
      'Every game makes a new list of eight items and gives you one of them, chosen at random. You win a game when the naive verifier accepts your item and proof for the root of that game, your item was never in the list, and the RFC 6962 verifier refuses the same forgery. For this last check, the lab builds a second tree from the same list with the RFC 6962 prefixes and moves your forgery there: every hash in your answer is replaced by the hash at the same place in that tree. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.',
    runtimeHint:
      'Every game starts your program again from the beginning, with a new list. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows what your program received and what the two verifiers decided about your answer.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write down how often you think this forgery will work.',
        'Run the starter without changing it. The naive verifier accepts the item, but you do not win. Explain why.',
        'Write the forgery and compare your measured success with your prediction.',
        'Change your program so that it always puts the hash of the given item first, and run 20 games. Explain why it now wins only about half of them.',
        'One honest proof is enough for three different forged items. Find the other two.',
      ],
      handIn:
        'Hand in your program, the exported results and one sentence that explains how a single byte in front of the data stops this forgery.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'merkle-vault-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'merkle-vault-challenge.json',
  });
}
