/**
 * Challenge game: make the naive verifier accept an item that was never in the list.
 *
 * Every game makes a new list of eight items and builds two trees from it with the lab's own
 * code: the naive tree, which hashes items and nodes in the same way, and the tree with the
 * RFC 6962 prefixes. The student receives one item, its honest proof and the root, all from the
 * naive tree. The lab's real verifyProof() judges the answer in both trees. Nothing here
 * re-implements the hashing or the verifier.
 */

import {
  createBudgetedGame,
  hexString,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import {
  buildMerkleTree,
  generateProof,
  hashLeafBytes,
  recomputeRoot,
  verifyProof,
  type InclusionProof,
  type MerkleNode,
  type MerkleTree,
} from '../merkle';

/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8;
/** Eight items give every honest proof three steps. */
export const ITEM_COUNT = 8;
const HASH_BYTES = 32;

/** One list, the item the student gets, and the two trees built from that list. */
export interface Vault {
  readonly items: readonly string[];
  /** Which item the student gets, counted from 0. */
  readonly position: number;
  /** No prefixes. Everything the student sees comes from this tree. */
  readonly naive: MerkleTree;
  /** The same list, hashed with the RFC 6962 prefixes. */
  readonly rfc6962: MerkleTree;
}

/** One step of a proof: the hash to join with, and the side on which it goes. */
export interface Step {
  readonly position: 'left' | 'right';
  readonly hash: string;
}

/** A student's answer. Hashes are hexadecimal text here, as in the lab's own code. */
export interface Forgery {
  readonly item: Uint8Array;
  readonly proof: readonly Step[];
}

interface Verdict {
  readonly accepted: boolean;
  readonly rebuiltRoot: string;
}

export interface ForgeryEvaluation {
  /** The naive verifier accepted the item and the proof for the vault's root. */
  readonly naiveAccepts: boolean;
  /** The item is not one of the eight items in the list. */
  readonly neverInList: boolean;
  /** The RFC 6962 verifier refused the same forgery. */
  readonly rfc6962Refuses: boolean;
  readonly won: boolean;
  readonly naive: Verdict;
  readonly rfc6962: Verdict;
  /** The answer as it was checked in the RFC 6962 tree. */
  readonly moved: Forgery;
}

const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);
const hexBytes = (hex: string): Uint8Array =>
  Uint8Array.from(hex.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));
const randomBytes = (size: number): Uint8Array => globalThis.crypto.getRandomValues(new Uint8Array(size));

/** Build both of the lab's trees from one list. */
export async function buildVault(items: readonly string[], position: number): Promise<Vault> {
  return {
    items,
    position,
    naive: await buildMerkleTree([...items], 'promote', false),
    rfc6962: await buildMerkleTree([...items], 'promote', true),
  };
}

/** Eight new items and a new position. Every position is equally likely. */
export function freshVault(): Promise<Vault> {
  const items = Array.from({ length: ITEM_COUNT }, () => `record ${hexString(randomBytes(8))}`);
  return buildVault(items, randomBytes(1)[0]! % ITEM_COUNT);
}

/** Pair every hash in one tree with the hash at the same place in the other tree. */
function samePlace(from: MerkleNode, to: MerkleNode, pairs = new Map<string, string>()): Map<string, string> {
  pairs.set(from.hash, to.hash);
  if (from.left && to.left) samePlace(from.left, to.left, pairs);
  if (from.right && to.right) samePlace(from.right, to.right, pairs);
  return pairs;
}

/**
 * The same answer for the RFC 6962 tree: every hash the student used is replaced by the hash at
 * the same place in that tree. An honest answer is still honest after this change, so a refusal
 * in the RFC 6962 tree means something.
 */
export function moveToRfc6962(answer: Forgery, vault: Vault): Forgery {
  const pairs = samePlace(vault.naive.root, vault.rfc6962.root);
  const move = (hash: string): string => pairs.get(hash) ?? hash;
  const { item } = answer;
  const isTwoHashes = item.length === 2 * HASH_BYTES;
  return {
    item: isTwoHashes
      ? hexBytes(move(hexString(item.slice(0, HASH_BYTES))) + move(hexString(item.slice(HASH_BYTES))))
      : item,
    proof: answer.proof.map(({ position, hash }) => ({ position, hash: move(hash) })),
  };
}

/** Run the lab's own verifier on one answer for one tree. */
async function check(answer: Forgery, tree: MerkleTree): Promise<Verdict> {
  const proof: InclusionProof = {
    // verifyProof() climbs from the leaf hash. It reads neither an index nor a list size.
    leafIndex: -1,
    leafCount: 0,
    leafHash: await hashLeafBytes(answer.item, tree.domainSeparation),
    siblings: answer.proof.map((step) => ({ ...step, isSelfCopy: false })),
    root: tree.root.hash,
    oddMode: tree.oddMode,
    usesDuplicatedSibling: false,
    domainSeparation: tree.domainSeparation,
  };
  return { accepted: await verifyProof(proof), rebuiltRoot: await recomputeRoot(proof) };
}

/** Run both verifiers on one answer and state each win condition separately. */
export async function evaluateForgery(answer: Forgery, vault: Vault): Promise<ForgeryEvaluation> {
  const moved = moveToRfc6962(answer, vault);
  const naive = await check(answer, vault.naive);
  const rfc6962 = await check(moved, vault.rfc6962);

  const itemHex = hexString(answer.item);
  const naiveAccepts = naive.accepted;
  const neverInList = !vault.items.some((listed) => hexString(utf8(listed)) === itemHex);
  const rfc6962Refuses = !rfc6962.accepted;
  return {
    naiveAccepts,
    neverInList,
    rfc6962Refuses,
    won: naiveAccepts && neverInList && rfc6962Refuses,
    naive,
    rfc6962,
    moved,
  };
}

/** Say what happened in plain words, naming the first condition that failed. */
export function explainForgery(
  result: ForgeryEvaluation,
  answer: Forgery,
  vault: Vault,
): { readonly title: string; readonly detail: string } {
  if (result.won) {
    return {
      title: 'Forged item accepted',
      detail: `The naive verifier accepted your item of ${answer.item.length} bytes, which was never in the list. The RFC 6962 verifier refused the same forgery, because it does not hash an item and a node in the same way.`,
    };
  }
  if (!result.naiveAccepts) {
    const start = (hash: string): string => hash.slice(0, 12);
    return {
      title: 'The naive verifier refused this answer',
      detail: `Your item and proof lead to a root that starts with ${start(result.naive.rebuiltRoot)}. The root of the naive tree starts with ${start(vault.naive.root.hash)}.`,
    };
  }
  if (!result.neverInList) {
    return {
      title: 'Accepted, but not forged',
      detail: 'This item really is in the list, so its proof is honest. Return an item that was never in the list.',
    };
  }
  return {
    title: 'Both verifiers accepted this answer',
    detail: 'A forgery must fool only the naive verifier. The RFC 6962 verifier has to refuse it.',
  };
}

/** True for a Python dictionary with exactly these keys. */
function hasExactly(raw: unknown, keys: readonly string[]): raw is Record<string, unknown> {
  const found = typeof raw === 'object' && raw !== null ? Object.keys(raw) : [];
  return found.length === keys.length && keys.every((key) => found.includes(key));
}

function readStep(raw: unknown, index: number): Step {
  const where = `proof[${index}]`;
  if (!hasExactly(raw, ['position', 'hash'])) {
    throw new Error(`${where} must be a dictionary with exactly two entries: "position" and "hash".`);
  }
  const { position, hash } = raw;
  if (position !== 'left' && position !== 'right') {
    throw new Error(`${where}["position"] must be the text "left" or "right".`);
  }
  if (!(hash instanceof Uint8Array) || hash.length !== HASH_BYTES) {
    throw new Error(`${where}["hash"] must be exactly ${HASH_BYTES} bytes (bytes, not text).`);
  }
  return { position, hash: hexString(hash) };
}

function readAnswer(raw: unknown): Forgery {
  if (!hasExactly(raw, ['item', 'proof'])) {
    throw new Error('forge(oracle) must return a dictionary with exactly two entries: "item" and "proof".');
  }
  const { item, proof } = raw;
  if (!(item instanceof Uint8Array)) {
    throw new Error('"item" must be bytes. Add .encode() to turn text into bytes.');
  }
  if (!Array.isArray(proof)) {
    throw new Error('"proof" must be a list of steps, like the one in oracle.info().');
  }
  return { item, proof: proof.map(readStep) };
}

export interface SecondPreimageOptions {
  /** A fixed vault for tests. Real games always make a new one. */
  readonly vault?: Vault;
}

/** One fresh game for the browser Challenge. */
export async function createSecondPreimageChallenge(
  options: SecondPreimageOptions = {},
): Promise<StudentGame<Forgery>> {
  const vault = options.vault ?? await freshVault();
  const honest = await generateProof(vault.naive, vault.position);
  const info: WireValue = {
    item: utf8(vault.items[vault.position]!),
    proof: honest.siblings.map(({ position, hash }) => ({ position, hash: hexBytes(hash) })),
    root: hexBytes(vault.naive.root.hash),
  };

  return createBudgetedGame<Forgery>({
    budget: 0,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return info;
        },
      },
    },
    parseResult: readAnswer,
    async judge(answer: Forgery): Promise<KitJudgement> {
      const result = await evaluateForgery(answer, vault);
      return {
        won: result.won,
        ...explainForgery(result, answer, vault),
        record: {
          exercise: 'second-preimage',
          list: [...vault.items],
          given_item: vault.items[vault.position]!,
          returned_item_hex: hexString(answer.item),
          returned_proof: answer.proof.map(({ position, hash }) => ({ position, hash })),
          item_was_in_the_list: !result.neverInList,
          naive_verifier: result.naiveAccepts ? 'accept' : 'reject',
          naive_root: vault.naive.root.hash,
          naive_root_from_answer: result.naive.rebuiltRoot,
          rfc6962_verifier: result.rfc6962Refuses ? 'reject' : 'accept',
          rfc6962_root: vault.rfc6962.root.hash,
          rfc6962_item_hex: hexString(result.moved.item),
          rfc6962_root_from_answer: result.rfc6962.rebuiltRoot,
        },
      };
    },
  });
}
