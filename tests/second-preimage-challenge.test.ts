import { readFileSync } from 'node:fs';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import {
  INFO_LIMIT,
  ITEM_COUNT,
  buildVault,
  createSecondPreimageChallenge,
  evaluateForgery,
  explainForgery,
  freshVault,
  moveToRfc6962,
  type Forgery,
  type Step,
  type Vault,
} from '../src/challenge/second-preimage';
import {
  generateProof,
  mountSecondPreimageAttack,
  verifyIndexedProof,
  verifyProof,
  type InclusionProof,
  type MerkleNode,
} from '../src/merkle';

/** Hashes computed with the OpenSSL command line, and the published RFC 6962 test tree. */
const fixture = JSON.parse(
  readFileSync(new URL('../python/fixtures/second-preimage.json', import.meta.url), 'utf8'),
) as {
  items_hex: string[];
  naive_levels: string[][];
  rfc6962_levels: string[][];
  position: number;
  honest_proof: Step[];
  forgeries: {
    item_hex: string;
    proof: Step[];
    rfc6962_item_hex: string;
    rfc6962_proof: Step[];
    rfc6962_rebuilt_root: string;
  }[];
};

const bytes = (hex: string): Uint8Array => Uint8Array.from(Buffer.from(hex, 'hex'));
const hex = (data: Uint8Array): string => Buffer.from(data).toString('hex');
const utf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

const fixtureVault = (): Promise<Vault> =>
  buildVault(fixture.items_hex.map((item) => new TextDecoder().decode(bytes(item))), fixture.position);
const fixtureForgery = (index = 0): Forgery =>
  ({ item: bytes(fixture.forgeries[index]!.item_hex), proof: fixture.forgeries[index]!.proof });

/** The values that a student's Python program receives and returns. */
type WireStep = { position: string; hash: Uint8Array };
type Info = { item: Uint8Array; proof: WireStep[]; root: Uint8Array };
const info = async (game: StudentGame<Forgery>): Promise<Info> =>
  await game.oracles.info!(null) as unknown as Info;
const sha256 = async (data: Uint8Array): Promise<Uint8Array> =>
  new Uint8Array(await crypto.subtle.digest('SHA-256', data as Uint8Array<ArrayBuffer>));

/** The worked attack: join the item's own hash with its neighbour's, and start one node higher. */
async function forge(given: Info): Promise<{ item: Uint8Array; proof: WireStep[] }> {
  const own = await sha256(given.item);
  const [first, ...rest] = given.proof;
  const item = first!.position === 'left' ? [...first!.hash, ...own] : [...own, ...first!.hash];
  return { item: Uint8Array.from(item), proof: rest };
}

const wire = (proof: readonly Step[]): WireStep[] =>
  proof.map(({ position, hash }) => ({ position, hash: bytes(hash) }));

/** All hashes of a tree, one list per level, from the leaves to the root. */
function levels(root: MerkleNode): string[][] {
  const rows = [[root]];
  while (rows[0]![0]!.left) rows.unshift(rows[0]!.flatMap((node) => [node.left!, node.right!]));
  return rows.map((row) => row.map((node) => node.hash));
}

async function conditions(answer: Forgery, vault: Vault): Promise<unknown> {
  const { naiveAccepts, neverInList, rfc6962Refuses, won } = await evaluateForgery(answer, vault);
  return { naiveAccepts, neverInList, rfc6962Refuses, won };
}

describe('Second-preimage Challenge', () => {
  it('pins the number of items, the free info calls and every value that info() gives', async () => {
    expect(ITEM_COUNT).toBe(8);
    expect(INFO_LIMIT).toBe(8);
    const game = await createSecondPreimageChallenge({ vault: await fixtureVault() });
    expect(Object.keys(game.oracles)).toEqual(['info']);
    expect(await info(game)).toEqual({
      item: bytes(fixture.items_hex[fixture.position]!),
      proof: wire(fixture.honest_proof),
      root: bytes(fixture.naive_levels[3]![0]!),
    });
  });

  it('uses the naive tree that OpenSSL computes and the published RFC 6962 tree', async () => {
    const vault = await fixtureVault();
    expect(levels(vault.naive.root)).toEqual(fixture.naive_levels);
    expect(levels(vault.rfc6962.root)).toEqual(fixture.rfc6962_levels);
  });

  it('judges all three OpenSSL forgeries from one honest proof as computed', async () => {
    const vault = await fixtureVault();
    expect(fixture.forgeries).toHaveLength(3);
    for (const [index, expected] of fixture.forgeries.entries()) {
      const result = await evaluateForgery(fixtureForgery(index), vault);
      expect(result.won).toBe(true);
      expect(result.naive).toEqual({ accepted: true, rebuiltRoot: fixture.naive_levels[3]![0] });
      expect(hex(result.moved.item)).toBe(expected.rfc6962_item_hex);
      expect(result.moved.proof).toEqual(expected.rfc6962_proof);
      expect(result.rfc6962).toEqual({ accepted: false, rebuiltRoot: expected.rfc6962_rebuilt_root });
    }
  });

  it('is won by the worked attack in fresh games and never by the honest item or the whole proof', async () => {
    for (let trial = 0; trial < 12; trial += 1) {
      const play = async (answer: (given: Info) => Promise<unknown>): Promise<{ won: boolean; title: string }> => {
        const game = await createSecondPreimageChallenge();
        const { won, title } = await game.finish(game.parseResult(await answer(await info(game))));
        return { won, title };
      };
      expect(await play(forge)).toEqual({ won: true, title: 'Forged item accepted' });
      expect(await play(async ({ item, proof }) => ({ item, proof })))
        .toEqual({ won: false, title: 'Accepted, but not forged' });
      expect(await play(async (given) => ({ item: (await forge(given)).item, proof: given.proof })))
        .toEqual({ won: false, title: 'The naive verifier refused this answer' });
    }
  });

  it('makes the same forgery as the exhibit on the page, in both trees', async () => {
    const { items } = await freshVault();
    const [naive, rfc6962] = [await mountSecondPreimageAttack([...items], false), await mountSecondPreimageAttack([...items], true)];
    for (const position of [0, 1]) {
      const vault = await buildVault(items, position);
      const game = await createSecondPreimageChallenge({ vault });
      const answer = game.parseResult(await forge(await info(game)));
      const result = await evaluateForgery(answer, vault);
      expect(hex(answer.item)).toBe(naive.forgedPayloadHex);
      expect(hex(result.moved.item)).toBe(rfc6962.forgedPayloadHex);
      expect(result.naive).toEqual({ accepted: naive.accepted, rebuiltRoot: naive.recomputedRoot });
      expect(result.rfc6962).toEqual({ accepted: rfc6962.accepted, rebuiltRoot: rfc6962.recomputedRoot });
    }
  });

  it('needs the right side for the first hash, so ignoring it works for half of the positions', async () => {
    const { items } = await freshVault();
    const wins: number[] = [];
    for (let position = 0; position < ITEM_COUNT; position += 1) {
      const vault = await buildVault(items, position);
      const game = await createSecondPreimageChallenge({ vault });
      const given = await info(game);
      const item = Uint8Array.from([...await sha256(given.item), ...given.proof[0]!.hash]);
      if ((await game.finish(game.parseResult({ item, proof: given.proof.slice(1) }))).won) wins.push(position);
    }
    expect(wins).toEqual([0, 2, 4, 6]);
  });

  it('makes a new list and a new position for every game', async () => {
    const vaults = await Promise.all(Array.from({ length: 200 }, freshVault));
    const items = vaults.flatMap((vault) => vault.items);
    expect(items).toHaveLength(200 * ITEM_COUNT);
    expect(new Set(items).size).toBe(items.length);
    expect(items.every((item) => /^record [0-9a-f]{16}$/.test(item))).toBe(true);
    expect(new Set(vaults.map((vault) => vault.naive.root.hash)).size).toBe(200);
    // A position is missing from 200 games with probability below 8 × (7/8)^200, about 2 in 10^11.
    expect([...new Set(vaults.map((vault) => vault.position))].sort()).toEqual([0, 1, 2, 3, 4, 5, 6, 7]);

    // A forgery made for one game does not work in the next game.
    const [first, second] = [vaults[0]!, vaults[1]!];
    const game = await createSecondPreimageChallenge({ vault: first });
    const answer = game.parseResult(await forge(await info(game)));
    expect(await conditions(answer, first)).toMatchObject({ won: true });
    expect(await conditions(answer, second)).toMatchObject({ naiveAccepts: false, won: false });
  });

  it('accepts every honest item in both trees, so a refusal in the RFC 6962 tree means something', async () => {
    const { items } = await freshVault();
    for (let position = 0; position < ITEM_COUNT; position += 1) {
      const vault = await buildVault(items, position);
      const game = await createSecondPreimageChallenge({ vault });
      const { item, proof } = await info(game);
      expect(await conditions(game.parseResult({ item, proof }), vault))
        .toEqual({ naiveAccepts: true, neverInList: false, rfc6962Refuses: false, won: false });
    }
  });

  it('needs an accepting naive verifier, a new item and an RFC 6962 refusal, each on its own', async () => {
    const vault = await fixtureVault();
    const all = { naiveAccepts: true, neverInList: true, rfc6962Refuses: true, won: true };
    const forged = fixtureForgery();
    expect(await conditions(forged, vault)).toEqual(all);

    // The naive verifier refuses: the whole proof, the wrong side, a changed item, no proof at all.
    const [first, ...rest] = forged.proof;
    for (const answer of [
      { ...forged, proof: fixture.honest_proof },
      { ...forged, proof: [{ ...first!, position: 'left' as const }, ...rest] },
      { ...forged, item: forged.item.map((byte, index) => (index === 0 ? byte ^ 1 : byte)) },
      { ...forged, proof: [] },
    ]) {
      expect(await conditions(answer, vault)).toEqual({ ...all, naiveAccepts: false, won: false });
    }

    // The item is in the list. A second tree made from another list refuses the honest proof.
    const honest = { item: bytes(fixture.items_hex[fixture.position]!), proof: fixture.honest_proof };
    const { rfc6962 } = await freshVault();
    expect(await conditions(honest, { ...vault, rfc6962 })).toEqual({ ...all, neverInList: false, won: false });

    // All eight items count as listed, not only the one that the student received.
    for (const [index, item] of fixture.items_hex.entries()) {
      const { siblings } = await generateProof(vault.naive, index);
      expect(await conditions({ item: bytes(item), proof: siblings }, { ...vault, rfc6962 }))
        .toEqual({ ...all, neverInList: false, won: false });
    }

    // A second verifier without prefixes accepts the forgery too, and that is not a win.
    expect(await conditions(forged, { ...vault, rfc6962: vault.naive }))
      .toEqual({ ...all, rfc6962Refuses: false, won: false });
  });

  it('works because neither verifier checks how many steps a proof has', async () => {
    const vault = await fixtureVault();
    const honest = await generateProof(vault.naive, vault.position);
    expect(await verifyIndexedProof(honest)).toBe(true);
    for (const index of fixture.forgeries.keys()) {
      const { item, proof } = fixtureForgery(index);
      const forged: InclusionProof = {
        ...honest,
        leafHash: hex(await sha256(item)),
        siblings: proof.map((step) => ({ ...step, isSelfCopy: false })),
      };
      expect(await verifyProof(forged)).toBe(true);
      // The lab's other verifier knows that the list has eight items, and refuses at every position.
      for (let leafIndex = 0; leafIndex < ITEM_COUNT; leafIndex += 1) {
        expect(await verifyIndexedProof({ ...forged, leafIndex })).toBe(false);
      }
    }
  });

  it('never lets simple answers without the idea win', async () => {
    const vault = await freshVault();
    const game = await createSecondPreimageChallenge({ vault });
    const { item, proof, root } = await info(game);
    const steps = proof.map(({ position, hash }) => ({ position: position as Step['position'], hash: hex(hash) }));
    const answers: Forgery[] = [
      { item: new Uint8Array(), proof: [] },
      { item: new Uint8Array(64), proof: steps.slice(1) },
      { item: root, proof: [] },
      { item: proof[0]!.hash, proof: steps },
      { item: await sha256(item), proof: steps },
      { item, proof: steps.slice(1) },
      { item, proof: [...steps].reverse() },
      { item: utf8('record 0000000000000000'), proof: steps },
      { item: new Uint8Array(16_384), proof: Array.from({ length: 800 }, () => steps[0]!) },
    ];
    for (const answer of answers) expect(await conditions(answer, vault)).toMatchObject({ won: false });
  });

  it('names the first thing that went wrong in plain words', async () => {
    const vault = await fixtureVault();
    const explain = async (answer: Forgery, where = vault): Promise<string> => {
      const { title, detail } = explainForgery(await evaluateForgery(answer, where), answer, where);
      return `${title}: ${detail}`;
    };
    const forged = fixtureForgery();
    expect(await explain(forged)).toMatch(/^Forged item accepted: .*your item of 64 bytes.*never in the list.*RFC 6962 verifier refused/);

    const root = fixture.naive_levels[3]![0]!.slice(0, 12);
    const whole = await explain({ ...forged, proof: fixture.honest_proof });
    expect(whole).toMatch(/^The naive verifier refused this answer: .*lead to a root that starts with [0-9a-f]{12}\./);
    expect(whole).toContain(`The root of the naive tree starts with ${root}.`);
    expect(whole).not.toContain(`lead to a root that starts with ${root}`);

    const honest = { item: bytes(fixture.items_hex[fixture.position]!), proof: fixture.honest_proof };
    expect(await explain(honest)).toMatch(/^Accepted, but not forged: .*really is in the list/);
    expect(await explain(forged, { ...vault, rfc6962: vault.naive }))
      .toMatch(/^Both verifiers accepted this answer: .*fool only the naive verifier/);
  });

  it('stops the game on a wrong return value, with words that say what to change', async () => {
    const game = await createSecondPreimageChallenge({ vault: await fixtureVault() });
    const { item, proof } = await info(game);
    expect(game.parseResult({ item, proof })).toEqual({ item, proof: fixture.honest_proof });
    expect(game.parseResult({ item, proof: [] })).toEqual({ item, proof: [] });

    const wrong = (answer: unknown): (() => unknown) => () => game.parseResult(answer);
    for (const answer of [null, 7, 'text', item, [item, proof], { item }, { proof }, { item, proof, root: item }, { message: item, tag: item }]) {
      expect(wrong(answer)).toThrow(/dictionary with exactly two entries: "item" and "proof"/);
    }
    for (const text of ['record', 7, null, [1, 2]]) {
      expect(wrong({ item: text, proof })).toThrow(/"item" must be bytes.*\.encode\(\)/);
    }
    for (const notList of ['left', item, null, { position: 'left', hash: item }]) {
      expect(wrong({ item, proof: notList })).toThrow(/"proof" must be a list of steps/);
    }
    for (const step of [null, 'left', proof[0]!.hash, ['left', proof[0]!.hash], { position: 'left' }, { ...proof[0]!, side: 1 }]) {
      expect(wrong({ item, proof: [proof[0], step] })).toThrow(/proof\[1\] must be a dictionary with exactly two entries: "position" and "hash"/);
    }
    for (const position of ['LEFT', 'up', 0, null]) {
      expect(wrong({ item, proof: [{ ...proof[0]!, position }] })).toThrow(/proof\[0\]\["position"\] must be the text "left" or "right"/);
    }
    for (const hash of [new Uint8Array(31), new Uint8Array(33), new Uint8Array(64), hex(proof[0]!.hash), null]) {
      expect(wrong({ item, proof: [{ ...proof[0]!, hash }] })).toThrow(/proof\[0\]\["hash"\] must be exactly 32 bytes/);
    }
  });

  it('stops the game on an argument to info() and on too many calls', async () => {
    const vault = await fixtureVault();
    const game = await createSecondPreimageChallenge({ vault });
    await expect(game.oracles.info!('item')).rejects.toThrow(/nothing between the parentheses/);
    await expect(game.oracles.info!(null)).rejects.toThrow(/ended/);

    const busy = await createSecondPreimageChallenge({ vault });
    for (let call = 0; call < INFO_LIMIT; call += 1) await busy.oracles.info!([]);
    await expect(busy.oracles.info!([])).rejects.toThrow(/at most 8 calls/);
  });

  it('records the list, both roots and both decisions after the game', async () => {
    const vault = await fixtureVault();
    const game = await createSecondPreimageChallenge({ vault });
    const outcome = await game.finish(game.parseResult({
      item: fixtureForgery().item,
      proof: wire(fixtureForgery().proof),
    }));
    expect(outcome.record).toEqual({
      exercise: 'second-preimage',
      list: [...vault.items],
      given_item: vault.items[fixture.position],
      returned_item_hex: fixture.forgeries[0]!.item_hex,
      returned_proof: fixture.forgeries[0]!.proof,
      item_was_in_the_list: false,
      naive_verifier: 'accept',
      naive_root: fixture.naive_levels[3]![0],
      naive_root_from_answer: fixture.naive_levels[3]![0],
      rfc6962_verifier: 'reject',
      rfc6962_root: fixture.rfc6962_levels[3]![0],
      rfc6962_item_hex: fixture.forgeries[0]!.rfc6962_item_hex,
      rfc6962_root_from_answer: fixture.forgeries[0]!.rfc6962_rebuilt_root,
    });
    expect(moveToRfc6962(fixtureForgery(), vault).proof).toEqual(fixture.forgeries[0]!.rfc6962_proof);
  });
});
