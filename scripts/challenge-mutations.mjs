/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/second-preimage.ts';
export const testFile = 'tests/second-preimage-challenge.test.ts';

const contract = 'pins the number of items, the free info calls and every value that info() gives';
const trees = 'uses the naive tree that OpenSSL computes and the published RFC 6962 tree';
const openssl = 'judges all three OpenSSL forgeries from one honest proof as computed';
const newGame = 'makes a new list and a new position for every game';
const honest = 'accepts every honest item in both trees, so a refusal in the RFC 6962 tree means something';
const conditions = 'needs an accepting naive verifier, a new item and an RFC 6962 refusal, each on its own';
const words = 'names the first thing that went wrong in plain words';
const answers = 'stops the game on a wrong return value, with words that say what to change';
const calls = 'stops the game on an argument to info() and on too many calls';
const record = 'records the list, both roots and both decisions after the game';

export const mutations = [
  // The win conditions, each removed on its own.
  { name: 'the naive decision is ignored', owner: conditions,
    before: 'const naiveAccepts = naive.accepted;',
    after: 'const naiveAccepts = true;' },
  { name: 'an item from the list counts as a new item', owner: conditions,
    before: 'const neverInList = !vault.items.some((listed) => hexString(utf8(listed)) === itemHex);',
    after: 'const neverInList = true;' },
  { name: 'only the given item counts as an item from the list', owner: conditions,
    before: '!vault.items.some(',
    after: '![vault.items[vault.position]!].some(' },
  { name: 'the RFC 6962 decision is ignored', owner: conditions,
    before: 'const rfc6962Refuses = !rfc6962.accepted;',
    after: 'const rfc6962Refuses = true;' },
  { name: 'the naive verifier is dropped from the win', owner: conditions,
    before: 'won: naiveAccepts && neverInList && rfc6962Refuses,',
    after: 'won: neverInList && rfc6962Refuses,' },
  { name: 'the new item is dropped from the win', owner: conditions,
    before: 'won: naiveAccepts && neverInList && rfc6962Refuses,',
    after: 'won: naiveAccepts && rfc6962Refuses,' },
  { name: 'the RFC 6962 refusal is dropped from the win', owner: conditions,
    before: 'won: naiveAccepts && neverInList && rfc6962Refuses,',
    after: 'won: naiveAccepts && neverInList,' },

  // The two trees and the two verifiers.
  { name: 'the naive tree uses the prefixes', owner: trees,
    before: "naive: await buildMerkleTree([...items], 'promote', false),",
    after: "naive: await buildMerkleTree([...items], 'promote', true)," },
  { name: 'the RFC 6962 tree has no prefixes', owner: trees,
    before: "rfc6962: await buildMerkleTree([...items], 'promote', true),",
    after: "rfc6962: await buildMerkleTree([...items], 'promote', false)," },
  { name: 'the naive verifier hashes items with a prefix', owner: openssl,
    before: 'leafHash: await hashLeafBytes(answer.item, tree.domainSeparation),',
    after: 'leafHash: await hashLeafBytes(answer.item, true),' },
  { name: 'the naive verifier hashes nodes with a prefix', owner: openssl,
    before: 'domainSeparation: tree.domainSeparation,',
    after: 'domainSeparation: true,' },

  // Moving the same forgery to the RFC 6962 tree. Without it, every refusal there is empty.
  { name: 'the answer is not moved to the RFC 6962 tree', owner: honest,
    before: 'const moved = moveToRfc6962(answer, vault);',
    after: 'const moved = answer;' },
  { name: 'the proof is not moved', owner: honest,
    before: '({ position, hash: move(hash) })',
    after: '({ position, hash })' },
  { name: 'the left half of the tree is not moved', owner: honest,
    before: 'if (from.left && to.left) samePlace(from.left, to.left, pairs);',
    after: '' },
  { name: 'the right half of the tree is not moved', owner: honest,
    before: 'if (from.right && to.right) samePlace(from.right, to.right, pairs);',
    after: '' },
  { name: 'the two hashes inside a forged item are not moved', owner: openssl,
    before: 'const isTwoHashes = item.length === 2 * HASH_BYTES;',
    after: 'const isTwoHashes = false;' },

  // What is new in every game.
  { name: 'every game has the same list', owner: newGame,
    before: '() => `record ${hexString(randomBytes(8))}`',
    after: "(_, index) => `record ${String(index).padStart(16, '0')}`" },
  { name: 'only 256 different items are possible', owner: newGame,
    before: 'randomBytes(8)',
    after: 'randomBytes(1)' },
  { name: 'the student always gets the first item', owner: newGame,
    before: 'randomBytes(1)[0]! % ITEM_COUNT',
    after: '0' },
  { name: 'the last four positions are never used', owner: newGame,
    before: 'randomBytes(1)[0]! % ITEM_COUNT',
    after: 'randomBytes(1)[0]! % 4' },

  // What info() gives, and how often.
  { name: 'info() gives a different item', owner: contract,
    before: 'item: utf8(vault.items[vault.position]!),',
    after: 'item: utf8(vault.items[0]!),' },
  { name: 'info() gives a proof with one step missing', owner: contract,
    before: 'proof: honest.siblings.map(',
    after: 'proof: honest.siblings.slice(1).map(' },
  { name: 'info() gives the wrong side for every step', owner: contract,
    before: '({ position, hash: hexBytes(hash) })',
    after: "({ position: position === 'left' ? 'right' : 'left', hash: hexBytes(hash) })" },
  { name: 'info() gives the root of the other tree', owner: contract,
    before: 'root: hexBytes(vault.naive.root.hash),',
    after: 'root: hexBytes(vault.rfc6962.root.hash),' },
  { name: 'info() gives the whole list away', owner: contract,
    before: 'const info: WireValue = {',
    after: 'const info: WireValue = {\n    list: [...vault.items],' },
  { name: 'a list of sixteen items', owner: contract,
    before: 'export const ITEM_COUNT = 8;',
    after: 'export const ITEM_COUNT = 16;' },
  { name: 'more free calls than the page says', owner: contract,
    before: 'export const INFO_LIMIT = 8;',
    after: 'export const INFO_LIMIT = 9;' },
  { name: 'the call limit is not enforced', owner: calls,
    before: 'publicLimit: INFO_LIMIT,',
    after: 'publicLimit: INFO_LIMIT + 1,' },
  { name: 'info() accepts an argument', owner: calls,
    before: 'if (!empty) throw',
    after: 'if (false && !empty) throw' },

  // Wrong answers must be errors, never losses or wins.
  { name: 'extra entries in a dictionary are ignored', owner: answers,
    before: 'return found.length === keys.length && keys.every((key) => found.includes(key));',
    after: 'return keys.every((key) => found.includes(key));' },
  { name: 'the names of the entries are not checked', owner: answers,
    before: 'return found.length === keys.length && keys.every((key) => found.includes(key));',
    after: 'return found.length === keys.length;' },
  { name: 'text is quietly turned into an item', owner: answers,
    before: 'if (!(item instanceof Uint8Array)) {',
    after: "if (typeof item === 'string') return { item: utf8(item), proof: [] };\n  if (!(item instanceof Uint8Array)) {" },
  { name: 'a proof that is not a list counts as empty', owner: answers,
    before: 'if (!Array.isArray(proof)) {',
    after: 'if (!Array.isArray(proof)) return { item, proof: [] };\n  if (!Array.isArray(proof)) {' },
  { name: 'any text is accepted as a side', owner: answers,
    before: "if (position !== 'left' && position !== 'right') {",
    after: "if (typeof position !== 'string') {" },
  { name: 'a hash of any length is accepted', owner: answers,
    before: 'if (!(hash instanceof Uint8Array) || hash.length !== HASH_BYTES) {',
    after: 'if (!(hash instanceof Uint8Array)) {' },
  { name: 'the last step of a returned proof is dropped', owner: answers,
    before: 'proof: proof.map(readStep)',
    after: 'proof: proof.slice(0, 2).map(readStep)' },

  // What the student and the teacher read after a game.
  { name: 'an honest item is explained as accepted by both verifiers', owner: words,
    before: 'if (!result.neverInList) {',
    after: 'if (result.neverInList) {' },
  { name: 'the message shows the wrong root', owner: words,
    before: '${start(result.naive.rebuiltRoot)}',
    after: '${start(vault.naive.root.hash)}' },
  { name: 'the message shows the root of the RFC 6962 tree', owner: words,
    before: '${start(vault.naive.root.hash)}',
    after: '${start(vault.rfc6962.root.hash)}' },
  { name: 'the record swaps the RFC 6962 decision', owner: record,
    before: "rfc6962_verifier: result.rfc6962Refuses ? 'reject' : 'accept',",
    after: "rfc6962_verifier: result.rfc6962Refuses ? 'accept' : 'reject'," },
  { name: 'the record says that a new item was in the list', owner: record,
    before: 'item_was_in_the_list: !result.neverInList,',
    after: 'item_was_in_the_list: result.neverInList,' },
];
