# crypto-lab-merkle-vault

[![crypto-lab portfolio](https://img.shields.io/badge/crypto--lab-portfolio-blue?style=flat-square)](https://systemslibrarian.github.io/crypto-lab/)
[![Deploy to GitHub Pages](https://github.com/systemslibrarian/crypto-lab-merkle-vault/actions/workflows/pages.yml/badge.svg)](https://github.com/systemslibrarian/crypto-lab-merkle-vault/actions/workflows/pages.yml)

## What It Is

crypto-lab-merkle-vault implements binary Merkle trees and inclusion proofs using SHA-256 via the Web Crypto API. A Merkle tree is a binary hash tree where leaf nodes contain hashes of data items and internal nodes contain hashes of their children, producing a single root hash that cryptographically commits to the entire dataset. An inclusion proof demonstrates that a specific item is in the tree using only O(log n) hashes - for a million leaves, the upper bound is 20 sibling hashes. A promoted unpaired node adds no sibling. In a five-leaf tree under promotion, the first four paths need three sibling hashes each (96 bytes), and the final path needs one (32 bytes). The binding claim relies on SHA-256 collision and second-preimage resistance, canonical digest parsing, correct path/size rules, and authentication of the trusted root. Domain separation prefixes (0x00 for leaves, 0x01 for internal nodes) put leaf and internal encodings in distinct input domains, preventing the structural second-preimage attack demonstrated here under those computational assumptions.

The live tree is **drawn** — SVG connector lines run from every parent node to its two children — and generating a proof **highlights the exact sibling consumed at each level** as the target leaf climbs to the root. A step-by-step **"walk the proof"** mode advances one level at a time, showing the running hash, the sibling being combined, and the resulting parent, with the corresponding tree nodes lighting up in sync — so O(log n) siblings become an internalized mechanism rather than a text list. When the climb reaches the top, the recomputed root and the committed root are shown **side by side and asserted equal byte-for-byte** (turning green on a match, red after a tamper) instead of a bare "VALID" line.

**The second-preimage attack is mounted, not described.** A domain-separation toggle rebuilds the same items under the naive convention — `leaf = SHA-256(data)`, `node = SHA-256(L || R)`, no prefixes — and then runs the attack the prefixes exist to stop. Take the internal node above leaves 0 and 1: its 64 raw child bytes `L || R` are themselves a valid leaf payload whose leaf hash *is* that node's hash. Presented with the sibling path from that node upward, the ordinary side-flag replay `verifyProof()` rebuilds the genuine committed root for 64 bytes that were never in the list. The page shows the impersonated node, the forged payload, its leaf hash, the collision check, the recomputed root, and the verifier's own verdict — then the identical computation under RFC 6962, where distinct prefixed input domains make the same structural substitution fail under the SHA-256 collision/second-preimage assumption. One byte of prefix is the entire difference, and both outcomes are computed on every render. Normal numbered-leaf checks use `verifyIndexedProof()`, which derives the path from the claimed index, tree size, and odd-node convention. In the **Challenge**, students write this forgery themselves in Python and measure how often it works.

**Consistency (append-only) proofs.** An inclusion proof says an item is in the tree you published; it says nothing about whether today's tree is last week's tree plus new entries. The RFC 6962 §2.1.2 consistency proof is the check a log auditor actually runs, and it now has its own panel: choose what the log operator did between the two published roots — append honestly, rewrite an old entry, delete one, or reorder two — and the RFC 9162 verification algorithm runs against the old root the auditor already holds. Every tampering case still *grows* the log, so nothing is caught merely because the size shrank. The panel prints the old and new roots, the O(log n) proof hashes, and the roots the replay actually rebuilds, each flagged against the root it is supposed to equal — so a rejection shows its own reasoning instead of asserting a verdict.

**Odd-node handling is selectable, and the default is the safe one.** When a level has an odd number of nodes, the demo defaults to the RFC 6962 rule — the lone node is *promoted* (carried up unchanged), never duplicated. A "Bitcoin — duplicate" mode is also provided, which instead hashes the lone node with a copy of itself. That Bitcoin convention is the exact CVE-2012-2459 block-malleability pattern: the leaf lists `[a,b,c]` and `[a,b,c,c]` hash to the *same* root. The app computes both roots live from real SHA-256 so you can see the collision appear in Bitcoin mode and disappear in RFC 6962 mode. To keep the core build/prove/tamper loop uncluttered for a first read, the odd-node selector and this malleability demonstration live in a collapsed **"Advanced"** subsection beneath the main loop. This is why the "per RFC 6962" framing above is honest for the default construction, and the vulnerable mode is clearly labelled as such.

## Where This Sits Next to crypto-lab-merkle-proofs

Two labs in this catalog cover Merkle trees, and they are not interchangeable. **This one is about
the structure**: the tree is drawn with parent→child connectors, a single proof is *walked* one level
at a time with the corresponding nodes lighting up as the running hash rises, the recomputed and
committed roots are asserted equal byte for byte at the top, and the odd-node convention, the
second-preimage attack, and the append-only audit are each mounted against the tree you personally
built. **[crypto-lab-merkle-proofs](https://systemslibrarian.github.io/crypto-lab-merkle-proofs/) is
about proof semantics**: the trust model of who supplies the root, byte-level hash preimages for
every step, RFC 9162 index-based verification, and a pinned real Certificate Transparency entry
checked against Google's Argon log. Start here for *what a Merkle tree is and how one climb works*;
go there for *what a proof does and does not entitle you to believe*.

## When to Use It

- Use Merkle trees when you need to commit to a large dataset and later prove membership of individual items efficiently - blockchain transactions, certificate logs, software package manifests.
- Use inclusion proofs when verifiers cannot download the full dataset but need cryptographic assurance that a specific item is present.
- Use append-only Merkle logs (as in Certificate Transparency) when you need a tamper-evident audit trail where deletions are detectable — the consistency-proof panel on the page runs exactly that check, including the rewrite, delete, and reorder cases it catches.
- Ordinary positional Merkle trees do not prove absence. Use a sparse or ordered authenticated map with defined key/boundary semantics, or an accumulator construction that specifically supports non-membership proofs.
- Do not omit domain separation prefixes - the second preimage attack on trees without 0x00/0x01 prefixes is a real structural vulnerability, not a theoretical concern.
- Do NOT treat this as production code - it is a teaching demo for exploring Merkle tree structure and proofs, not a hardened transparency-log library.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-merkle-vault](https://systemslibrarian.github.io/crypto-lab-merkle-vault/)**

Enter up to 16 items (or use the library catalog, Git commits, or transaction presets), build the tree with real SHA-256, select any leaf, and generate an inclusion proof. The tree is drawn with parent→child connector lines, and generating a proof highlights the sibling pulled in at each level. Press **"Walk the proof"** to climb one level at a time — the running hash, the sibling being combined, and the resulting parent are shown while the matching tree nodes light up. At the top, the recomputed root is asserted equal to the committed root byte-for-byte. Click "Tamper leaf" to modify one item and watch the root change, the highlighted proof path flag as tampered, and the equality assertion turn red. The gated **Advanced** subsection exposes the odd-node convention (RFC 6962 promote vs Bitcoin duplicate): in Bitcoin mode a proof that lands on a self-copied position is flagged as an "odd-leaf duplication leak," and the live malleability panel recomputes `root([a,b,c])` vs `root([a,b,c,c])` under both conventions. The proof size calculator shows how O(log n) scales to billions of items.

## Challenge: Forge an Item in Python

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-merkle-vault/#challenge) lets
students write and run Python in the page. It has one exercise, at intermediate level: make the naive
verifier accept an item that was never in the list. The naive verifier is the one without domain
separation in Section B2.

| What the program receives | What it must return |
| --- | --- |
| one item from a list of eight, its honest proof (three steps) and the root of the naive tree | an item that was never in the list, and a proof that leads from it to the same root |

Every game makes a new list of eight random items and picks one of them at random. A game is won
only when all of these are true:

1. The naive verifier accepts the item and the proof for the root of that game.
2. The item was never in the list.
3. The RFC 6962 verifier refuses the same forgery.

For the third check, the game builds a second tree from the same list with the RFC 6962 prefixes.
It replaces every hash in the answer with the hash at the same place in that tree. An honest
answer is accepted in both trees, so a refusal in the second one means something.

Neither verifier in the game checks how many steps a proof has. A verifier that also knows the size
of the list, such as `verifyIndexedProof()`, refuses the shorter proof. The prefixes stop the
forgery even when the verifier does not know the size.

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval.
The worked solution wins every game. The starter wins none, and neither does a program that
returns the right 64 bytes but keeps the first step of the honest proof. A program that ignores
the side of the first hash wins about half of its games. An exception, a wrong return type or a
timeout stops the run as an error and is never counted as a win. The result is about this lab's
small tree without prefixes, not about SHA-256 or RFC 6962.

The trees and the verifier are the same ones the exhibits use, in `src/merkle.ts`. The rules of the
game are in `src/challenge/second-preimage.ts`. Python runs in the browser with Pyodide, which is
served from this site and is loaded only after the first run.

**Python kit.** The panel links to `merkle-vault-python-kit.zip`, which plays the same game on
your own computer. It needs Python 3.10 or newer and nothing else. Its source is in
[`python/`](python/), with its own [README](python/README.md).

## What Can Go Wrong

- Missing domain separation: without 0x00/0x01 prefixes, an internal node hash can be presented as a leaf hash, constructing a valid-looking proof for data not in the tree (second preimage attack on tree structure). **You can run this on the page** — flip the convention to "No domain separation" and the forged 64-byte payload is accepted by the real verifier; flip it back and the same payload is refused.
- Odd-leaf duplication leaks: duplicating the last leaf to even the tree can allow an attacker to forge proofs for the duplicated position - implementations should track which positions are real vs. duplicated. This demo lets you switch into that (Bitcoin) mode and see it: `[a,b,c]` and `[a,b,c,c]` collide on one root (CVE-2012-2459), and any proof step that is a self-copy is flagged. The RFC 6962 default (promote, not duplicate) removes the leak entirely.
- Root confusion across trees: a valid inclusion proof is only meaningful relative to a specific root. Without binding the root to a signed, timestamped commitment, an attacker can substitute a different tree with the same structure.
- Hash function weakness: the binding claim depends on the hash's collision and second-preimage resistance, while canonical parsing, correct path/size rules, and authenticated roots remain separate requirements. SHA-1-based Merkle trees (early Git) are weakened by SHAttered - Git is migrating to SHA-256.
- Path, size, and index confusion: ambiguous encodings or unbound tree size/index can let one proof be interpreted as a different position or tree shape. A fixed leaf hash and ordered sibling replay still computes one root; the danger is accepting the wrong interpretation or unauthenticated root.

## Real-World Usage

- Git object model: a commit object references a tree object by hash, and each tree references its subtrees and blobs by hash, forming a Merkle DAG over the directory structure rather than a balanced binary tree. Changing one file changes every hash above it, making the entire repository history tamper-evident. The default object hash is still SHA-1 (hardened against SHAttered since v2.13); SHA-256 is available as an opt-in repository format.
- Bitcoin SPV: lightweight clients verify transaction inclusion against a block header's Merkle root. One 80-byte header plus a proof is not, by itself, canonical-chain authentication; header-chain work/finality and eclipse resistance are separate.
- Certificate Transparency (RFC 6962): publicly trusted TLS certificates are logged in append-only Merkle logs; Chrome and Safari require Signed Certificate Timestamps (a log's signed promise to include the certificate) at connection time, and auditors later check the corresponding Merkle inclusion proofs against the log's signed tree head.
- Package managers, as a contrast: npm, Yarn, and Cargo do *not* build Merkle trees. They pin a flat, independent hash per artifact - npm and Yarn record a Subresource-Integrity `integrity` string (normally sha512) for each tarball in `package-lock.json` / `yarn.lock`, and Cargo records a sha256 `checksum` per package in `Cargo.lock`. That detects a tampered download, but there is no root and no O(log n) inclusion proof: verifying one package means holding a hash for every package. The tree structure in this demo is exactly what buys you the logarithmic proof.
- Ethereum state trie: Ethereum's Patricia-Merkle trie commits to the entire world state (all account balances and contract storage) in each block header.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-merkle-vault
cd crypto-lab-merkle-vault
npm install
npm run dev      # dev server
```

## Build & Verify

```bash
npm test                          # crypto unit tests (KATs, round-trip, forgery, CVE-2012-2459, second-preimage, consistency, fuzz), then the Python kit tests
npm run build                     # tsc --noEmit + vite build
npm run test:a11y                 # Playwright: WCAG A/AA gate (axe-core) + e2e/demo.spec.ts behaviour gate + the Challenge
npm run test:challenge-mutations  # proves that the Challenge tests notice a broken rule
```

- **80 unit tests**, 15 of them for the Challenge.
- **17 tests for the Python kit**, which has its own separate Python version of both trees and both
  verifiers. They need Python 3.10 or newer.
- **29 browser tests**, 12 of them for the Challenge. The Challenge tests run the starter, the
  solution and several wrong programs with real Python in the page. They also check the finished
  panel for accessibility problems on a desktop, a phone and a small phone screen.
- **41 deliberate mistakes** in the rules of the Challenge, applied one at a time. Each one
  changes the production build and makes a named test fail. The measured hashes are in
  `mutation-evidence-challenge.json`.

`python/fixtures/second-preimage.json` holds the trees and forgeries that the page and the kit must
both judge in the same way. They were computed with the OpenSSL command line, not with this lab's
code. The tree with prefixes equals the eight-item RFC 6962 test tree published in the open-source
library [transparency-dev/merkle](https://github.com/transparency-dev/merkle/blob/main/testonly/constants.go).

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original Merkle tree paper.** Ralph C. Merkle. A Digital Signature Based on a Conventional Encryption Function. Advances in Cryptology - CRYPTO '87, Springer, 1988, pp. 369-378. [doi:10.1007/3-540-48184-2_32](https://doi.org/10.1007/3-540-48184-2_32). A signature scheme built from a conventional encryption function, and the paper usually cited for the hash tree that carries Merkle's name: the tree whose root, sibling path and climb this lab draws.
- **Merkle-tree protocol reference.** B. Laurie, A. Langley, E. Kasper. Certificate Transparency. RFC 6962, 2013. [doi:10.17487/RFC6962](https://doi.org/10.17487/RFC6962). The published Certificate Transparency tree and proof reference. The lab separately identifies its tree-shape conventions.
- **Why the leaf and node prefixes work.** Joan Daemen, Bart Mennink, Gilles Van Assche. Sound Hashing Modes of Arbitrary Functions, Permutations, and Block Ciphers. IACR Transactions on Symmetric Cryptology 2018(4), 2018, pp. 197-228. [doi:10.46586/tosc.v2018.i4.197-228](https://doi.org/10.46586/tosc.v2018.i4.197-228). Gives simple proofs, with tight indifferentiability bounds, that a hashing mode, Merkle trees included, is sound when each input to the primitive is made of message bits, chaining-value bits and bits that depend only on the mode and the message length, and the mode meets a few easy-to-check conditions. The 0x00 and 0x01 prefixes are bits of that last kind; Section B2 and the Challenge show the forgery that works when they are left out.
- **Security of Certificate Transparency logs.** Benjamin Dowling, Felix Günther, Udyani Herath, Douglas Stebila. Secure Logging Schemes and Certificate Transparency. Computer Security - ESORICS 2016, Springer, 2016, pp. 140-158. [doi:10.1007/978-3-319-45741-3_8](https://doi.org/10.1007/978-3-319-45741-3_8). A formal study of secure logging schemes applied to Certificate Transparency, the append-only Merkle log whose consistency check Section B3 runs and whose signed tree heads Section C describes.
- **Position binding without a collision-resistant node hash.** Thomas Coratger, Dmitry Khovratovich, Bart Mennink, Benedikt Wagner. The Billion Dollar Merkle Tree. ACM SIGSAC Conference on Computer and Communications Security (CCS 2026), 2026, pp. 3070-3084. [doi:10.1145/3830454.3832730](https://doi.org/10.1145/3830454.3832730). Analyses the widely deployed Merkle tree of Plonky3, whose 2-to-1 compression function is neither collision-resistant nor one-way, and proves that hashing the data before they become leaves still makes the tree position-binding. A contrast to this lab, where binding rests on SHA-256 collision resistance and on hashing leaves and inner nodes differently.
- **SHA-256 hash function.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). The defining hash standard for leaf and parent digests.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Merkle Proofs](https://systemslibrarian.github.io/crypto-lab-merkle-proofs/)
- [Babel Hash](https://systemslibrarian.github.io/crypto-lab-babel-hash/)
- [Hash Zoo](https://systemslibrarian.github.io/crypto-lab-hash-zoo/)
- [SPHINCS+ Ledger](https://systemslibrarian.github.io/crypto-lab-sphincs-ledger/)
- [LMS Ledger](https://systemslibrarian.github.io/crypto-lab-lms-ledger/)
- [Collision Vault](https://systemslibrarian.github.io/crypto-lab-collision-vault/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
