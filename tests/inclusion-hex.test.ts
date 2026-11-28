import { describe, expect, it } from 'vitest';
import { buildMerkleTree, generateProof, recomputeRoot, verifyIndexedProof, verifyProof } from '../src/merkle';

describe('SHA-256 hexadecimal representation', () => {
  for (const leaves of [['one'], ['one', 'two', 'three']]) {
    it(`accepts identical digest bytes in upper and lower case for ${leaves.length} leaves`, async () => {
      const tree = await buildMerkleTree(leaves);
      const proof = await generateProof(tree, leaves.length - 1);
      const upper = {
        ...proof,
        leafHash: proof.leafHash.toUpperCase(),
        root: proof.root.toUpperCase(),
        siblings: proof.siblings.map(step => ({ ...step, hash: step.hash.toUpperCase() })),
      };
      expect(await recomputeRoot(upper)).toBe(proof.root);
      expect(await verifyProof(upper)).toBe(true);
      expect(await verifyIndexedProof(upper)).toBe(true);
    });
  }
});
