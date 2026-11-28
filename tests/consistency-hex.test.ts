import { expect, it } from 'vitest';
import { consistencyProof, rootOf, verifyConsistencyProof } from '../src/consistency';

it('compares SHA-256 digest bytes across hexadecimal letter case', async () => {
  const entries = ['first', 'second', 'third', 'fourth', 'fifth'];
  const newRoot = await rootOf(entries);
  for (const size of [1, 2, 3, 5]) {
    const oldRoot = await rootOf(entries.slice(0, size));
    const proof = await consistencyProof(entries, size);
    const result = await verifyConsistencyProof(size, entries.length, oldRoot.toUpperCase(), newRoot,
      proof.map(hash => hash.toUpperCase()));
    expect(result.ok).toBe(true);
    expect(result.reconstructedOldRoot?.toLowerCase()).toBe(oldRoot);
    expect(result.reconstructedNewRoot?.toLowerCase()).toBe(newRoot);
  }
});
