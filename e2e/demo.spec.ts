import { expect, test, type Page } from '@playwright/test';

/**
 * Functional gate for the two exhibits this demo used to only describe: the
 * second-preimage forgery and the append-only consistency proof.
 *
 * Every assertion reads a value the browser computed during the run. The
 * verdicts come from verifyProof() and verifyConsistencyProof(); the hashes are
 * compared against each other rather than against pinned constants, so the test
 * fails if the page ever prints a conclusion its own arithmetic does not
 * support. Failure paths are asserted next to success paths throughout.
 */

const HEX64 = /^[0-9a-f]{64}$/;

async function gotoLab(page: Page): Promise<void> {
  await page.goto('.');
  await expect(page.locator('#section-preimage')).toBeVisible();
}

test.describe('second-preimage attack', () => {
  test('forges an accepted proof without domain separation', async ({ page }) => {
    await gotoLab(page);

    // Default view is the vulnerable convention, where the attack lands.
    await expect(page.locator('[data-ds-mode="naive"]')).toHaveAttribute('aria-checked', 'true');

    const node = (await page.locator('#sp-node').textContent())!.trim();
    const payload = (await page.locator('#sp-payload').textContent())!.trim();
    const leafHash = (await page.locator('#sp-leafhash').textContent())!.trim();
    const recomputed = (await page.locator('#sp-recomputed').textContent())!.trim();
    const committed = (await page.locator('#sp-committed').textContent())!.trim();

    expect(node).toMatch(HEX64);
    // The forged payload is exactly the two children concatenated: 64 bytes.
    expect(payload).toHaveLength(128);
    // Hashed as a leaf it IS the internal node — that is the whole attack.
    expect(leafHash).toBe(node);
    await expect(page.locator('#sp-collides')).toContainText('YES');
    // And the climb reaches the genuine committed root.
    expect(recomputed).toBe(committed);
    await expect(page.locator('#sp-verdict')).toContainText('FORGERY ACCEPTED');
    await expect(page.locator('#sp-verdict')).toHaveClass(/proof-invalid/);
    await expect(page.locator('#sp-cross')).toContainText('rejected');
  });

  test('the same forgery fails once RFC 6962 prefixes are restored', async ({ page }) => {
    await gotoLab(page);
    await page.locator('[data-ds-mode="rfc6962"]').click();
    await expect(page.locator('[data-ds-mode="rfc6962"]')).toHaveAttribute(
      'aria-checked',
      'true',
    );

    const node = (await page.locator('#sp-node').textContent())!.trim();
    const leafHash = (await page.locator('#sp-leafhash').textContent())!.trim();
    const recomputed = (await page.locator('#sp-recomputed').textContent())!.trim();
    const committed = (await page.locator('#sp-committed').textContent())!.trim();

    expect(leafHash).not.toBe(node);
    expect(recomputed).not.toBe(committed);
    await expect(page.locator('#sp-collides')).toContainText('NO');
    await expect(page.locator('#sp-verdict')).toContainText('FORGERY REJECTED');
    await expect(page.locator('#sp-verdict')).toHaveClass(/proof-valid/);
    await expect(page.locator('#sp-cross')).toContainText('accepted');
  });

  test('the attack tracks the tree the learner actually built', async ({ page }) => {
    await gotoLab(page);
    const before = (await page.locator('#sp-committed').textContent())!.trim();

    await page.locator('#leaf-input').fill(['one', 'two', 'three', 'four', 'five'].join('\n'));
    await page.locator('#build-tree').click();

    const after = (await page.locator('#sp-committed').textContent())!.trim();
    expect(after).not.toBe(before);
    // Still a live attack against the new tree, not a stale render.
    expect((await page.locator('#sp-leafhash').textContent())!.trim()).toBe(
      (await page.locator('#sp-node').textContent())!.trim(),
    );
    await expect(page.locator('#sp-verdict')).toContainText('FORGERY ACCEPTED');
  });
});

test.describe('consistency (append-only) proof', () => {
  test('an honest append verifies against the old root', async ({ page }) => {
    await gotoLab(page);

    await expect(page.locator('[data-history="append"]')).toHaveAttribute(
      'aria-checked',
      'true',
    );
    await expect(page.locator('#cons-verdict')).toContainText('APPEND-ONLY CONFIRMED');
    await expect(page.locator('#cons-verdict')).toHaveClass(/proof-valid/);

    const oldRoot = (await page.locator('#cons-oldroot').textContent())!.trim();
    const newRoot = (await page.locator('#cons-newroot').textContent())!.trim();
    expect(oldRoot).toMatch(HEX64);
    expect(newRoot).toMatch(HEX64);
    expect(oldRoot).not.toBe(newRoot);

    // The proof it verified from is the proof it printed, and it is short.
    const listed = await page.locator('.cons-proof li').count();
    const claimed = Number(
      ((await page.locator('#cons-size').textContent()) ?? '').replace(/\D/g, ''),
    );
    expect(listed).toBe(claimed);
    expect(listed).toBeGreaterThan(0);
    const n = Number(((await page.locator('#cons-n').textContent()) ?? '').replace(/\D/g, ''));
    expect(listed).toBeLessThanOrEqual(Math.ceil(Math.log2(n)) + 1);

    // Both halves of the replay land on the roots they are supposed to.
    expect((await page.locator('#cons-rebuilt-old').textContent())!.trim()).toBe(oldRoot);
    expect((await page.locator('#cons-rebuilt-new').textContent())!.trim()).toBe(newRoot);
    await expect(page.locator('[data-rebuilt-match="no"]')).toHaveCount(0);
  });

  test('a rewritten historical entry is caught', async ({ page }) => {
    await gotoLab(page);
    const honestOldRoot = (await page.locator('#cons-oldroot').textContent())!.trim();

    await page.locator('[data-history="rewrite"]').click();
    await expect(page.locator('#cons-verdict')).toContainText('HISTORY TAMPERING DETECTED');
    await expect(page.locator('#cons-verdict')).toHaveClass(/proof-invalid/);

    // The auditor's old root is untouched — it is the log's replay that fails.
    expect((await page.locator('#cons-oldroot').textContent())!.trim()).toBe(honestOldRoot);
    // At least one side of the replay must be flagged as not reproducing the
    // root it is supposed to. Which side depends on whether the old size is a
    // power of two; the failure is real either way.
    const mismatches = page.locator('[data-rebuilt-match="no"]');
    expect(await mismatches.count()).toBeGreaterThan(0);
    for (const id of ['#cons-rebuilt-old', '#cons-rebuilt-new']) {
      const value = (await page.locator(id).textContent())!.trim();
      expect(value).toMatch(HEX64);
    }
  });

  test('deletion and reordering are caught even though the log still grows', async ({ page }) => {
    await gotoLab(page);

    for (const scenario of ['delete', 'reorder']) {
      await page.locator(`[data-history="${scenario}"]`).click();
      const m = Number(((await page.locator('#cons-m').textContent()) ?? '').replace(/\D/g, ''));
      const n = Number(((await page.locator('#cons-n').textContent()) ?? '').replace(/\D/g, ''));
      expect(n, `${scenario}: the log must still grow`).toBeGreaterThan(m);
      await expect(page.locator('#cons-verdict'), scenario).toContainText(
        'HISTORY TAMPERING DETECTED',
      );
      expect(await page.locator('[data-rebuilt-match="no"]').count(), scenario).toBeGreaterThan(0);
    }

    // Returning to the honest case verifies again — the check is not sticky.
    await page.locator('[data-history="append"]').click();
    await expect(page.locator('#cons-verdict')).toContainText('APPEND-ONLY CONFIRMED');
    await expect(page.locator('[data-rebuilt-match="no"]')).toHaveCount(0);
  });
});

test.describe('core inclusion loop still holds', () => {
  test('a proof verifies and a tampered leaf breaks it', async ({ page }) => {
    await gotoLab(page);

    await page.locator('#generate-proof').click();
    await expect(page.locator('.proof-panel')).toBeVisible();
    await expect(page.locator('.proof-panel')).toContainText('Byte-for-byte identical');

    await page.locator('#tamper-leaf').click();
    await expect(page.locator('.proof-panel')).toContainText('PROOF INVALID');
  });
});

test.describe('no verdict outlives the list it was computed from', () => {
  test('editing the leaves retires the proof and flags every exhibit as stale', async ({
    page,
  }) => {
    await gotoLab(page);
    await page.locator('#build-tree').click();
    await page.locator('#generate-proof').click();
    await expect(page.locator('.proof-panel')).toContainText('Byte-for-byte identical');
    await expect(page.locator('.stale-notice')).toHaveCount(0);

    const committedBefore = (await page.locator('#sp-committed').textContent())!.trim();
    const oldRootBefore = (await page.locator('#cons-oldroot').textContent())!.trim();

    // Replace the list. Before this fix the page updated only "Leaf count":
    // the drawn tree, the "PROOF VERIFIED" equality panel, the mounted forgery
    // and the consistency audit all went on describing the previous list, and
    // the forgery panel said in prose that it was built from "the items you
    // entered".
    await page
      .locator('#leaf-input')
      .fill(['alpha', 'bravo', 'charlie', 'delta', 'echo'].join('\n'));

    // The proof verdict is gone, not merely restyled.
    await expect(page.locator('.proof-panel')).not.toContainText('Byte-for-byte identical');
    await expect(page.locator('.equality')).toHaveCount(0);

    // Every region that still shows old numbers says so, and says which list
    // those numbers belong to.
    const banners = page.locator('.stale-notice');
    await expect(banners).toHaveCount(3);
    await expect(banners.first()).toContainText('leaf list has changed since the last build');
    await expect(page.locator('#section-preimage .stale-notice')).toBeVisible();
    await expect(page.locator('#section-consistency .stale-notice')).toBeVisible();
    await expect(page.locator('.rebuild-flag')).toBeVisible();

    // The controls that would mint a *new* verdict about the uncommitted list
    // are disarmed until it is committed.
    await expect(page.locator('#generate-proof')).toBeDisabled();
    await expect(page.locator('#tamper-leaf')).toBeDisabled();

    // The exhibits have not silently recomputed either; they are honestly
    // still showing the committed tree.
    expect((await page.locator('#sp-committed').textContent())!.trim()).toBe(committedBefore);
    expect((await page.locator('#cons-oldroot').textContent())!.trim()).toBe(oldRootBefore);

    // Committing the edit clears every flag and moves the exhibits with it.
    await page.locator('#build-tree').click();
    await expect(page.locator('.stale-notice')).toHaveCount(0);
    await expect(page.locator('#generate-proof')).toBeEnabled();
    const committedAfter = (await page.locator('#sp-committed').textContent())!.trim();
    const oldRootAfter = (await page.locator('#cons-oldroot').textContent())!.trim();
    expect(committedAfter).not.toBe(committedBefore);
    expect(oldRootAfter).not.toBe(oldRootBefore);
    expect(committedAfter).toMatch(HEX64);
    // The attack is live against the new list, not a leftover render.
    expect((await page.locator('#sp-leafhash').textContent())!.trim()).toBe(
      (await page.locator('#sp-node').textContent())!.trim(),
    );
  });

  test('switching preset flags the exhibits rather than leaving them unlabelled', async ({
    page,
  }) => {
    await gotoLab(page);
    await expect(page.locator('.stale-notice')).toHaveCount(0);
    await page.locator('[data-preset="git"]').click();
    await expect(page.locator('.stale-notice')).toHaveCount(3);
    await page.locator('#build-tree').click();
    await expect(page.locator('.stale-notice')).toHaveCount(0);
  });

  test('tampering moves the committed list with it instead of reading as drift', async ({
    page,
  }) => {
    await gotoLab(page);
    await page.locator('#build-tree').click();
    await page.locator('#generate-proof').click();
    const committedBefore = (await page.locator('#sp-committed').textContent())!.trim();

    await page.locator('#tamper-leaf').click();
    await expect(page.locator('.proof-panel')).toContainText('PROOF INVALID');

    // The tamper is the page changing the data on purpose, so the textarea and
    // both exhibits follow it. A stale banner here would be blaming the learner
    // for an edit they did not make.
    await expect(page.locator('#leaf-input')).toHaveValue(/\[TAMPERED\]/);
    await expect(page.locator('.stale-notice')).toHaveCount(0);
    const committedTampered = (await page.locator('#sp-committed').textContent())!.trim();
    expect(committedTampered).not.toBe(committedBefore);
    expect(committedTampered).toMatch(HEX64);

    // Restoring puts the committed list back, and the exhibits with it.
    await page.locator('#restore-tree').click();
    await expect(page.locator('#leaf-input')).not.toHaveValue(/\[TAMPERED\]/);
    await expect(page.locator('.stale-notice')).toHaveCount(0);
    expect((await page.locator('#sp-committed').textContent())!.trim()).toBe(committedBefore);
  });
});

/**
 * The `[hidden]` override trap: the UA rule `[hidden] { display: none }` loses
 * to any author rule that sets a display on the same element, so a panel that
 * ships the attribute renders anyway and every `el.hidden = true` becomes a
 * silent no-op. Checked in the states this page actually reaches, not just at
 * first paint.
 */
test('no element carrying the hidden attribute is actually rendered', async ({ page }) => {
  await gotoLab(page);

  const leaks = async (): Promise<unknown[]> =>
    page.evaluate(() =>
      Array.from(document.querySelectorAll('[hidden]'))
        .filter((el) => getComputedStyle(el as HTMLElement).display !== 'none')
        .map((el) => ({
          tag: (el as HTMLElement).tagName.toLowerCase(),
          id: (el as HTMLElement).id,
          cls: (el as HTMLElement).className?.toString().slice(0, 60) ?? '',
        })),
    );

  expect(await leaks()).toEqual([]);
  await page.locator('#build-tree').click();
  await page.locator('#generate-proof').click();
  await expect(page.locator('.proof-panel')).toContainText('Byte-for-byte identical');
  expect(await leaks()).toEqual([]);
  await page.locator('#tamper-leaf').click();
  await expect(page.locator('.proof-panel')).toContainText('PROOF INVALID');
  expect(await leaks()).toEqual([]);
});

test('proof summary counts the sibling hashes actually supplied for each leaf', async ({ page }) => {
  await page.goto('.');
  await page.locator('#leaf-input').fill('a\nb\nc\nd\ne');
  await page.click('#build-tree');
  for (const mode of ['promote', 'duplicate']) {
    const button = page.locator('[data-odd-mode="' + mode + '"]');
    if (mode === 'duplicate') {
      if (!(await button.isVisible())) {
        await page.locator('details').filter({ has: button }).locator('summary').click();
      }
      await button.click();
      await expect(button).toHaveAttribute('aria-checked', 'true');
      await page.click('#build-tree');
    }
    await expect(page.locator('[data-leaf-index]')).toHaveCount(5);
    const nodeIds = await page.locator('.tree-node[id]').evaluateAll(nodes => nodes.map(n => n.id));
    expect(new Set(nodeIds).size).toBe(nodeIds.length);
    for (let leaf = 0; leaf < 5; leaf++) {
      await page.locator('[data-leaf-index="' + leaf + '"]').click();
      await page.click('#generate-proof');
      const count = mode === 'promote' && leaf === 4 ? 1 : 3;
      await expect(page.locator('.proof-panel .proof-list').first().locator('li')).toHaveCount(count);
      await expect(page.locator('.proof-size')).toHaveText(
        `This proof supplies ${count} sibling ${count === 1 ? 'hash' : 'hashes'} (${count * 32} bytes) for the selected leaf.`,
      );
    }
  }
});

test('every leaf of a tree wider than its box can be reached, and a note says how', async ({ page }) => {
  const tree = page.locator('#tree-view');
  const hint = page.locator('.tree-scroll-hint');
  const leaves = tree.locator('button.tree-node');
  const overflows = () => tree.evaluate((el) => el.scrollWidth > el.clientWidth + 1);
  const buildLeaves = async (count: number) => {
    await page.locator('#leaf-input').fill(Array.from({ length: count }, (_, i) => `Leaf ${i}`).join('\n'));
    await page.locator('#build-tree').click();
    await expect(leaves).toHaveCount(count);
  };

  // Phone: the default tree is wider than the screen.
  await page.setViewportSize({ width: 390, height: 844 });
  await gotoLab(page);
  expect(await overflows()).toBe(true);
  await expect(hint).toBeVisible();
  await expect(hint).toContainText('Scroll it sideways to see every leaf');

  // Desktop: a 16-leaf tree is wider than its box too. The first leaf must start
  // inside the box, because a box cannot scroll past its own left edge.
  await page.setViewportSize({ width: 1280, height: 900 });
  await buildLeaves(16);
  expect(await overflows()).toBe(true);
  await expect(hint).toBeVisible();
  const edges = await tree.evaluate((el) => ({
    scrolled: el.scrollLeft,
    box: el.getBoundingClientRect().left,
    first: el.querySelector('button.tree-node')!.getBoundingClientRect().left,
  }));
  expect(edges.scrolled).toBe(0);
  expect(edges.first).toBeGreaterThanOrEqual(edges.box);
  await leaves.first().click();
  await leaves.last().click();

  // A tree that fits has no note.
  await buildLeaves(4);
  expect(await overflows()).toBe(false);
  await expect(hint).toBeHidden();
});

test('leaf-count calculator preserves edits and labels its maximum sibling bytes', async ({ page }) => {
  await page.goto('.');
  const input = page.locator('#proof-n');
  const output = page.locator('.calculator-output');
  for (const [raw, hashes] of [['1', 0], ['5', 3], ['1024', 10], ['1e6', 20], ['1000000000', 30]] as const) {
    await input.fill(raw);
    await expect(output.locator('p').filter({ hasText: 'Maximum sibling hashes:' }).locator('strong')).toHaveText(String(hashes));
    await expect(output.locator('p').filter({ hasText: 'Maximum sibling-hash bytes:' }).locator('strong')).toHaveText(String(hashes * 32));
  }
  for (const raw of ['', '0', '-1', '2.5', '1000000001']) {
    await input.fill(raw);
    await expect(input).toHaveValue(raw);
    await expect(output).toContainText('Enter a whole number');
    await expect(output.locator('.calculator-results')).toHaveCount(0);
  }
  await input.fill('');
  await input.pressSequentially('17');
  await expect(input).toHaveValue('17');
  await expect(output).toContainText('Maximum sibling-hash bytes: 160');
});

test('using the exhibits keeps the program in the Challenge and its result', async ({ page }) => {
  await gotoLab(page);
  const code = page.locator('#student-code');
  const program = '# my own program\ndef forge(oracle) -> dict:\n    return {"item": b"", "proof": []}\n';
  await code.fill(program);
  await page.locator('#student-run').click();
  const state = page.locator('#student-state');
  await expect(state).toHaveAttribute('data-state', 'complete', { timeout: 60_000 });

  // Each of these clicks draws the exhibits again.
  await page.locator('[data-ds-mode="rfc6962"]').click();
  await page.locator('#build-tree').click();
  await page.locator('#generate-proof').click();
  await page.locator('#tamper-leaf').click();
  await expect(page.locator('#restore-tree')).toBeEnabled();

  await expect(code).toHaveValue(program);
  await expect(state).toHaveAttribute('data-state', 'complete');
  await expect(page.locator('#student-losses')).toHaveText('10');
  await expect(page.locator('footer')).toHaveCount(1);
});
