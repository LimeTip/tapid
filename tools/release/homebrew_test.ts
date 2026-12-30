import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { renderFormula } from './homebrew.ts';

const commit = 'b'.repeat(40);

test('formula builds the pinned tag from source with the locked dependency graph', () => {
  const formula = renderFormula('v0.0.16', commit);
  assert.match(formula, /tag:\s+"v0\.0\.16"/);
  assert.match(formula, new RegExp(`revision: "${commit}"`));
  assert.match(formula, /depends_on "rust" => :build/);
  assert.match(formula, /std_cargo_args\(path: "crates\/tapid-cli"\)/);
  assert.doesNotMatch(formula, /\.tar\.gz|sha256/);
});

test('formula rejects malformed tags and abbreviated commits', () => {
  assert.throws(() => renderFormula('0.0.16', commit));
  assert.throws(() => renderFormula('v0.0.16-rc1', commit));
  assert.throws(() => renderFormula('v0.0.16', 'bbbbbbb'));
  assert.throws(() => renderFormula('v0.0.16', `${commit}"; system "x`));
});
