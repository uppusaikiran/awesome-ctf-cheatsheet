import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const script = fileURLToPath(new URL('../scripts/search.mjs', import.meta.url));

function search(...args) {
  const result = spawnSync(process.execPath, [script, ...args], { cwd: tmpdir(), encoding: 'utf8' });
  assert.ifError(result.error);
  return result;
}

test('search works outside the checkout and ranks titles before content matches', () => {
  const { status, stdout } = search('PACKET', 'captures');
  assert.equal(status, 0);
  assert.match(stdout.split('\n')[0], /^guides\/packets\.md:1 {2}Offline packet captures\r?$/);
});

test('all terms must match, including punctuation', () => {
  const match = search('SHA-256', 'digest');
  assert.equal(match.status, 0);
  assert.match(match.stdout, /^guides\/encodings\.md:\d+/m);
  assert.equal(search('SHA-256', 'imaginary-search-term').status, 1);
});

test('the practice page is indexed and data fixtures are excluded', () => {
  const { status, stdout } = search('mirror.example.test');
  assert.equal(status, 0);
  assert.match(stdout, /^practice\/README\.md:\d+ {2}Offline practice exercises/);
  assert.equal(search('req-172').status, 1);
});

test('help, missing terms, and no matches have distinct outcomes', () => {
  const help = search('--help');
  assert.equal(help.status, 0);
  assert.match(help.stdout, /Usage:/);
  assert.equal(search().status, 2);
  assert.equal(search('   ').status, 2);
  assert.equal(search('imaginary-search-term').status, 1);
});
