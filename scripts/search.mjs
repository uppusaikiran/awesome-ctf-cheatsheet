import { readdirSync, readFileSync } from 'node:fs';
import { extname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const help = 'Usage: node scripts/search.mjs <search terms>';
const args = process.argv.slice(2);

function tokenize(text) {
  return new Set(text.toLowerCase().match(/[\p{L}\p{N}]+(?:[-_.][\p{L}\p{N}]+)*/gu));
}

function matches(text, terms) {
  const words = tokenize(text);
  return terms.filter((term) => words.has(term)).length;
}

function search(terms) {
  const results = [];

  for (const directory of ['guides', 'practice']) {
    const entries = readdirSync(join(root, directory), { recursive: true, withFileTypes: true });

    for (const entry of entries) {
      if (!entry.isFile() || extname(entry.name) !== '.md') continue;

      const file = join(entry.parentPath, entry.name);
      const markdown = readFileSync(file, 'utf8');
      if (matches(markdown, terms) !== terms.length) continue;

      const lines = markdown.split(/\r?\n/);
      const title = lines[0].replace(/^#\s+/, '');
      let bestLine = 0;
      let bestScore = 0;

      for (const [index, line] of lines.entries()) {
        const score = matches(line, terms);
        if (score > bestScore) {
          bestLine = index;
          bestScore = score;
        }
      }

      results.push({
        title,
        path: relative(root, file).split(sep).join('/'),
        line: bestLine + 1,
        titleScore: matches(title, terms),
        lineScore: bestScore,
      });
    }
  }

  return results.sort((a, b) => b.titleScore - a.titleScore ||
    b.lineScore - a.lineScore || a.path.localeCompare(b.path, 'en'));
}

if (args.length === 1 && ['-h', '--help'].includes(args[0])) {
  console.log(help);
} else {
  const terms = [...tokenize(args.join(' '))];

  if (terms.length === 0) {
    console.error(help);
    process.exitCode = 2;
  } else {
    const results = search(terms);
    if (results.length === 0) {
      console.error('No matching guides or exercises.');
      process.exitCode = 1;
    }

    for (const result of results) {
      console.log(`${result.path}:${result.line}  ${result.title}`);
    }
  }
}
