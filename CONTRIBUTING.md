# Contributing

Thanks for helping make the **Awesome CTF Cheatsheet** better! A sharper command, a missing
technique, or a fix are all welcome.

The whole cheatsheet is a single page, [`readme.md`](readme.md), so it stays searchable with
<kbd>Ctrl</kbd>/<kbd>Cmd</kbd> + <kbd>F</kbd>. Add your contribution to the section it fits.

## Guidelines

- **Search first** so you don't duplicate an existing entry.
- **One topic per pull request** — it keeps review simple.
- **Keep commands copy-paste ready.** Use placeholders: `<HOST>`, `<FILE>`, `<PORT>`, `<LHOST>`, `<LPORT>`.
- **Fence your code** with a language tag (```` ```bash ````, ```` ```python ````, etc.).
- **Be concise.** A command plus one line of context beats a paragraph.
- **Keep it legal and ethical.** Only techniques for CTFs, labs, and authorized testing.
- **Mind the details** — spelling, working links, no trailing whitespace.

## Before you open a PR

Run the same check CI runs:

```bash
npx markdownlint-cli2
```

Then open your PR against `master`. CI lints Markdown and checks links automatically.

Happy hacking! 🚩
