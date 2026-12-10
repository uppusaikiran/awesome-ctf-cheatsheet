# Contributing

Thanks for helping make the **Awesome CTF Cheatsheet** better! New techniques, cleaner
commands, and fixes are all welcome.

## Where things live

Content is split by phase under [`docs/`](docs/):

| File | Topic |
| --- | --- |
| `docs/system-hacking.md` | Recon, enumeration, foothold |
| `docs/web-hacking.md` | Web exploitation, shells, payloads |
| `docs/file-hacking.md` | Extracting data from files |
| `docs/cryptography.md` | Ciphers and key recovery |
| `docs/forensics.md` | Images, disks, captures |
| `docs/password-cracking.md` | Hashes and archives |
| `docs/privilege-escalation.md` | Linux & Windows privesc |

Add your contribution to the file that fits best. The top-level `readme.md` is an index —
update its table only if you add or rename a whole page.

## Guidelines

- **Search first** so you don't duplicate an existing entry.
- **One topic per pull request** — it keeps review simple.
- **Keep commands copy-paste ready.** Use placeholders like `<HOST_IP>`, `<FILE>`, `<PORT>`.
- **Fence your code** with a language tag (```` ```bash ````, ```` ```powershell ````, etc.).
- **Keep it legal and ethical.** Only techniques for CTFs, labs, and authorized testing.
- **Mind the details** — spelling, working links, no trailing whitespace.

## Before you open a PR

Run the same checks CI runs:

```bash
npx markdownlint-cli2
```

Then open your PR against `master`. CI will lint Markdown and check links automatically.

Happy hacking! 🚩
