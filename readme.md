# Awesome CTF Cheatsheet [![Awesome](https://awesome.re/badge-flat.svg)](https://awesome.re)

[![CI](https://github.com/uppusaikiran/awesome-ctf-cheatsheet/actions/workflows/ci.yml/badge.svg)](https://github.com/uppusaikiran/awesome-ctf-cheatsheet/actions/workflows/ci.yml)
[![Links](https://github.com/uppusaikiran/awesome-ctf-cheatsheet/actions/workflows/links.yml/badge.svg)](https://github.com/uppusaikiran/awesome-ctf-cheatsheet/actions/workflows/links.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

> A curated, battle-tested set of tips, commands and strategies for solving online CTF challenges and Hack The Box machines — organized by phase so you can jump straight to what you need.

<img src="media/icons8-hacking.svg" align="right" width="130" alt="">

Every page is a focused, copy-paste-ready cheatsheet. Placeholders like `<HOST_IP>`, `<FILE>` and `<PORT>` mark what to swap in.

> **For authorized use only.** Everything here is for CTFs, Hack The Box / TryHackMe labs, and systems you have explicit permission to test. Never point these tools at infrastructure you don't own or aren't authorized to assess.

## Contents

| Phase | What's inside |
| --- | --- |
| 🖥️ **[System Hacking](docs/system-hacking.md)** | Nmap, Netdiscover, Nikto, web/SMB/RPC enumeration, WordPress, VHD mounting, PowerShell, NoSQL injection |
| 🌐 **[Web Hacking](docs/web-hacking.md)** | Recon tooling, payloads, bind/reverse shells, buffer overflow, Gobuster, SQLMap |
| 📁 **[File Hacking](docs/file-hacking.md)** | Hidden text in PDFs, compressed/nested archives, strings extraction, `strace`/`ltrace` tracing |
| 🔐 **[Cryptography](docs/cryptography.md)** | Caesar, Vigenère, one-time pad, and key-recovery workflows |
| 🔎 **[Forensics](docs/forensics.md)** | Image stego, binwalk carving, NTFS/ADS, disk recovery, USB keystrokes from PCAP, JS deobfuscation |
| 🔑 **[Password Cracking](docs/password-cracking.md)** | John the Ripper, Hashcat modes, SAM/shadow dumps, `*2john` converters |
| ⬆️ **[Privilege Escalation](docs/privilege-escalation.md)** | LinPEAS/WinPEAS, DirtyCow, sudo/cron/VIM abuse, GTFOBins, file transfer |

## How to use this repo

- **Browse by phase** using the table above — each file is self-contained and searchable with `Ctrl`/`Cmd` + `F`.
- **Grep the whole thing** after cloning:

```bash
git clone https://github.com/uppusaikiran/awesome-ctf-cheatsheet.git
grep -ri "steghide" awesome-ctf-cheatsheet/docs
```

## Contributing

Contributions are very welcome — a new trick, a cleaner command, or a fix. See [CONTRIBUTING.md](CONTRIBUTING.md) for the (short) guidelines, and please keep to the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

Released under the [MIT License](LICENSE).
