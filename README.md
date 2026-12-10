# Awesome CTF Cheatsheet

A field guide for Capture the Flag (CTF) challenges. Pick a guide by the evidence in front of you, try the commands on the supplied examples, and save a reproducible writeup.

**[Start your first challenge](guides/first-challenge.md)** · **[Try the offline exercises](practice/README.md)** · **[Look up a command](guides/quick-reference.md)** · **[Open the web edition](https://uppusaikiran.com/hacking/Capture-the-Flag-CheatSheet/)**

## Find your starting point

| I have… | Read | Try |
| --- | --- | --- |
| An unfamiliar file, image, or archive | [Files and metadata](guides/files.md) | [Mystery attachment](practice/README.md#mystery-attachment) |
| Encoded text or a digest | [Encodings and integrity](guides/encodings.md) | [Two layers deep](practice/README.md#two-layers-deep) |
| A PCAP or PCAPNG file | [Packet captures](guides/packets.md) | [A short DNS trace](practice/README.md#a-short-dns-trace) |
| JSON Lines logs | [Logs and timelines](guides/logs.md) | [Out-of-order incident](practice/README.md#out-of-order-incident) |
| An executable file | [Binary literacy](guides/binaries.md) | Inspect a locally compiled sample |
| A saved HTTP exchange or source excerpt | [Web and secure code review](guides/web-review.md) | Review cookie and authorization decisions |
| A result worth sharing | [Writeups and team notes](guides/writeups.md) | [Copy the notes template](templates/challenge-notes.md) |

## Search offline

In a local copy of this repository, run these commands with Node.js 22 or newer. Search reads the Markdown directly and works without installing npm dependencies.

```sh
npm run search -- dns
npm run search -- "sha-256"
npm run search -- request id
```

Search matches all terms and ranks title matches first. Each result includes the relative path and a matching line number. The CLI also runs directly with `node scripts/search.mjs dns`.

## Contribute

Found an outdated command or have a small exercise to share? See the [contribution guide](CONTRIBUTING.md) and [code of conduct](CODE_OF_CONDUCT.md).

The project is released under the [MIT license](LICENSE). The [previous edition](https://github.com/uppusaikiran/awesome-ctf-cheatsheet/tree/ca4910ad5cab53943e8c58110f5db7b134d3d05d) is available in the repository history.
