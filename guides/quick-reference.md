# Command quick reference

These commands read local files. Replace the sample paths with your supplied artifacts.

| Task | Command | Guide |
| --- | --- | --- |
| Identify a file type | `file ./artifact.bin` | [Files and metadata](files.md) |
| Inspect the first 32 bytes | `od -An -tx1 -N32 ./artifact.bin` | [Files and metadata](files.md) |
| Record a SHA-256 digest | `shasum -a 256 ./artifact.bin` | [Encodings and integrity](encodings.md) |
| List ZIP members | `python3 -m zipfile --list ./artifact.bin` | [Files and metadata](files.md) |
| Inspect capture timestamps and packet count | `capinfos -a -e -c ./capture.pcap` | [Packet captures](packets.md) |
| Show capture protocol counts | `tshark -n -r ./capture.pcap -q -z io,phs` | [Packet captures](packets.md) |
| Format newline-delimited JSON | `jq . ./events.jsonl` | [Logs and timelines](logs.md) |
| Inspect an ELF header | `readelf -h ./sample` | [Binary literacy](binaries.md) |

The guides explain what to look for in the output and include alternatives when commands differ by platform.
