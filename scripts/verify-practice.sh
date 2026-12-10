#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

python3 - <<'PY'
import base64
import hashlib
from pathlib import Path
from zipfile import ZipFile

fixtures = Path("practice/fixtures")
attachment = fixtures / "attachment.dat"
assert hashlib.sha256(attachment.read_bytes()).hexdigest() == (
    "10c640b7bf577ea07e3f5656bc4ccae7b851234328b292d846d78b9680ffd631"
)
with ZipFile(attachment) as archive:
    assert archive.read("reports/dispatch.txt") == b"flag{paper_trail}\n"
print("Mystery attachment passed.")

clue = (fixtures / "layered.txt").read_bytes().strip()
hex_text = base64.b64decode(clue, validate=True).decode("ascii")
assert bytes.fromhex(hex_text).decode("ascii") == "flag{layers_unwrapped}"
print("Two layers deep passed.")
PY

timeline=$(jq -r --arg id req-170 '
  select(.request_id == $id)
  | [.ts, .status, .path]
  | @tsv
' practice/fixtures/events.jsonl | LC_ALL=C sort)
expected_timeline=$'2026-01-01T12:00:01Z\t200\t/reports\n2026-01-01T12:00:03Z\t503\t/reports'
if [[ "$timeline" != "$expected_timeline" ]]; then
  printf 'Unexpected request timeline:\n%s\n' "$timeline" >&2
  exit 1
fi
printf 'Out-of-order incident passed.\n'

# Ubuntu's TShark profile permits captures under /tmp.
capture_dir=$(mktemp -d /tmp/ctf-practice.XXXXXX)
trap 'rm -f -- "$capture_dir/dns-trace.pcap"; rmdir -- "$capture_dir"' EXIT
cp practice/fixtures/dns-trace.pcap "$capture_dir/dns-trace.pcap"
dns=$(tshark -n -r "$capture_dir/dns-trace.pcap" \
  -Y 'dns.qry.name == "mirror.example.test"' -T fields \
  -e frame.number -e dns.id -e dns.flags.response -e dns.a |
  sed -e $'s/\tFalse\t/\t0\t/' -e $'s/\tTrue\t/\t1\t/')
expected_dns=$'2\t0x0065\t0\t\n4\t0x0065\t1\t192.0.2.42'
if [[ "$dns" != "$expected_dns" ]]; then
  printf 'Unexpected DNS trace:\n%s\n' "$dns" >&2
  exit 1
fi
printf 'A short DNS trace passed.\n'
