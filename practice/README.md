# Offline practice exercises

All four exercises use the supplied synthetic files. Run the commands from the repository root. Python 3 is enough for the first two exercises. The log exercise uses jq and the packet exercise uses Wireshark or TShark.

## Mystery attachment

[Download the attachment](fixtures/attachment.dat). Identify its format, find the dispatch note, and record both the file digest and the flag.

**Hint.** Look at the first four bytes, then use a format-specific member listing.

<details>
<summary>Worked solution</summary>

```sh
file practice/fixtures/attachment.dat
shasum -a 256 practice/fixtures/attachment.dat
python3 -m zipfile --list practice/fixtures/attachment.dat
python3 -c 'from zipfile import ZipFile; print(ZipFile("practice/fixtures/attachment.dat").read("reports/dispatch.txt").decode().strip())'
```

The file is a ZIP archive. The dispatch note is `reports/dispatch.txt` and contains `flag{paper_trail}`. The archive's SHA-256 is `10c640b7bf577ea07e3f5656bc4ccae7b851234328b292d846d78b9680ffd631`.

</details>

## Two layers deep

[Open the encoded clue](fixtures/layered.txt). Recover the flag and record the two transformations in order.

**Hint.** Start with Base64. The first result consists of pairs of hex digits.

<details>
<summary>Worked solution</summary>

```sh
python3 - <<'PY'
import base64
from pathlib import Path

clue = Path("practice/fixtures/layered.txt").read_bytes().strip()
hex_text = base64.b64decode(clue, validate=True).decode("ascii")
print(bytes.fromhex(hex_text).decode("ascii"))
PY
```

Base64 decoding yields hex text. Turning those hex pairs into bytes gives `flag{layers_unwrapped}`.

</details>

## Out-of-order incident

[Open the request logs](fixtures/events.jsonl). What is the first failure for request `req-170`? Record the status and UTC timestamp.

**Hint.** Use the request ID as your filter, then put the matched events in timestamp order.

<details>
<summary>Worked solution</summary>

```sh
jq -r --arg id req-170 '
  select(.request_id == $id)
  | [.ts, .status, .path]
  | @tsv
' practice/fixtures/events.jsonl | LC_ALL=C sort
```

Request `req-170` has a `200` at `2026-01-01T12:00:01Z` and a `503` at `2026-01-01T12:00:03Z`. The earlier error on the same path belongs to `req-171`.

</details>

## A short DNS trace

[Download the DNS capture](fixtures/dns-trace.pcap). Find the request and response for `mirror.example.test` and report the two frame numbers and returned IPv4 address.

**Hint.** Filter on `dns.qry.name` and compare the transaction IDs and response flags.

<details>
<summary>Worked solution</summary>

```sh
tshark -n -r practice/fixtures/dns-trace.pcap \
  -Y 'dns.qry.name == "mirror.example.test"' -T fields \
  -e frame.number -e dns.id -e dns.flags.response -e dns.a
```

Frame `2` is the question and frame `4` is the response. Both use transaction ID `0x0065`. The response contains `192.0.2.42`. Depending on the TShark version, the response flag displays as `0` or `False` for the question and `1` or `True` for the response.

</details>
