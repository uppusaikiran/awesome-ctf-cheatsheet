# Encodings, crypto puzzles, and integrity

Encoding changes the representation of bytes. Encryption uses a key to protect data. A digest provides a compact value you can compare with an expected value. Identify which operation the prompt describes before choosing a tool.

## Look for clues in the input

| Format | Clue | Check |
| --- | --- | --- |
| Hexadecimal | Pairs of digits from `0-9` and `a-f` | A complete byte takes two digits. |
| Base64 | Letters, digits, and often `+` or `/` | Standard padded text may end in `=`. URL-safe Base64 uses `-` and `_`. |
| URL encoding | Percent signs followed by hex pairs | A sequence such as `%20` represents a space byte. |

Use strict decoding first where available. This Python example prints the decoded bytes in hexadecimal so invisible characters are visible:

```sh
python3 -c 'import base64; print(base64.b64decode("aGVsbG8=", validate=True).hex(" "))'
```

The expected output is `68 65 6c 6c 6f`. For layered clues, save the output of each stage and inspect it before deciding how to decode the next.

## Compare a SHA-256 file digest

```sh
shasum -a 256 ./artifact.bin
```

On Linux, `sha256sum ./artifact.bin` is commonly available. In PowerShell, use `Get-FileHash -Algorithm SHA256 -LiteralPath ./artifact.bin`. If two displays differ, compare the underlying bytes, including final newlines and line endings. An expected digest from a trusted source can verify integrity.

Try [Two layers deep](../practice/README.md#two-layers-deep). See the [Python Base64 documentation](https://docs.python.org/3/library/base64.html) for decoder variants.
