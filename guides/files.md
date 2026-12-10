# Files, archives, and metadata

Use the original bytes as your reference. Calculate a SHA-256 digest before transforming an artifact, then work on a copy.

## Identify the format

```sh
file ./artifact.bin
od -An -tx1 -N32 ./artifact.bin
```

The PNG signature is `89 50 4e 47 0d 0a 1a 0a`. A common ZIP local file header starts with `50 4b 03 04`. Use a format-aware parser to confirm the file structure after the first identification. On PowerShell, `Format-Hex -LiteralPath ./artifact.bin -Count 32` gives a short hex view in versions that support `-Count`.

## Inspect the container before extraction

```sh
python3 -m zipfile --list ./artifact.bin
```

Check member paths and uncompressed sizes before opening the contents. A `.docx` also uses a ZIP container, where names such as `word/document.xml` help identify the format.

For images, a metadata reader can list embedded timestamps, camera fields, and comments. Record which field carried a timestamp and whether it included a time zone. Metadata can be edited, so compare it with other evidence before using it to place an event.

Try [Mystery attachment](../practice/README.md#mystery-attachment).
