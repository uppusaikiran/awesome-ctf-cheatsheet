# File Hacking

Pulling flags out of PDFs, archives, and binaries — strings, binwalk, and runtime tracing.

## 📄 Extract Hidden Text from PDF Files

PDFs in CTFs often hide flags using layers, compression, white text, or embedded objects.

---

### 🖱️ Manual Extraction (Quick Try)

1. **Open PDF → Ctrl + A → Ctrl + C**
2. **Paste into Notepad** or any plain text editor.

> ✅ Works if text is layered or colored white.

---

### 🎨 Use Inkscape (For Embedded/Layered Flags)

1. Open PDF in [**Inkscape**](https://inkscape.org)
2. Repeatedly click **"Ungroup"** (`Shift + Ctrl + G`)
3. Look for:
   - White-on-white text
   - Hidden objects or overlays
   - Off-canvas data

> Great for **vector-based or image-embedded flags**.

---

### 🔧 Decompress PDF with `qpdf`

```bash
qpdf --qdf --object-streams=disable input.pdf output_uncompressed.pdf
```

- Converts PDF streams into readable text.
- Open with a text editor and search for `flag`, `HTB`, `CTF{`, etc.

---

## 🎯 Pro Tips for CTFs:

- **Search hex editors** for embedded strings:

```bash
strings file.pdf | grep -i flag
```

- **Use `pdf-parser.py`** (by Didier Stevens) to inspect PDF objects:

```bash
pdf-parser.py input.pdf
```

- **Try `binwalk`** if the PDF is embedded with other files:

```bash
binwalk input.pdf
```

- **Look for invisible/hidden layers in GIMP or Photoshop** if it's image-heavy.

- **Use OCR (`tesseract`)** if text is embedded inside images:

```bash
tesseract image.png stdout
```

---

## 📦 Compressed File Extraction

In CTFs, compressed files may hide flags deeply nested or disguised using alternate extensions or embedded formats.

---

### 🔍 Identify File Type (Magic Bytes)

Check the file header:

```bash
xxd <FILE_NAME> | head
```

- If it starts with `50 4B` (`PK`), it’s likely a **ZIP** file, even if the extension is misleading.

---

### 🧨 Extract Recursively with `binwalk`

```bash
binwalk -Me <FILE_NAME>
```

- `-M`: Enables recursive extraction of embedded files.
- `-e`: Automatically extracts known file types.
- Saves output in `_FILE_NAME.extracted/`.

---

## 🎯 Pro Tips for CTFs:

- **Use `file` command to confirm type:**

```bash
file <FILE_NAME>
```

- **Manually unzip if standard ZIP:**

```bash
unzip <FILE_NAME>
```

- **Use `7z` for unknown or nested formats:**

```bash
7z x <FILE_NAME>
```

- **Inspect for password-protected archives inside:**
  - Use `fcrackzip` or `john` to brute-force:

```bash
fcrackzip -v -u -D -p wordlist.txt protected.zip
```

- **Sometimes `.jpg`, `.png`, or `.docx` hide zips internally. Use `binwalk` or `steghide` to detect.**

- **Loop unzipper for nested zips:**

```bash
while file *.zip | grep -q 'Zip archive'; do for f in *.zip; do unzip "$f" -d "${f}_unzipped"; done; cd *_unzipped; done
```

---

## 🧵 Extract Hidden Strings

CTF files often hide flags in binary, encoded, or obfuscated forms. Use basic Linux tools for deep inspection.

---

### 🔍 View Embedded or Encoded Text

**Use `strings` to extract ASCII-readable data:**

```bash
strings <FILE> | grep -i flag
```

**Use `hexeditor` to manually inspect binary layout:**

```bash
hexeditor <FILE>
```

- Look for readable data, base64 patterns, and unexpected headers.
- Look for clues like `flag{...}`, `HTB{...}`, or even **Unicode-encoded** text.

---

### 🔐 Detect Base64 (Common in CTFs)

If you see patterns like:

```bash
U2FsdGVkX1+VZmxhZ3s0aGFja2VkX2ZsYWd9==
```

The `==` ending suggests **base64 encoding**:

```bash
echo 'U2FsdGVk...' | base64 -d
```

---

## 📡 Runtime Tracing (Dynamic Analysis)

### 🧩 Monitor Syscalls with `strace`:

```bash
strace -s 9999 -f -e trace=recv,read ./<PROGRAM>
```

- `-f`: Follow child processes.
- `-s`: Increase string capture size (default is 32).
- Watch for runtime flag output or hidden read events.

### 🧬 Track Function Calls with `ltrace`:

```bash
ltrace ./<PROGRAM>
```

- Reveals **dynamic library calls**, useful for uncovering:
  - Password checks
  - String comparisons
  - File reads

---

## 🎯 Pro Tips for CTFs:

- **Try XOR decoding** if text looks binary but consistent:

```bash
xxd -p file | tr -d '\n' | xxd -r -p | xor_tool
```

- **Use Ghidra or GDB** to trace logic if strings are encrypted or manipulated in memory.

- **Combine `strace` with `tee` or `grep`** to live-watch extracted data.

- **Check for Unicode, ROT13, or hex-encoded flags** if base64 doesn’t reveal useful output.
