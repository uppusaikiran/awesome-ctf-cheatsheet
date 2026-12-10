# Forensics

Images, filesystems, packet captures and JavaScript — steganography, carving and USB keystroke recovery.

## 🖼️ Image File Analysis

Images often hide flags using steganography, metadata, or embedded file structures.

---

### 📄 Identify Image File Type

```bash
file <FILE_NAME>
```

- Confirms true file type regardless of extension (e.g., PNG renamed to JPG).

---

### 🧬 Metadata Analysis

```bash
exiftool <FILE_NAME>
```

- Reveals hidden fields like `Author`, `Comment`, or GPS coordinates.
- Look for unusual tags like `Software`, `UserComment`, or `DocumentName`.

---

### 🔍 Steganography – Extract Hidden Data

**Use `zsteg` for LSB & color-channel payloads** (PNG only):

```bash
zsteg <FILE_NAME>
```

**Use `steghide` for password-protected embedded content**:

```bash
steghide extract -sf <FILE_NAME>
```

- Prompts for password—use `rockyou.txt` for brute-force attempts.

**Brute-force `steghide` with `steghide_brute`** (optional tool):

```bash
python steghide_brute.py -f <FILE_NAME> -w rockyou.txt
```

---

### 🔡 Extract Embedded Text

```bash
strings <FILE_NAME> | grep -i flag
```

- Flags often embedded as plaintext or ASCII in CTFs.

---

## 🎯 Pro Tips for CTFs:

- **Check alpha/transparency channels** for hidden overlays.
- **Use `binwalk`** to detect embedded ZIPs, images, or files:

```bash
binwalk -e <FILE_NAME>
```

- **Open image in hex editor** (e.g., `hexeditor`) to inspect tail-end anomalies.
- **Try OCR** (for CAPTCHA-like flags or graphical encodings):

```bash
tesseract <FILE_NAME> stdout
```

- **Check pixel data manipulation using `stegsolve.jar` or `StegSpy`** for deeper analysis.

---

## 🧪 Binwalk – Embedded Data Extraction

`binwalk` is used to analyze binary files (like images or firmware) for **embedded files**, **compressed archives**, or **hidden content**.

---

### 🔍 Basic Scan

```bash
binwalk <IMAGE_NAME>
```

- Scans for magic bytes indicating ZIPs, PNGs, PDFs, compressed data, etc.

---

### 🧠 If ZIP/Archive Is Detected

You can extract it manually:

```bash
mv <IMAGE_NAME> <FILE_NAME>.zip
unzip <FILE_NAME>.zip
```

---

### 🔓 Auto Extract All Embedded Files

```bash
binwalk -e <IMAGE_NAME>
```

- Extracts all identified files into `_<IMAGE_NAME>.extracted/`

---

### 🔁 Recursive Extraction (Handles nested archives)

```bash
binwalk -Me <IMAGE_NAME>
```

- Ideal for multi-layered CTF stego challenges.

---

## 🎯 Pro Tips for CTFs:

- **Use `--dd` to extract specific types manually**:

```bash
binwalk --dd='.*' <IMAGE_NAME>
```

- **Combine with `steghide`, `exiftool`, and `zsteg`** after extraction.

- **Inspect `footer` of embedded files** — flags may be appended after legitimate content.

- **Good for challenges involving firmware, DOCX/XLSX, or disguised file formats**.

---

## 💽 Extract NTFS Filesystem

NTFS files may contain **hidden data**, **alternate streams**, or **partitioned content**—commonly leveraged in CTFs.

---

### 🪟 On Windows (Alternate Data Streams)

1️⃣ **List Hidden Streams:**

```cmd
dir /R <FILE_NAME>
```

2️⃣ **Extract Hidden Stream Content:**

```bash
more <FILE_NAME>:<HIDDEN_STREAM>
```

or

```bash
cat <FILE_NAME>:<HIDDEN_STREAM> > output.<ext>
```

3️⃣ Use **7-Zip** to extract `.ntfs` containers directly:

- Right-click → "Extract Here"

---

### 🐧 On Linux

Mount the NTFS image:

```bash
sudo mount -o loop <FILENAME.ntfs> mnt/
```

- Explore `mnt/` for flags in `$MFT`, `$Recycle.Bin`, or `System Volume Information`.

---

## 🎯 Pro Tips for CTFs:

- **Search for ADS (Alternate Data Streams) manually on Linux:**

```bash
strings <FILE_NAME> | grep -i ":"
```

- **Use `ntfs-3g` for full read/write NTFS access on Linux.**

- **Use `sleuthkit` or `autopsy`** for forensic-level NTFS inspection.

- **Check for base64 or zip files stored in ADS or hidden folders.**

---

## 🧷 Recover Files from Deleted File Systems (Remote Forensics)

Use this method to **image and extract deleted file systems** remotely—commonly required in forensic or IR-based CTFs.

---

### 📡 Step 1: Create Disk Image Remotely (via SSH)

```bash
ssh username@<REMOTE_IP> "sudo dcfldd if=/dev/sdb | gzip -1 -" > extract.dd.gz
```

- `dcfldd`: Forensic-friendly `dd` with progress and hashing.
- `gzip`: Compress data during transfer.

---

### 📦 Step 2: Decompress Image Locally

```bash
gunzip extract.dd.gz
```

---

### 🔍 Step 3: Extract and Analyze

```bash
binwalk -Me extract.dd
```

- Recursively unpacks embedded files, file systems, and archived data.

---

## 🎯 Pro Tips for CTFs:

- **If `dcfldd` not available**, use:

```bash
ssh user@host "sudo dd if=/dev/sdb bs=4M | gzip -" > disk.dd.gz
```

- **Use `photorec` or `foremost`** for file carving:

```bash
photorec /log /d output/ /cmd recover.cmd
```

- **Mount partition for manual inspection**:

```bash
sudo mount -o loop,ro,offset=<OFFSET> extract.dd mnt/
```

- Find offset using `fdisk -l extract.dd`

- **Use `fls` and `icat` from SleuthKit** for targeted recovery:

```bash
fls -r extract.dd
icat extract.dd <inode>
```

---

## 📡 Packet Capture – USB Keystroke Recovery

In CTFs, `.pcap` or `.pcapng` files may contain **USB keyboard traffic**, especially when analyzing hardware-level challenges.

---

### 🔍 Extract USB Keystrokes from PCAP

Use **tshark** to extract USB data:

```bash
tshark -r <FILE_NAME.pcapng> -Y "usb.transfer_type == 1" \
-e frame.time_epoch -e usb.capdata -T fields
```

- `usb.transfer_type == 1`: Captures **interrupt transfers** (used for keyboard).
- `usb.capdata`: Extracts raw keystroke data.
- Pipe this output into a script to decode keystrokes into readable text.

---

### 🧠 Full Guide for Decoding USB Input

Follow this detailed article:
👉 [Reverse USB Keystrokes from PCAP (Kaizen CTF)](https://medium.com/@ali.bawazeeer/kaizen-ctf-2018-reverse-engineer-usb-keystrok-from-pcap-file-2412351679f4)

---

## 🎯 Pro Tips for CTFs:

- **Use Wireshark filters** to explore:
  - `usb.device_address`
  - `usb.transfer_type`
  - `usb.capdata`
  - `frame contains flag`

- **Look for HTTP, FTP, DNS, IRC traffic** in normal `.pcap` files:

```bash
tshark -r capture.pcap -Y "http || ftp || dns" -T fields -e ip.dst -e frame.len
```

- **Use `NetworkMiner` or `tcpflow`** to reconstruct files or extract credentials.

- **Use `strings` on PCAP** for quick wins:

```bash
strings file.pcap | grep -i flag
```

---

## 📜 JavaScript Deobfuscator

Obfuscated JavaScript is often used in web-based CTFs to **hide logic, flags, or backdoor payloads**.

---

### 🧼 Deobfuscate Quickly

Use this online tool:
👉 [**JSNice**](http://www.jsnice.org/)

- Automatically formats and renames variables using probabilistic models.
- Helps understand logic flow and variable roles in obfuscated scripts.

---

## 🎯 Pro Tips for CTFs:

- **Look for base64, hex, or `eval()` patterns**—common obfuscation tricks.
- **Replace `eval()` with `console.log()`** to inspect decoded payload.
- Use browser DevTools:
  - Paste obfuscated JS into the Console.
  - Step through with breakpoints.
- For heavy obfuscation:
  - Try [**Beautifier.io**](https://beautifier.io/)
  - Use `prettier` or `js-beautify` locally:

    ```bash
    npx prettier --write script.js
    ```
