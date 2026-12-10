# Password Cracking

John the Ripper, Hashcat, and format converters for hashes and protected archives.

## 🔑 JOHN the Ripper – Password Cracking

If the challenge references **"JOHN"**, it's likely hinting at using **John the Ripper** to crack hashes or protected archives.

---

### 🧨 Basic Usage

```bash
john <HASHES_FILE> --wordlist=/usr/share/wordlists/rockyou.txt
```

- Supports formats like `MD5`, `SHA1`, `bcrypt`, `NTLM`, etc.
- Automatically detects hash type in many cases.

---

### 🔍 Identify Hash Type (if needed)

```bash
john --list=formats | grep <type>
```

Or use [**hash-identifier**] or [**NameThatHash**].

---

### 🌐 Online Cracking (Known Hashes)

Use:
👉 [**CrackStation**](https://crackstation.net/)

- Paste hash to check against massive precomputed tables.

---

## 🎯 Pro Tips for CTFs:

- **Convert formats using tools:**
  - `zip2john`, `rar2john`, `pdf2john`, `ssh2john`, etc.

  ```bash
  zip2john secret.zip > hash.txt
  john hash.txt --wordlist=rockyou.txt
  ```

- **View cracked passwords:**

```bash
john --show <HASHES_FILE>
```

- **Pause/resume cracking:**

```bash
john --restore
```

- **Crack SSH private key passwords:**

```bash
ssh2john id_rsa > ssh.hash
john ssh.hash --wordlist=rockyou.txt
```

---

## 🧬 SAM Hashes – Windows User Password Dump

**SAM (Security Account Manager)** stores hashed passwords for Windows accounts. In CTFs, it’s often extracted from mounted `.vhd` or `.img` disk files.

---

### 🔓 Extract and Dump Hashes

1️⃣ **Copy the SAM and SYSTEM files:**

```bash
cp /mnt/vhd/Windows/System32/config/SAM .
cp /mnt/vhd/Windows/System32/config/SYSTEM .
```

2️⃣ **Organize files:**

```bash
mkdir Backup_dump
mv SAM SYSTEM Backup_dump/
cd Backup_dump/
```

3️⃣ **Dump hashes using `impacket-secretsdump`:**

```bash
impacket-secretsdump -sam SAM -system SYSTEM local
```

✅ You’ll get outputs like:

```
Administrator:500:LMHASH:NTHASH:::
User:1000:LMHASH:NTHASH:::
```

---

## 🎯 Pro Tips for CTFs:

- **Crack NT hashes with `john`:**

```bash
john hashes.txt --format=NT --wordlist=rockyou.txt
```

- **If disk image is encrypted (e.g., BitLocker), unlock first using passphrase or key.**

- Use **`mmls` + `fls` + `icat` (SleuthKit)** for forensic-style SAM/SYSTEM extraction from raw disk images.

- Look for clues in **registry hives** and **user profiles** once hash is cracked.

---

## 🐧 Linux User Hashes – `/etc/passwd` + `/etc/shadow`

In Linux systems, user credentials are stored across two files:

- `/etc/passwd` – stores usernames and UID info
- `/etc/shadow` – stores password hashes (restricted access)

---

### 🔐 Combine with `unshadow`

```bash
unshadow passwd shadow > merged_hashes.txt
```

- Merges the two files into a format compatible with **John the Ripper**

---

### 🔓 Crack with John the Ripper

```bash
john merged_hashes.txt --wordlist=/usr/share/wordlists/rockyou.txt
```

---

## 🎯 Pro Tips for CTFs:

- **You can extract these from VMs, Docker containers, or mounted file systems.**
- Look for password hashes starting with:
  - `$6$` – SHA-512
  - `$1$` – MD5
  - `$y$` – yescrypt (more secure)
- **Use `john --show`** to reveal cracked results:

```bash
john --show merged_hashes.txt
```

- If you only have one hash:

```bash
echo 'user:$6$hash....' > onehash.txt
john onehash.txt --wordlist=rockyou.txt
```

---

## 🔓 Hashcat – GPU-Accelerated Password Cracking

Hashcat is a powerful tool to crack hashes using GPU acceleration—ideal for large datasets or tougher hashes.

---

### 🚀 Basic Syntax

```bash
hashcat -m 500 -a 0 -o cracked.txt hashes.txt /usr/share/wordlists/rockyou.txt --force
```

- `-m 500`: Hash type (500 = MD5 crypt, i.e., `$1$`)
- `-a 0`: Attack mode (0 = dictionary attack)
- `-o`: Output file for cracked results
- `--force`: Ignore warnings (used in VMs or non-GPU systems)

---

## 🔢 Common Hash Modes (Use correct `-m`):

| Hash Type        | Example Prefix | Mode |
|------------------|----------------|------|
| MD5              | —              | 0    |
| SHA1             | —              | 100  |
| SHA256           | —              | 1400 |
| bcrypt           | `$2y$`, `$2b$` | 3200 |
| NTLM             | —              | 1000 |
| SHA512-crypt     | `$6$`          | 1800 |
| MD5-crypt        | `$1$`          | 500  |

> 🔍 Use [hashid](https://github.com/blackploit/hash-identifier) or `hashid <hash>` to detect the hash type.

---

## 🎯 Pro Tips for CTFs:

- Use `--show` to display cracked results:

```bash
hashcat -m 500 -a 0 hashes.txt /usr/share/wordlists/rockyou.txt --show
```

- Crack **hashes from `unshadow`, `zip2john`, or `ssh2john`** by identifying their format and using the right mode.

- Enable optimized GPU use (if supported):

```bash
hashcat -O -w 3 ...
```

- Benchmark all algorithms:

```bash
hashcat -b
```

---

## 📦 7z Password Cracking

To extract and crack a **password-protected `.7z` archive**, use `7z2john.py` from the **John the Ripper** suite.

### 🔧 Convert to Hash Format:

```bash
7z2john.pl protected.7z > 7z.hash
```

### 🔓 Crack with John:

```bash
john 7z.hash --wordlist=/usr/share/wordlists/rockyou.txt
```

---

## 🔐 SSH Private Key Cracking

If given an encrypted SSH private key (`id_rsa`), you can recover its password using `ssh2john.py`.

### 🔧 Convert Key to Hash Format:

```bash
ssh2john.py id_rsa > ssh.hash
```

### 🔓 Crack with John:

```bash
john ssh.hash --wordlist=/usr/share/wordlists/rockyou.txt
```

---

## 🎯 Pro Tips for CTFs:

- If `john` fails, try `hashcat` with proper hash mode (e.g., `-m 14600` for 7z).
- SSH private key cracks often lead to **user shells or privilege escalation**.
- Always check metadata or filenames (like `backup.7z`, `id_rsa.bak`)—they often contain valuable credentials.
