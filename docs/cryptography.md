# Cryptography

Classic and modern ciphers — Caesar, Vigènere, one-time pad and key recovery.

## 🔐 Caesar Cipher

A **Caesar cipher** is a simple substitution cipher where each letter is shifted by a fixed number in the alphabet.

---

### 🧭 Classic Caesar Decryption

If the challenge mentions **"caesar"**, it’s likely using a basic shift cipher.

- Try all 25 shifts manually:

```bash
for i in {1..25}; do echo "ciphertext" | tr 'A-Za-z' "$(echo {A..Z} | sed -E "s/(.{$i})(.*)/\2\1/")$(echo {a..z} | sed -E "s/(.{$i})(.*)/\2\1/")"; done
```

Or use [**dCode Caesar Solver**](https://www.dcode.fr/caesar-cipher).

---

### 🧱 Caesar Box Cipher

If ciphertext contains characters like `!` or appears block-like:

- Likely a **Caesar Box (Columnar Transposition)** cipher.

Use:
👉 [**Caesar Box Solver**](https://www.dcode.fr/caesar-box-cipher)

Paste text and bruteforce dimensions or square sizes.

---

## 🎯 Pro Tips for CTFs:

- **Look for clue words**: "shift", "rotate", "move", "Julius", or "Rome".
- **If numeric hints (like 3 or 13) are given**, use them as shift values.
- **Try reverse shift (ROT13 or ROT-N)** using:

```bash
echo "ciphertext" | tr 'A-Za-z' 'N-ZA-Mn-za-m'
```

- Combine Caesar decoding with base64 or hex if multiple layers are used.

---

## 🧩 Vigenère Cipher

The **Vigenère cipher** is a polyalphabetic substitution cipher that uses a repeating key to shift letters.

---

### 🔓 Crack Without Knowing the Key

Use this online bruteforce solver:
👉 [**Guballa Vigenère Solver**](https://www.guballa.de/vigenere-solver)

- Paste the ciphertext and let it auto-detect the key length and content.
- It uses frequency analysis and Kasiski examination behind the scenes.

---

## 🎯 Pro Tips for CTFs:

- **Clues like "key", "password", "repeating", or "polyalphabetic"** often indicate Vigenère.
- Try **common keys** like:
  - `flag`, `ctf`, `security`, `secret`, `pass`
- If a **partial plaintext or known word is visible**, use a **known-plaintext attack**.

- If ciphertext is **all caps with no spaces**, suspect Vigenère or Playfair.

- **Layered encoding** (e.g., base64 → Vigenère → Caesar) is common—decode in reverse.

---

## 🗝️ One-Time Pad (OTP) Cipher

The **One-Time Pad** is an unbreakable cipher when used properly (random key, used once, same length as plaintext). In CTFs, it's often improperly implemented—making it crackable.

---

### 🔓 Solve OTP Easily

Use this online tool:
👉 [**OTP Decryption Tool**](http://rumkin.com/tools/cipher/otp.php)

- Input the **ciphertext** and **key** (or guess/bruteforce if reused or predictable).
- Decryption is done via XOR of ciphertext and key.

---

## 🧠 CTF Use Case: SSH Private Key Cracking

If OTP is a red herring and you find an `id_rsa` file, use `john` to crack it:

```bash
/usr/share/john/ssh2john.py id_rsa > output.hash
john output.hash --wordlist=/usr/share/wordlists/rockyou.txt
```

> ✅ Often used to escalate after retrieving a user's private key in challenges.

---

## 🎯 Pro Tips for CTFs:

- **OTP ciphertext and key must be same length** — verify before decoding.
- If a reused key is suspected, treat it like a **Vigenère with XOR**.
- **Use hex editors or `xxd`** to identify XOR patterns in binary OTP files.
- Check if the key is:
  - Hardcoded in source
  - Found in another file
  - Same as part of the flag
