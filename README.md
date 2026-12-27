# CipherShare

Encrypt a file, send the encrypted package over WhatsApp (or any other way), and open it on the other side. Before a received file is opened, CipherShare checks it for warning signs.

CipherShare runs entirely on your own computer. The interface is a web page served to a window on this machine only; nothing is uploaded anywhere.

## Demo video

[Download the demo video](demo/CipherShare-demo.mp4?raw=true) (MP4, 6 minutes, 22 MB). It walks through how the code is organised, then encrypting and signing a file, decrypting it, scanning a file, managing keys, and the Compare, Attack, Integrity and Activity pages.

## Start it

Double-click `CipherShare.pyw`, or run:

```
python run.py
```

A CipherShare window opens. Closing that window stops the program a few seconds later.

It needs Python 3 with the `cryptography` package (built and tested with Python 3.13 and cryptography 50.0.2):

```
python -m pip install --upgrade cryptography
```

If the installed `cryptography` has no ML-KEM, everything still works except the two post-quantum engines, and the interface says so. Signing also needs ML-DSA; without it files are still encrypted and decrypted, only not signed.

Options: `--port N`, `--data-dir FOLDER`, `--no-window` (serve without opening a window, stop with Ctrl+C), `--no-antivirus` (do not ask Microsoft Defender about scanned files), `--version`.

## Using it

1. **Keys** – create your key pair (a name and a passphrase), then use *Share public key* to send the public half to people who will send you files or receive files from you. Add the public key files (`.cspub`) other people send you.
2. **Encrypt** – choose a file, choose who it is for, press *Encrypt file*. With *Sign it* ticked and your passphrase entered, the package also carries your signature. *Share to WhatsApp* opens the Windows share window with the package already attached: pick WhatsApp, pick the chat, press Send.
3. **Decrypt** – drop the package you received and enter your passphrase. The file is offered for saving only if the package is genuine and unchanged, and the decrypted file is checked for warning signs first. For a signed package the page also says who signed it.
4. **Scan** – drop any file you received, encrypted or not, to see what it really is before you open it.

The Labs pages (Compare, Attack, Integrity) and the Activity page are for the coursework: timing the engines, breaking the teaching ciphers, and showing that a changed package is refused.

### Engines

| Engine | Key | Files |
|---|---|---|
| X25519 + ML-KEM-768 + AES-256-GCM (recommended) | receiver's public key | any |
| ML-KEM-768 + AES-256-GCM | receiver's public key | any |
| AES-256-GCM | a shared 256-bit key | text |
| Classical hybrid, Caesar, Vigenère (teaching only) | a shared secret | text |

Packages and key files made by the earlier single-file version open in this one. The other way round works for everything that version knew: it does not read key pairs that have signing keys or packages that are signed (see below), and says "Unsupported key file version" or "Unsupported package version" for them.

### Signing: showing who sent a file

Encryption alone only decides who can open a package. Anyone who has your public key can lock a file to you, so an unsigned package says nothing about who made it. A signed package does.

- A new key pair also gets two signing keys, Ed25519 and ML-DSA-65 (FIPS 204). A signature consists of one signature from each, and both must match, so it holds unless both methods are broken. This mirrors the recommended engine, which combines X25519 with ML-KEM-768.
- Signing is offered for the two post-quantum engines. It needs the passphrase of your key pair for each file, because the signing keys are kept locked like the rest of the private half.
- The signature covers the whole package: the header (file name, receiver, signer) and the encrypted content. A package whose signature was removed, or replaced by somebody else's, is refused on any computer, because the signer's fingerprint is part of what the file key protects. A signature taken from another package does not match, which the receiver sees once they have the signer's public key.
- The receiver needs the signer's public key file to check a signature. What the Decrypt page then reports:

| It says | Meaning |
|---|---|
| Sent by *name* | The signature matches a key you have marked as verified |
| Signed by you | The signature matches one of your own key pairs |
| Signed with the key saved as *name* | The signature matches, but you have not compared that key's fingerprint with its owner yet |
| Signed, but the signature could not be checked | The signer's public key is not on this computer. The file is still decrypted; add the key and open the package again |
| The signature does not match | The package was changed after signing, or was not made by that person. It is not decrypted |
| Not signed | The package does not show who made it |

Limits worth knowing:

- A name is only as trustworthy as the key behind it. Compare fingerprints over a call or in person and tick the box on the Keys page; until then a valid signature only proves that the same key signed, not who owns it.
- The fingerprint of a key pair with signing keys covers all four public keys, so nobody can swap signing keys into a copy of your public key file and keep your fingerprint.
- Key pairs made before signing was added keep working for receiving files and are marked *Cannot sign*. There is no upgrade: create a new key pair and give people its public key. People still on the earlier single-file version cannot use that new public key.
- A signature proves to the receiver who made the package. The receiver could show the package and the signature to others, so do not sign what you would want to deny later.

### Checking a received file

The Scan page takes any file up to 20 MB. The Decrypt page runs the same checks on the decrypted content before it offers to save it, because nothing inside an encrypted package can be examined until it is unlocked. A package that passes its authenticity check is exactly what the sender encrypted; that says nothing about whether the file inside is harmless.

What is checked:

| Check | What it looks at |
|---|---|
| The name | A second, fake ending (`invoice.pdf.exe`), characters that reverse or hide part of the name, a name that does not match the content |
| The real type | Read from the first bytes of the file, never from the name |
| Stored details | Author, software, dates, camera and GPS location, web links, the list of files in an archive, the target and commands of a shortcut |
| What it can do when opened | Macros and auto-start macros, scripts in PDFs and web pages, commands that download and run something, attachments, links that load outside content, and for programs the Windows functions they ask for, packers and missing signatures |
| Antivirus | The verdict of Microsoft Defender on the same file, when Defender is present |

The result is one of three verdicts: **Do not open this file**, **Be careful with this file**, or **No warning signs found**, with each finding explained underneath and the file's SHA-256 fingerprint for looking it up elsewhere.

Limits worth knowing:

- The file is read, never opened or run. What a program actually does once started is not observed; there is no sandbox.
- "No warning signs found" lowers the risk. It is not proof that a file is safe, and the program never says so.
- A digital signature inside a program is reported as present or absent but is not verified.
- RAR, 7z and other non-ZIP archives are recognised but their contents are not listed.
- For the Defender check the file is written to a temporary folder under a neutral name, scanned with `MpCmdRun.exe`, and the folder is deleted straight away. Nothing is uploaded by CipherShare. If real-time protection removes the copy first, that is reported as a detection.
- Defender is only asked for its verdict (remediation is off). It does not quarantine anything for CipherShare, and in testing a detection made this way did not appear in the Protection history of Windows Security: the warning is shown in CipherShare and in its Activity list.

### Where things are kept

Key files live in a `CipherShare` folder in your user folder (change it with `--data-dir` or the `CIPHERSHARE_HOME` environment variable). Private keys are stored only in their passphrase-protected form. A forgotten passphrase cannot be recovered. The Activity list is kept in memory and is gone when the program closes.

## How the code is organised

One class per file, grouped by what it is responsible for:

```
ciphershare/
  ciphers/      Caesar, Vigenère, columnar transposition, and the chain that combines them
  keys/         key pairs (receiving and signing keys), public keys, key files, passphrases, the key store on disk
  packages/     the .cshare package format: header, validator, package
  engines/      one Engine subclass per protection method, the registry that picks one, and the package signature
  analysis/     the attacks on the teaching ciphers, the benchmark, the tamper test
  inspection/   the checks on a received file: one inspector per kind of file, the report, the Defender scanner
  reporting/    the activity log and its CSV export
  sharing/      the Windows share window, the WhatsApp chat link, temporary share folders
  web/          the local server, the API controllers, and the interface files (static/)
  application.py  wires the parts together and runs until the window is closed
run.py            starts the program from a console
CipherShare.pyw   starts it without a console
tests/            unit tests, including packages recorded with the earlier version
legacy/           the earlier single-file Tkinter program, kept for reference
demo/             a recorded walkthrough of the program
```

The interface (`ciphershare/web/static/`) is plain HTML, CSS and JavaScript modules with no build step and no third-party libraries: one class per page in `js/pages/`, shared controls in `js/ui/`.

The server listens on `127.0.0.1` only. Each run makes a fresh random token that every request from the page must carry, requests from other sites are refused, and only encrypted packages and public keys can be handed to the share window.

## Tests

```
python -X utf8 -m unittest
```

One test is skipped unless asked for: it hands Microsoft Defender the standard, harmless antivirus test file (EICAR, built in memory) and expects a detection. To run it, set `CIPHERSHARE_REAL_DETECTION_TEST=1` first. The file is built in memory because real-time protection may remove a copy saved to disk before it can be dropped on the Scan page.
