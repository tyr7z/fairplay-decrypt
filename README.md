# IPA decryptor

Decrypt FairPlay-encrypted apps using a 16-byte credential
for the account that owns each IPA. [Credential retrieval](credential-retrieval/README.md)
gets it from a supported jailbroken device and writes
`credential.bin` to the chosen output directory.

Decryption runs on macOS and Linux.

Supports v1/v4 SUPP and v3/v5 SUPF page-key containers, 448-byte and 440-byte
SINF `priv` records, encrypted arm/arm64/arm64_32 Mach-O slices. A 440-byte
record must end in eight zero bytes.

## Set up

From this directory, with Python 3.9+:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
```

The decryptor is pure Python. On macOS, `make` builds the
credential-retrieval bundle and requires Xcode and `ldid`.

## Decrypt

```sh
python decrypt.py /path/to/encrypted.ipa /path/to/decrypted.ipa \
  --credential /path/to/credential.bin
```

If `--credential` is omitted, the tool reads `credential.bin` beside
`decrypt.py`. The output
path must not exist.

Store metadata is kept by default. Pass `--strip-metadata` to remove
`iTunesMetadata.plist`, `iTunesArtwork*`, `META-INF/com.apple.*`, and all
`SC_Info/` directories from the output after decryption:

```sh
python decrypt.py /path/to/encrypted.ipa /path/to/decrypted.ipa \
  --credential /path/to/credential.bin --strip-metadata
```

The decryptor uses each IPA's SINF and SUPF/SUPP records to derive page keys,
decrypt its encrypted pages, and clear `cryptid`.

If the credential does not decode the SINF record, its length is valid but
it cannot unlock that license. Retrieve a credential selected for the IPA
using a supported jailbroken device with an installed app from the matching
account:

```sh
python credential-retrieval/retrieve.py --ipa /path/to/encrypted.ipa \
  --output-dir /path/to/new-credentials
python decrypt.py /path/to/encrypted.ipa /path/to/decrypted.ipa \
  --credential /path/to/new-credentials/credential.bin
```

The retrieval output directory must not already exist. If a matching
credential still fails, the SINF record may be damaged or unsupported.
