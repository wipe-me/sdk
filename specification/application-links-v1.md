# Application link profiles over envelope v1

The encrypted envelope remains protocol v1 with canonical 12-character message-ID and
16-character secret inputs. Application links may use the following public profiles;
SDK helpers map them to the unchanged envelope inputs.

## Compact automatic

- Public message ID: 9 Base58BTC characters, displayed `3-3-3`.
- Fragment secret: 12 Base58BTC characters, displayed `3-3-3-3`.
- Envelope message ID: prefix the public ID with `111`.
- Envelope secret: prefix the fragment secret with `1111`.

The API receives the 9-character public message ID. Only local crypto receives the
expanded values. The fragment is never sent to the service.

## Manual passphrase

- Public message ID: 8 Base58BTC characters, displayed `4-4`.
- Link fragment: absent.
- Passphrase: shared out of band, NFC-normalized, 8 through 256 Unicode characters.
- Envelope message ID: prefix the public ID with `1111`.
- Envelope secret: SHA-256 of `wipe.me/custom-passphrase/v1`, NUL, public ID, NUL,
  normalized passphrase; Base58BTC encode the digest and take the final 16 characters.

The API receives only the 8-character public ID. The passphrase and derived envelope
secret remain local.

## Legacy automatic

Existing `4-4-4#4-4-4-4` links remain readable. Their canonical 12-character ID and
16-character secret are already envelope-v1 inputs and require no expansion.

Strict display grouping is part of application-link parsing. The language-neutral
vectors in `fixtures/v1/application-links.json` are authoritative for all SDKs.
