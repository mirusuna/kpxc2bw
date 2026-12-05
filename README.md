# kpxc2bw

Translate a KeePassXC XML export into a Bitwarden-importable JSON — **passkeys included**.

## Why this exists

Moving from KeePassXC to Bitwarden is a broken path, and the break is not in passwords. It is in passkeys.

KeePassXC stores passkeys as a pile of private attributes (`KPEX_PASSKEY`, `KPEX_PASSKEY_CREDENTIAL_ID`, `KPEX_PASSKEY_PRIVATE_KEY_PEM`, and friends) buried in each entry's custom fields. Bitwarden wants a structured record under `login.fido2Credentials`: an ECDSA P-256 public key as a bare b64url `keyValue`, plus `rpId` and a `counter`. The two schemas have no overlap. Every mainstream exporter out there copies `Title / UserName / Password / URL / Notes` and silently drops the rest. You think the migration is done; it isn't — every passkey you own is now a dead credential.

This script patches exactly that gap. One file, stdlib only, no dependencies.

## What it does

- Walks every entry in the KeePassXC XML export
- Reshapes `KPEX_PASSKEY_*` attributes into Bitwarden `fido2Credentials`:
  - The private key is decoded from PEM into raw bytes and re-encoded as b64url `keyValue`
  - `credentialId` is accepted as GUID, 32-char hex, or b64url; 16-byte inputs are restored to a standard GUID, anything else gets a `b64.` prefix
  - `rpId`, `userHandle`, and `userName` are mapped through
- Extra URLs (`KP2A_URL_n`) are folded into `login.uris` in order
- `otp` fields become proper `otpauth://` URIs
- Fields flagged `ProtectInMemory` / `Protected` survive as hidden Bitwarden fields (`type: 1`)
- Group hierarchy becomes Bitwarden folders, with creation and modification times preserved

## Usage

```
python kpxc_to_bw_passkey.py <keepassxc_export.xml> [output.json]
```

Without an output path, it writes `<input>_bitwarden.json`. The run prints three counters: `entries / folders / passkeys`. If `passkeys` is zero, nothing was actually carried over — check your export.

Export from KeePassXC via `Database → Export → KeePass 2 XML`. No plugin needed.

## Caveats

- Reads the XML only. Never touches the database, never decrypts anything.
- The output is plaintext JSON. Burn it once imported.
- Only public key and metadata are carried. No signing capability is reconstructed.
- Bitwarden clients without native passkey support may render the imported credential as a plain login item.

## License

AGPLv3.
