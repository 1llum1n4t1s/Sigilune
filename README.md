# Sigilune

Authenticode-sign **any format `signtool` supports** (verified so far: `.exe`, `.msi`, `.msix`, `.ps1`; `.dll`, `.appx`, `.cab`, `.cat`, … go through the same signtool path) with a **Certum SimplySign cloud code-signing certificate**, without SimplySign Desktop and without typing a one-time code.

```powershell
sigilune setup --email you@example.com      # once: stores the TOTP seed in Windows Credential Manager
sigilune sign .\dist\MyApp.exe .\dist\MyApp.msix
```

## How it works

`sigilune sign` runs `signtool sign` with `sigilune_dlib.dll`, which sends each digest to the Certum SimplySign cloud HSM.

- **All formats:** signtool builds the signature for each format through its digest signing interface (`/dlib`, as Azure Trusted Signing does); Sigilune only signs its SHA-256 digest, over HTTPS via [`ssign-core`](https://github.com/Le-Syl21/ssign).
- **No secrets on the command line:** the account e-mail and TOTP seed live in Windows Credential Manager. The session token is cached encrypted with DPAPI for the current user only.
- **Parallel-safe:** processes share one login, so build tools that sign one file per process log in once. A TOTP time window is never reused, and a failed login is never retried automatically.
- **Verified output:** every signed file is checked with `WinVerifyTrust`: valid signature, expected signer and an RFC 3161 timestamp. The Certum intermediate CA is embedded.

## Requirements

- Windows 10 2004 / Windows Server 2022 or later (x64)
- Windows SDK (`signtool.exe`). Set `SIGILUNE_SIGNTOOL` to use a specific one.
- A Certum SimplySign cloud code-signing certificate, and its **TOTP seed** (`otpauth://` URI). It is in the QR code shown when you register the SimplySign mobile token. Keep it secret: anyone with the seed and your e-mail can sign as you.

## Quick start

**1. Install** (PowerShell, no admin rights needed):

```powershell
irm https://raw.githubusercontent.com/1llum1n4t1s/Sigilune/main/install.ps1 | iex
```

The installer downloads the latest release from `https://sigilune.kagayoi.com`, checks its SHA-256 and the Authenticode signature of every binary, installs to `%LOCALAPPDATA%\Programs\Sigilune` and adds that folder to your user `PATH`. To pass options (`-Version 1.0.0`, `-InstallDir <dir>`, `-NoPath`), download the script first: `irm .../install.ps1 -OutFile install.ps1; .\install.ps1 -Version 1.0.0`.

To update, run the install command again; your registration and settings are kept. `sigilune --version` shows the installed version.

**2. Register your account** (once per PC). You are asked for the `otpauth://` URI without echo:

```powershell
sigilune setup --email you@example.com
sigilune login
```

**3. Sign**: `sigilune sign .\MyApp.exe`

### Other ways to install

- **Manual**: download `https://sigilune.kagayoi.com/<version>/sigilune-<version>-win-x64.zip` (newest version: `https://sigilune.kagayoi.com/latest.json`), check it against the `.sha256` file next to it, and keep all files of the zip in one folder.
- **From source**: `cargo build --release` → `target\release\sigilune.exe` and `target\release\sigilune_dlib.dll`; `dotnet build dotnet/Sigilune.Manifest -c Release` → `sigilune-manifest.exe` (+ `.config`), only needed for ClickOnce / VSTO manifests.

## GitHub Actions

Use the bundled action on a Windows runner. Put the two secrets in an **Environment limited to your release tags** or branches (Settings → Environments → Deployment branches and tags) and reference it from the signing job. Leave out required reviewers if releases should finish unattended:

```yaml
jobs:
  release:
    runs-on: windows-latest
    environment: release          # holds SIGILUNE_EMAIL and SIGILUNE_TOTP_URI
    steps:
      - uses: actions/checkout@v7
      # ... build ...
      - uses: 1llum1n4t1s/Sigilune@v1
      - run: sigilune sign dist\MyApp.exe dist\MyApp.msix
        env:
          SIGILUNE_EMAIL: ${{ secrets.SIGILUNE_EMAIL }}
          SIGILUNE_TOTP_URI: ${{ secrets.SIGILUNE_TOTP_URI }}
```

Sign everything in **one job**: parallel jobs on different machines would send the same 30-second TOTP code, and Certum rejects the second one. Never expose the secrets to `pull_request` workflows from forks.

| `uses:` | Installs |
| --- | --- |
| `1llum1n4t1s/Sigilune@v1` | The newest published version (`v1` only moves to a commit whose release succeeded) |
| `1llum1n4t1s/Sigilune@<full commit SHA>` | Exactly the version in `Cargo.toml` at that commit, which must belong to a published version. Dependabot's `github-actions` updater can bump it |
| `with: version: 1.2.3` | That version, whatever the action ref |
| `with: version: latest` | The newest version in `latest.json` (not reproducible) |

## Commands

| Command | What it does |
| --- | --- |
| `sigilune setup --email <e-mail>` | Store the registration. The `otpauth://` URI (or Base32 seed) is read from a hidden prompt, or from stdin when piped. `--from-json <file> --email-pointer <ptr> --uri-pointer <ptr>` imports from a JSON file. |
| `sigilune login` | Log in now (reuses a valid cached session). |
| `sigilune status` | Show the registration and cached session without contacting Certum. |
| `sigilune sign <files…>` | Sign, then verify. Refuses already-signed files unless `--replace` (overwrite) or `--skip-signed` (keep valid, trusted signatures; invalid ones are still refused). Nested signatures are not supported. Also `--timestamp-url`, `--description`, `--description-url`, `--no-login`, `--json`. |
| `sigilune verify <files…>` | Verify validity and timestamp; `--signer <CN>` requires a signer; `--allow-no-timestamp`; `--json`. |
| `sigilune sign-manifest <manifests…>` | Sign, then verify, [ClickOnce / VSTO manifests](#clickonce--vsto-manifests) (`.manifest`, `.application`, `.vsto`). `--application <app.manifest>` signs the application manifest first and refreshes the other manifests' reference to it. Also `--timestamp-url`, `--description`, `--description-url`, `--no-login`. |
| `sigilune verify-manifest <manifests…>` | Verify manifest signatures with the .NET Framework ClickOnce verifier; `--signer <CN>`, `--allow-no-timestamp`, `--no-revocation`. |
| `sigilune sign-hash <digest>` | Sign one SHA-256 digest (64 hex digits or Base64) and print the RSA PKCS#1 v1.5 signature as Base64. |
| `sigilune cert [--out cert.cer] [--intermediate-out ca.cer]` | Show or export the signing certificate (and its issuing intermediate CA). |
| `sigilune logout [--forget]` | Delete the cached session; `--forget` also deletes the stored registration. |

## Using it from build tools

**Velopack**

```powershell
vpk pack ... --signTemplate "sigilune sign --skip-signed {{file}}"
```

`--skip-signed` leaves already-signed files that vpk passes (for example Microsoft DLLs) untouched; use `--replace` to re-sign them with your certificate.

**Plain signtool**: log in first, then point signtool at the dlib.

```powershell
sigilune login
signtool sign /fd SHA256 /tr http://time.certum.pl /td SHA256 /dlib C:\tools\sigilune\sigilune_dlib.dll MyApp.exe
```

**Scripts / CI on your own machine**: `sigilune sign` exits non-zero on any signing or verification failure; add `--json` for machine-readable results.

## ClickOnce / VSTO manifests

ClickOnce and VSTO manifests carry XML signatures, which `signtool` cannot produce. Sigilune ships `sigilune-manifest.exe`, a port of MSBuild's manifest signer, for them.

```powershell
# 1. Authenticode-sign the binaries first (the manifests record their digests)
sigilune sign .\publish\MyAddIn.dll .\publish\setup.exe
# 2. Refresh the application manifest's file hashes if a binary changed (e.g. with mage -Update), then:
sigilune sign-manifest --application ".\publish\Application Files\MyAddIn_1_0_0_0\MyAddIn.dll.manifest" .\publish\MyAddIn.vsto
```

- The output matches `mage.exe -Sign` byte for byte (checked in CI with a test key and no timestamp); real signatures add an RFC 3161 timestamp and the intermediate CA.
- Requires .NET Framework 4.8 (built into Windows 10 1903+ / 11) and `sigilune-manifest.exe` next to `sigilune.exe`.
- Whether users are prompted on install depends on their Trusted Publishers store; `verify-manifest` reports it but does not require it.

## Environment variables

| Variable | Purpose |
| --- | --- |
| `SIGILUNE_EMAIL` + `SIGILUNE_TOTP_URI` | Account e-mail and `otpauth://` URI for CI, used instead of Credential Manager. Set both or neither. |
| `SIGILUNE_SIGNTOOL` | Path to `signtool.exe` (default: newest Windows SDK). |
| `SIGILUNE_DLIB` | Path to `sigilune_dlib.dll` (default: next to `sigilune.exe`). |
| `SIGILUNE_CREDENTIAL` | Credential Manager entry name (default `Sigilune/Certum SimplySign`); for several accounts, give each its own name and its own `SIGILUNE_HOME`. |
| `SIGILUNE_HOME` | Absolute folder for the session cache (default `%LOCALAPPDATA%\Sigilune`). |
| `SIGILUNE_MANIFEST_TOOL` | Path to `sigilune-manifest.exe` (default: next to `sigilune.exe`). |

## Caveats

- The SimplySign cloud protocol is **not officially documented**. It was reverse-engineered by the ssign project and may change without notice.
- Automating the TOTP turns the second factor into something stored on this PC. Whether that is acceptable under your certificate's terms and security policy is your decision.
- SimplySign Desktop can be used on the same machine at the same time.
- Processes started from inside a packaged (MSIX) app may see a redirected `%LOCALAPPDATA%` and log in separately from your normal terminal; set `SIGILUNE_HOME` to share one folder.
- Sigilune is not affiliated with or endorsed by Certum / Asseco; "Certum" and "SimplySign" are their trademarks.

## License

MIT. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
