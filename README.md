# MC1271 Signer 1.0.0

MC1271 Studio | 面向所有开发者的 Windows x64 数字签名工作台 / Windows x64 signing workbench.

## 下载与运行 / Download and run

Use the executable from Releases. Portable, self-contained C# / WinForms (.NET 11), no separate .NET runtime required. The program itself is unsigned; verify the published SHA-256 digest before running. No owner's certificate, private keys or credentials are included.

## 使用 / Usage

1. Import a PFX/P12 containing an RSA or ECDSA private key and enter the password. A PEM-encoded certificate and matching PEM private key also work (encrypted PEM is supported). Verify identity and expiration first.
2. Add individual files or ZIP archives. Choose output folder. For Android, click APK SDK and select official Android SDK Build Tools apksigner.jar and a compatible JDK java.exe.
3. Click Sign. Output is a new dated folder; source files remain unchanged. The Windows PowerShell signing provider and Windows trust verification handle Authenticode. An optional HTTPS timestamp URL can be provided; check whether timestamp was actually returned.
4. Click Verify and select the resulting ZIP or manifest.json. Compare signer fingerprint with an independent trusted copy. CMS integrity verification is not proof of identity or OS trust.

## 签名支持 / Signing support

- **Windows:** EXE and other Authenticode-capable formats are attempted (DLL, SYS, MSI, CAB, PS1, MSIX and similar). Windows provider support and signing policies vary by format; EXE tested. Kernel drivers and app packages may require additional official signing/approval. No security policy is changed.
- **Android:** APK v1/v2/v3 via Android SDK apksigner; verified using the tool and certificate fingerprint. A valid Android signature is not a Play Store approval. Re-signing an APK with a different key normally breaks updates from prior versions.
- **Any ordinary file:** SHA-256 per file recorded in a detached CMS-signed manifest, including path, byte length and hash. This is a real digital signature for integrity, not an OS-native executable signature. ZIP entries are covered individually by the manifest; supported executables are additionally natively signed. ZIP is rebuilt and reverified. ZIP expanded limit: 20 GiB / 20,000 entries; nested ZIP files are treated as ordinary files.
- **IPA, Linux and other systems:** CMS integrity signing only. IPA native Apple code signing and provisioning, Linux package-specific signing, UEFI Secure Boot, smart cards, cloud keys and JKS are not implemented in this Windows build.
- **Certificates:** PFX/P12 or matching PEM cert/private key. A CER or CRT containing only a public certificate cannot sign. A self-signed certificate can create valid cryptographic signatures but will not necessarily be trusted by the OS. The tool does not install trust roots. Expired or wrong-purpose certs are rejected. The tool accepts only locally supplied software private keys, not non-exportable hardware keys.

## Build

Install .NET 11 SDK on Windows x64.
```powershell
dotnet publish ./MC1271-Signer.csproj -c Release -o ./dist
```
To run the isolated verification test:
```powershell
Start-Process ./dist/MC1271-Signer.exe -ArgumentList '--self-test', 'report.txt' -Wait
```
Tests create ephemeral demo credentials, sign temporary EXE and ZIP copies, check integrity, reject wrong passwords and ZIP traversal, and detect tampering. Test credentials are never bundled.

## Security

Use only certificates and files you own or have permission to sign. Passwords are not saved by the program or placed on the command line. Native Windows signing uses a short-lived imported key and Android signing uses a temporary password-protected keystore deleted on normal completion. No private certificate/key is part of this source distribution. Do not share any PFX, P12, private PEM, JKS, signing token, or password. Unexpected crashes may leave encrypted temporary files; review temporary folders under your own account as needed. Signature output intentionally includes the public signing certificate. Verify the expected signer as well as integrity. There is no claim of Microsoft, Apple or Google certification.

References: [Microsoft Authenticode](https://learn.microsoft.com/powershell/module/microsoft.powershell.security/set-authenticodesignature), [CMS](https://learn.microsoft.com/dotnet/api/system.security.cryptography.pkcs.signedcms), [Android apksigner](https://developer.android.com/tools/apksigner).
