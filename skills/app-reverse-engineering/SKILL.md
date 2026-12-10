---
name: app-reverse-engineering
description: Reverse-engineer an in-scope application (Android APK/AAB, iOS IPA, Windows EXE/DLL/MSI, macOS .app, Linux ELF, Electron, .NET, Java, Flutter, React Native, Xamarin/MAUI, Unity, Go/Rust) to recover endpoints, secrets, auth/crypto logic and client-side trust bugs. Use when given an app binary or package to analyze, when web recon misses API surface hidden in a client, or when traffic is encrypted/signed and the logic lives in the app.
metadata:
  tags: [reverse-engineering, mobile, desktop, penetration-testing, bug-bounty]
---

# APP REVERSE ENGINEERING

Goal: turn a shipped client into **attack surface you can test on the server** — endpoints,
hidden parameters, keys, auth and signing logic, debug switches, and trust decisions the
client makes that the server should have made. Reversing is a means; a finding is only real
when it is reproduced against the in-scope backend (or proven exploitable on-device).

Related skills: `mobile-pentest` (runtime-first Android/iOS workflow, pinning, deeplinks,
WebView bridges), `client-reverse` (recovering request signers / anti-bot tokens),
`binary-mobile-reversing` (UniApp/Flutter/native .so notes, memory corruption),
`jsmax` (mass JS secret/endpoint extraction), `triage-validation`, `report-writing`.

## 0. GATE — BEFORE TOUCHING THE BINARY

```
[ ] The app / package / version is explicitly in scope (program page or written authorization).
[ ] The program does not forbid reverse engineering or modifying the client.
[ ] Work in a disposable VM / emulator / test device — never on a daily-use machine.
    Unknown binaries are untrusted: analyze statically first, run only inside the sandbox.
[ ] Use your own test accounts. Never use keys or tokens found in the app against
    third-party services that are not in scope; report them instead of exploiting them.
[ ] Out of bounds: license/DRM/anti-piracy removal, cheating, redistributing modified builds.
```

## 1. TRIAGE — IDENTIFY WHAT YOU HAVE (5 minutes)

```bash
file app.bin; sha256sum app.bin            # format + hash for the report
exiftool app.bin                           # version, signer, build metadata
strings -n 8 app.bin | head -200           # quick feel: URLs, frameworks, paths
diec app.bin    # Detect-It-Easy: compiler, packer, protector, framework
```

| Indicator | Framework | Go to |
|---|---|---|
| `classes*.dex`, `AndroidManifest.xml` | Android native Java/Kotlin | §2 |
| `lib/*/libflutter.so`, `libapp.so` | Flutter (Dart AOT) | §5.1 |
| `assets/index.android.bundle` / `main.jsbundle` | React Native (JS or Hermes) | §5.2 |
| `assemblies/*.dll`, `libmonodroid.so`, `libxamarin*` | Xamarin / .NET MAUI | §5.3 |
| `libil2cpp.so` + `global-metadata.dat`, or `Assembly-CSharp.dll` | Unity (IL2CPP / Mono) | §5.4 |
| `assets/apps/__UNI__*`, `www/` | UniApp / Cordova / Capacitor (web in a shell) | `binary-mobile-reversing`, then `jsmax` |
| `Payload/*.app/` in a zip | iOS | §3 |
| `resources/app.asar` or `app/` folder | Electron | §4.1 |
| PE with `mscoree.dll` import / CLR header | .NET (C#/VB) | §4.2 |
| `.jar`, `.class`, bundled JRE | Java desktop | §4.3 |
| `go.buildid`, `runtime.gopanic` strings | Go | §4.4 |
| `rust_panic`, `/rustc/` paths | Rust | §4.4 |
| Plain PE/ELF/Mach-O, C/C++ | Native | §4.5 |
| UPX / VMProtect / Themida / high entropy | Packed | §6 |

## 2. ANDROID

```bash
# Acquire: from your own device (adb shell pm path <pkg>; adb pull ...) or the program's link.
# AAB / split APKs: merge with bundletool or APKEditor before decompiling.
apktool d app.apk -o apk_src             # resources + smali + decoded manifest
jadx -d jadx_src --deobf app.apk          # Java/Kotlin source (or jadx-gui)

# Manifest attack surface
grep -nE 'exported="true"|android:scheme|android:host|debuggable|allowBackup|usesCleartextTraffic|networkSecurityConfig' apk_src/AndroidManifest.xml
cat apk_src/res/xml/network_security_config.xml 2>/dev/null

# Endpoints + secrets
grep -rhoE 'https?://[A-Za-z0-9._~:/?#@!$&()*+,;=%-]+' jadx_src apk_src/res | sort -u
grep -rnE 'api[_-]?key|secret|token|password|AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16}|firebaseio\.com|\.amazonaws\.com' jadx_src apk_src/res
# Retrofit / OkHttp route maps
grep -rnE '@(GET|POST|PUT|DELETE|PATCH)\("' jadx_src
# Native libs: strings + symbols, then Ghidra for JNI_OnLoad / Java_* exports
for so in apk_src/lib/arm64-v8a/*.so; do echo "== $so"; strings -n 6 "$so" | grep -E 'http|key|secret' | head; done
```

Dynamic (rooted emulator or objection-patched APK, see `mobile-pentest` §4):
```bash
frida-ps -Uai
frida -U -f <pkg> -l hooks.js            # hook crypto, signers, root/pin checks
objection -g <pkg> explore               # android hooking list classes / watch class_method ...
```
High-value hooks: `javax.crypto.Cipher.doFinal`, `Mac.doFinal`, `MessageDigest.digest`,
`SecretKeySpec.<init>` (key bytes), `okhttp3.Request$Builder.build`, `SharedPreferences`,
`WebView.loadUrl` / `addJavascriptInterface`.

## 3. iOS

```bash
# Acquire a DECRYPTED IPA from your own jailbroken test device (App Store builds are FairPlay-encrypted):
#   frida-ios-dump / bagbak / flexdecrypt
unzip app.ipa -d ipa && cd ipa/Payload/*.app
plutil -p Info.plist | grep -iE 'URLTypes|URLSchemes|NSAppTransportSecurity|NSAllowsArbitraryLoads|LSApplicationQueriesSchemes'
codesign -d --entitlements :- ./<Binary> 2>/dev/null      # associated-domains, keychain groups, app groups
otool -L ./<Binary>; otool -hv ./<Binary>                # linked frameworks, PIE
class-dump -H ./<Binary> -o headers   # ObjC headers (Swift: use dsdump or Ghidra/Hopper)
strings -n 8 ./<Binary> | grep -E 'https?://|api|key|secret' | sort -u
find . -name '*.plist' -o -name '*.json' -o -name '*.js' | xargs grep -lE 'key|secret|https?://'
```
Dynamic: `objection -g <bundle> explore` → `ios keychain dump`, `ios nsuserdefaults get`,
`ios sslpinning disable`, `ios hooking watch class <Class>`. Check universal links
(`apple-app-site-association` on the in-scope domain) and URL-scheme handlers for
open redirect / auth-code theft.

## 4. DESKTOP

### 4.1 Electron
```bash
npx @electron/asar extract resources/app.asar app_src   # or 7z/asar viewer
cat app_src/package.json                                 # main entry, deps, versions
grep -rnE 'nodeIntegration|contextIsolation|sandbox|webSecurity|enableRemoteModule|allowRunningInsecureContent' app_src --include=*.js
grep -rnE 'shell\.openExternal|ipcMain\.(on|handle)|exposeInMainWorld|child_process|loadURL\(' app_src --include=*.js
```
Look for: `nodeIntegration:true` or `contextIsolation:false` + any XSS → RCE;
`shell.openExternal` with attacker-controlled URLs; `ipcMain` handlers that run
commands or read files without validating the sender; custom protocol handlers
(`setAsDefaultProtocolClient`) reachable from a web link; outdated Electron/Chromium
version (check against known CVEs); auto-updater fetching over HTTP or without signature checks.

### 4.2 .NET
```bash
ilspycmd -p -o net_src App.exe          # or dnSpyEx / ILSpy GUI; also every bundled *.dll
# Single-file / self-contained bundles: extract first (e.g. with ILSpy's bundle support or sfextract)
grep -rnE 'ConnectionString|Password=|ApiKey|BaseAddress|https?://' net_src
grep -rnE 'BinaryFormatter|NetDataContractSerializer|LosFormatter|TypeNameHandling\.(All|Auto|Objects)|Process\.Start' net_src
```
Obfuscated (ConfuserEx, .NET Reactor): `de4dot` to clean before reading.

### 4.3 Java desktop
```bash
mkdir jar_src && cd jar_src && unzip -q ../app.jar
jadx -d ../jadx_jar ../app.jar   # or CFR / Procyon / Recaf for edits
grep -rnE 'ObjectInputStream|readObject|XMLDecoder|Runtime\.getRuntime\(\)\.exec|jdbc:' ../jadx_jar
```

### 4.4 Go / Rust
```bash
# Go: recover function names and types
GoReSym -t -p app.bin > goresym.json      # then load into Ghidra/IDA
strings app.bin | grep -E '^(https?://|/api/)' | sort -u
# Rust: demangle and look for crate names to know the HTTP / crypto stack
strings app.bin | grep -oE '[a-z_]+-[0-9]+\.[0-9]+\.[0-9]+' | sort -u   # crate@version hints
```

### 4.5 Native C/C++ (PE / ELF / Mach-O)
```bash
checksec --file=app.bin           # NX, PIE, RELRO, canary (winchecksec on Windows)
rabin2 -I -i -E -z app.bin        # info, imports, exports, strings (radare2)
ghidra / IDA / Binary Ninja / Cutter    # decompile; start from strings xrefs and imports
```
Start from imports and strings: `WinHttp*`, `InternetOpen*`, `curl_easy_*`, `CryptDecrypt`,
`BCrypt*`, `EVP_*`, `CreateProcess`, `system`, `LoadLibrary`. Dynamic: x64dbg / WinDbg / gdb+pwndbg /
lldb, Procmon (file/registry writes), API Monitor, Frida (`frida-trace -i 'connect' -f app.exe`).

Local privilege-escalation checks for installed software (often in scope for desktop programs):
services or scheduled tasks running as SYSTEM/root from user-writable paths, DLL search-order
hijack (Procmon filter `NAME NOT FOUND` + `.dll`), unquoted service paths, world-writable
install dirs, named pipes / local sockets / localhost HTTP servers without auth.

## 5. CROSS-PLATFORM FRAMEWORKS

### 5.1 Flutter
Dart AOT ignores system proxy and Java/ObjC pinning hooks.
```bash
blutter lib/arm64-v8a/libapp.so out/      # recover Dart class/function names + Frida script (or reFlutter)
grep -rE 'https?://' out/ | sort -u
```
Traffic: route with iptables/ProxyDroid + patch `ssl_verify_peer_cert` in `libflutter.so`
(reFlutter does this), or hook via the Frida script blutter emits.

### 5.2 React Native
```bash
file assets/index.android.bundle     # "Hermes JavaScript bytecode" vs plain JS
hbc-decompiler assets/index.android.bundle rn_src.js   # hermes-dec, for Hermes
# Plain JS: prettify and treat like a web bundle → run `jsmax`
grep -oE 'https?://[^"'\'' ]+' rn_src.js | sort -u
```

### 5.3 Xamarin / .NET MAUI
Extract `assemblies.blob` / compressed `*.dll` (pyxamstore unpack), then §4.2.

### 5.4 Unity
- Mono: `Managed/Assembly-CSharp.dll` → ILSpy (§4.2).
- IL2CPP: `Il2CppDumper libil2cpp.so global-metadata.dat out/` → load `script.json` into Ghidra/IDA.
Focus on server API calls, purchase/receipt validation, and anything the server trusts from the client.

## 6. PROTECTIONS & ANTI-ANALYSIS

| Protection | Approach (inside the sandbox, for in-scope testing only) |
|---|---|
| UPX | `upx -d` |
| Commercial packer / virtualizer | Dump after unpacking at runtime (x64dbg + Scylla), or work purely dynamically with Frida |
| Root / jailbreak detection | objection `android root disable` / `ios jailbreak disable`, or hook the check |
| Frida detection | Rename `frida-server`, non-default port, gadget mode, or hook the detector |
| SSL pinning | `mobile-pentest` §4; Flutter §5.1 |
| String encryption | Hook the decrypt routine and log outputs instead of reimplementing it |
| Integrity / signature checks | Prefer runtime hooks over repackaging; note the check itself in the report if it is client-only |

## 7. WHAT COUNTS AS A FINDING

Report-worthy (confirm on the backend or on-device):
- Hardcoded **live** credentials or keys that grant access beyond public use (validate minimally and read-only).
- Hidden / undocumented endpoints or parameters with broken auth, IDOR, mass assignment.
- Security decisions made only in the client (premium flags, role checks, price/amount, OTP checks).
- Recoverable request-signing secret that lets an attacker forge authenticated requests (see `client-reverse`).
- Exported components, URL schemes, IPC handlers or local servers that let another app or a web page act as the user.
- Insecure local storage of tokens/PII readable by other apps or users; insecure update channel.
- Electron/desktop RCE chains, local privilege escalation in installed services.

Usually not accepted alone: missing obfuscation, root/jailbreak detection bypass, pinning bypass,
public client IDs / Firebase web API keys without a misconfigured backend, "app can be decompiled".
Run every candidate through `triage-validation` before writing it up.

## 8. EVIDENCE TO KEEP

```
app name, platform, version/build, SHA-256 of the analyzed file
tool + version used, exact file/class/offset where the issue lives (with a short code excerpt)
the backend request/response that proves impact (redact real user data)
steps that a triager can reproduce on a stock device with a test account
```
