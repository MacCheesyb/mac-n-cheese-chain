# R0NI Wallet — Android app

An installable Android app for the Mac 'N Cheese Chain wallet: a thin
offline WebView shell around the milli-R0NI standalone wallet
(`app/src/main/assets/wallet-app.html`, the same file as the repo-root
`wallet-app.html`).

- **Package:** `app.r0ni.wallet` · **Version:** 0.1.0 (versionCode 1)
- **minSdk 26 / targetSdk 34** · **Permissions: none** (fully offline)
- The wallet page does all crypto itself (Ed25519 + EvoHash-11 in JS,
  WebCrypto-encrypted keystore). The native shell (Java, `MainActivity`)
  only adds what a bare WebView lacks: a **file picker** for the wallet's
  imports (keystore / ledger / media / certificate files) and **saving to
  Downloads** for its blob-URL exports (keystore, ledger) via a small JS
  bridge. Back button walks WebView history.
- Amounts are **milli-R0NI** (1 R0NI = 1,000 milli; smallest 0.001),
  matching `roni_wallet.py` and extension v0.5. Genesis allocation in the
  bundled wallet: 100,000,000 milli.
- App icon: generated from the final R0NI logo
  (`ic_launcher-source-logo.webp` here, originally
  `logo-options/roni-logo-r0ni.webp`) — PNG densities in `res/mipmap-*`
  plus an adaptive icon on the logo's navy `#1A1C54`.

**Prototype only — not audited, local-ledger only, no live network.**
The APK is debug-signed, for sideloading/testing only.

## Build (normal way)

Toolchain used on 2026-11-28 (installed under `~/workspace/android-toolchain/`
on the build VM — not in this repo):

- Temurin OpenJDK **17.0.21.1** (`~/workspace/android-toolchain/jdk17`)
- Android SDK cmdline-tools 11076708, **platforms;android-34**,
  **build-tools;34.0.0**, platform-tools
  (`~/workspace/android-toolchain/sdk`)
- Gradle **8.9** (wrapper, in this directory) + AGP **8.5.2**

```sh
cd android
# point local.properties at your SDK (gitignored):
echo "sdk.dir=/path/to/android-sdk" > local.properties
./gradlew assembleDebug
# -> app/build/outputs/apk/debug/app-debug.apk
```

Note: the Gradle wrapper files (`gradlew`, `gradle/wrapper/`) were
assembled from the official Gradle 8.9 distribution templates, because
the build VM's sandbox breaks Gradle's client↔daemon socket IPC (Java
cross-process localhost connections hang there — verified with a minimal
test program), so `gradle wrapper` itself could not run on that machine.
The wrapper properties carry the official Gradle 8.9 distribution
SHA-256, and the wrapper is the standard one — it works normally on a
regular machine / Android Studio.

## Build (fallback, no Gradle)

The first shipped APK was built with the raw SDK tools:

```sh
cd android
./build-manual.sh ~/workspace/your_files/r0ni-wallet.apk
```

See the script header for why and for the exact aapt2 → javac → d8 →
zipalign → apksigner pipeline.

## Install on a phone (sideload)

1. Copy `r0ni-wallet.apk` to the phone (or download it there).
2. Open it from Files/Downloads and allow "install unknown apps" for the
   app you opened it from, if Android asks.
3. Play Protect may warn about an unknown developer — expected for a
   debug-signed prototype; choose "Install anyway" only for builds you
   got from this repo / your own machine.
4. Open **R0NI Wallet**. It works fully offline; create or open a wallet
   exactly as in the web wallet app. Exported keystore/ledger files land
   in the phone's **Downloads** folder.
