<p align="center">
  <img src=".github/stripes-banner.png" alt="Metadata Decryptor" width="100%">
</p>

<p align="center">
  <a href="https://github.com/stripesvr/il2cpp-metadata-decryptor/stargazers"><img src="https://gilla-stat-tiles.wannabeweirdguy.workers.dev/repo/il2cpp-metadata-decryptor/stars.svg" alt="Stars" height="68"></a>
  <a href="https://github.com/stripesvr/il2cpp-metadata-decryptor/forks"><img src="https://gilla-stat-tiles.wannabeweirdguy.workers.dev/repo/il2cpp-metadata-decryptor/forks.svg" alt="Forks" height="68"></a>
  <img src="https://gilla-stat-tiles.wannabeweirdguy.workers.dev/repo/il2cpp-metadata-decryptor/views.svg" alt="Views" height="68">
</p>

## $\color{#FF6A1C}{\textsf{About}}$

$\color{#FF6A1C}{\textsf{Metadata Decryptor}}$ decrypts a protected Unity IL2CPP `global-metadata.dat` straight from an APK, lets you edit its strings, and encrypts it again so the game can load it. It runs as a **website** (everything happens in your browser, the APK is never uploaded) and as a Windows app.

<p align="center">
  <img src=".github/screenshots.png" alt="The app before and after decrypting an APK" width="760">
</p>

## $\color{#FF6A1C}{\textsf{What it does}}$

- $\color{#FF6A1C}{\textsf{Decrypts the metadata}}$ by reading the seeds, S-boxes and offsets out of the game's own `libil2cpp.so`, so no keys are hardcoded
- $\color{#FF6A1C}{\textsf{Edits string literals}}$ in the browser: search, change, undo; strings may get longer or shorter
- $\color{#FF6A1C}{\textsf{Re-encrypts}}$ the edited metadata with the game's own keys and layout, then checks it by decrypting it again
- $\color{#FF6A1C}{\textsf{Dumps the declarations}}$ with a bundled Il2CppDumper: `dump.cs` and the dummy DLLs
- $\color{#FF6A1C}{\textsf{Rebuilds method bodies}}$ with headless Ghidra, one file per class
- $\color{#FF6A1C}{\textsf{Falls back}}$ to generic attacks (junk prefix, repeating XOR, AES with a key stored in the APK) when the loader isn't recognised
- $\color{#FF6A1C}{\textsf{Copies plain metadata}}$ unchanged, so it is safe to run on any APK

## $\color{#FF6A1C}{\textsf{Getting started}}$

**Website:** open [stripesvr.github.io/il2cpp-metadata-decryptor](https://stripesvr.github.io/il2cpp-metadata-decryptor/), drop an APK, edit strings, press Re-encrypt and download the new `global-metadata.dat`. Put it back at `assets/bin/Data/Managed/Metadata/global-metadata.dat` in the APK, then zipalign and sign the APK again. The website does decrypting, editing and re-encrypting; the C# dump and method bodies need the Windows app.

**Windows app:**

1. Download `MetadataDecryptor.exe` from [Releases](https://github.com/stripesvr/il2cpp-metadata-decryptor/releases).
2. Run it and drop an APK on the window. App bundles (`.xapk`, `.apks`, `.apkm`) work too.
3. The result is saved to `Desktop\Decrypted Metadata\<apk name>\`. Click the folder next to "Saves to" to pick another one; the app remembers it.

| Option | Output | Needs |
|--------|--------|-------|
| Decrypt only | `global-metadata.dat` | Nothing |
| Extract the C# code | `C#\dump.cs` and `C#\DummyDll\` | .NET 8 runtime or newer |
| Method bodies | `C#\Code\<Namespace>\<Class>.cs` | Ghidra and JDK 21 or newer |
| IDA / Ghidra files | `script.json` and `il2cpp.h` | Nothing extra |

Method bodies are slow: a 250 MB `libil2cpp.so` took about two hours on 16 threads. The bodies are cleaned Ghidra pseudo-code with real names, typed fields and inlined strings. They are not the original C#.

## $\color{#FF6A1C}{\textsf{Tested on}}$

| Unity | Metadata version | Result |
|-------|------------------|--------|
| 6000.5.2f1 | 107 | 103 assemblies, 18,089 types |
| 6000.3.12f1 | 39 | 212 assemblies, 34,028 types, 27,742 of 27,748 method bodies |

Only `arm64-v8a` builds are supported. Other Unity versions are mapped but untested, and the generic fallback has only been tested on files encrypted for the test. A game with a different custom loader needs its own reverse engineering.

## $\color{#FF6A1C}{\textsf{Building}}$

```
cargo build --release
```

The website is `site/` plus the same engine compiled to WebAssembly from `web/` (`web/build.ps1`, needs the `wasm32-unknown-unknown` target and `wasm-bindgen-cli` 0.2.100). GitHub Actions builds and publishes it to Pages on every push to `main`. `cargo run --release --example roundtrip -- <apk> <out> [find] [replace]` in `web/` tests decrypt, edit and re-encrypt natively.

The source is Rust with egui. [HANDOFF.md](HANDOFF.md) explains the protection scheme and how each stage works. `re/` holds the Python scripts used to work the scheme out, and `translate/` holds an optional script that rewrites the pseudo-code as C# with an LLM.

## $\color{#FF6A1C}{\textsf{Notes}}$

Il2CppDumper (AndnixSH fork of Perfare's Il2CppDumper, MIT) is bundled unchanged, see [assets/NOTICE.txt](assets/NOTICE.txt).

Made by $\color{#FF6A1C}{\textsf{Stripes}}$. $\color{#FF6A1C}{\textsf{Open Source The World}}$
