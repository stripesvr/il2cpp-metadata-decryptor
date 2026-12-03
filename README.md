<p align="center">
  <img src=".github/stripes-banner.png" alt="Metadata Decryptor" width="100%">
</p>

<p align="center">
  <a href="https://github.com/stripesvr/il2cpp-metadata-decryptor/stargazers"><img src="https://gilla-stat-tiles.wannabeweirdguy.workers.dev/repo/il2cpp-metadata-decryptor/stars.svg" alt="Stars" height="68"></a>
  <a href="https://github.com/stripesvr/il2cpp-metadata-decryptor/forks"><img src="https://gilla-stat-tiles.wannabeweirdguy.workers.dev/repo/il2cpp-metadata-decryptor/forks.svg" alt="Forks" height="68"></a>
  <img src="https://gilla-stat-tiles.wannabeweirdguy.workers.dev/repo/il2cpp-metadata-decryptor/views.svg" alt="Views" height="68">
</p>

## $\color{#FF6A1C}{\textsf{About}}$

$\color{#FF6A1C}{\textsf{Metadata Decryptor}}$ is a Windows app that decrypts a protected Unity IL2CPP `global-metadata.dat` straight from an APK. Drop the APK in, and you get a standard metadata file that Il2CppDumper can read.

<p align="center">
  <img src=".github/screenshots.png" alt="The app before and after decrypting an APK" width="760">
</p>

## $\color{#FF6A1C}{\textsf{What it does}}$

- $\color{#FF6A1C}{\textsf{Decrypts the metadata}}$ by reading the seeds, S-boxes and offsets out of the game's own `libil2cpp.so`, so no keys are hardcoded
- $\color{#FF6A1C}{\textsf{Dumps the declarations}}$ with a bundled Il2CppDumper: `dump.cs` and the dummy DLLs
- $\color{#FF6A1C}{\textsf{Rebuilds method bodies}}$ with headless Ghidra, one file per class
- $\color{#FF6A1C}{\textsf{Falls back}}$ to generic attacks (junk prefix, repeating XOR, AES with a key stored in the APK) when the loader isn't recognised
- $\color{#FF6A1C}{\textsf{Copies plain metadata}}$ unchanged, so it is safe to run on any APK

## $\color{#FF6A1C}{\textsf{Getting started}}$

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

The source is Rust with egui. [HANDOFF.md](HANDOFF.md) explains the protection scheme and how each stage works. `re/` holds the Python scripts used to work the scheme out, and `translate/` holds an optional script that rewrites the pseudo-code as C# with an LLM.

## $\color{#FF6A1C}{\textsf{Notes}}$

Il2CppDumper (AndnixSH fork of Perfare's Il2CppDumper, MIT) is bundled unchanged, see [assets/NOTICE.txt](assets/NOTICE.txt).

Made by $\color{#FF6A1C}{\textsf{Stripes}}$. $\color{#FF6A1C}{\textsf{Open Source The World}}$
