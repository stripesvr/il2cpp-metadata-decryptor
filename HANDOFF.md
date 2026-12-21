# Metadata Decryptor — notes

Rust/egui app. Drop an APK, get `Desktop\Decrypted Metadata\<apk name>\global-metadata.dat`
(a standard metadata file that Il2CppDumper-AndnixSH reads). **Done and tested on Gilla-462973.apk.**
Decrypting doesn't need Ghidra; only the optional method-bodies stage does.
Clicking the "Saves to" folder on the main screen picks another output folder; it is kept in `%LOCALAPPDATA%\MetadataDecryptor\output_dir.txt` and ignored if that folder no longer exists.
App bundles (`.xapk`, `.apks`, `.apkm`) are merged first (`engine::unbundle`): the entries the tool reads (metadata, globalgamemanagers, arm64 libs, dex) are copied out of every split APK into one temporary APK in `%TEMP%\MetadataDecryptor-bundle`, deleted when the job ends.

- `src/main.rs`: UI only.  `src/backend.rs`: thread + events.  `src/engine.rs`: the decryptor.
- `re/`: Python scripts used to work the scheme out (capstone needed; they expect the APK's libs in `re/work`).

## The protection (Unity 6000.5, metadata v107)
The loader is the one function in `libil2cpp.so` containing 9 xorshift loops (`eor x,x,x,lsl #13`).
- Keystream: xorshift64 (13, 7, 17); byte = SBOX[(((s>>16)&0xffff) ^ (s>>8) ^ (s>>24) ^ low32(prev step)) & 0xff].
- Loop 1 decrypts the file name, loop 2 the 0x420-byte header, loops 3-9 seven tables. Each loop has its own seed; the S-box is a 256-byte table in .rodata.
- The decrypted header is 88 slots of 12 bytes holding count, offset and size (order varies by build, see below). Only 32 are real; the rest are decoys. Every real offset is biased by a constant found in code (`real = field + delta`).
- 7 tables are encrypted (their fields and deltas are in the loader). The other 25 are plain; their deltas come from the accessor functions that load the header copy global.
- Sorted by real offset, the 32 tables are exactly the standard table order, contiguous with 0-3 bytes of padding. The engine rebuilds `sanity, version, 32 x (offset, size, count)` + tables.

`engine.rs` reads all of this out of the APK's own code with a small AArch64 abstract interpreter, so seeds and S-boxes are never hardcoded. It checks that the tables tile the file and that decrypted tables aren't still random.

## Header version (chosen from the Unity version in globalgamemanagers)
Same ranges Il2CppDumper uses: <=6000.2 -> 31 (offset,size pairs); 6000.3 -> 33/35/38/39 (39 for 6000.3.0b1+); 6000.5 -> 104/105/107; 6000.6 -> 108; later 111.
Versions >= 38 store (offset, size, count) triples. Builds 104-107 have an extra typeInlineArrays table; when it's empty nothing reads it, so the engine adds it back as an empty table.
Slot field order differs per build: (count, offset, size) on Gilla-462973, (count, size, offset) on gta-vr, and other orders on Gilla-476774 and Gilla-479020. The engine learns the offset and size positions from the encrypted tables' fields in the loader and applies them to every slot; a build whose slots disagree is refused with "Unrecognised header layout".

## Tested
- Gilla-462973.apk (Unity 6000.5.2f1) -> v107, Il2CppDumper: 103 assemblies / 18,089 types.
- gta-vr.apk (Unity 6000.3.12f1) -> v39, Il2CppDumper: 212 assemblies / 34,028 types, constants and strings read correctly.
- Gilla-476774 and Gilla-479020 (Unity 6000.5.2f1, other slot orders) -> v107, Il2CppDumper: 102 assemblies / 18,412 and 18,442 types.

## C# option (`src/csharp.rs`)
A switch on the main screen ("Extract the C# code", plus a sub-switch for the big IDA/Ghidra files). After decrypting, the embedded Il2CppDumper (`assets/Il2CppDumper.exe`, AndnixSH 3.2.1, MIT) is unpacked to `%LOCALAPPDATA%\MetadataDecryptor\tools\Il2CppDumper` and run on the decrypted metadata plus the APK's libil2cpp.so. Output goes to `<apk folder>\C#\` (dump.cs + DummyDll). If it fails (e.g. it can't find the code tables, or the .NET runtime is missing) the metadata is still saved and the done screen shows a warning. Needs the .NET 8+ runtime. Tested: Gilla-462973 (18,089 types) and gta-vr (34,028 types, 94 MB dump.cs) through the real window.
Test switches: `--cli <apk> <out> --cs [--scripts]`, `--apk <apk> --cs --shot out.png`, `--screen ready|ready_on|working_cs|done|done_cs|done_warn|error --shot out.png`.

## Method bodies option (`src/code.rs`, `src/layouts.rs`, `src/units.rs`)
Sub-switch under "Extract the C# code", on by default. dump.cs only has declarations: an IL2CPP game holds no C#, its methods are ARM machine code. This stage decompiles the game's own assemblies (Assembly-CSharp, Assembly-CSharp-firstpass) and writes `C#\Code\<Namespace>\<Class>.cs`: the dump.cs declarations with every method body filled in. Bodies are cleaned Ghidra pseudo-code (typed fields, real method names, string literals inlined), not original C#.
- Needs Ghidra and a JDK 21+ on the PC (`find_ghidra` / `find_jdk` search the usual places; nothing is downloaded). Missing tools give a warning on the done screen; dump.cs is still written.
- `layouts.rs`: struct layouts from il2cpp.h with offsets from dump.cs, and the game method list. `assets/ghidra/Il2CppPrep.java` + `Il2CppCode.java`: the Ghidra pre/post scripts (name + type everything, decompile game methods in parallel into `_code.txt`). `units.rs`: cleanup (lazy-init, cctor, null/bounds check blocks removed; runtime helpers recognised by shape) and the per-class files. Generic methods show their first compiled instance.
- All big temporary data (library, script.json, il2cpp.h, Ghidra project, Ghidra's TEMP and cache) goes to `<roomiest fixed drive the app can write to>:\MetadataDecryptorWork` and is deleted afterwards. Ghidra's TEMP must be redirected: left on a full C: it dies after an hour with "not enough space on the disk".
- `units.rs` details: wrapped statements are joined back onto one line first. Runtime helpers are found by the shape of their calls, not by address (class init, metadata init, GC write barrier, the null / bounds / invalid-cast throwers, object and array allocation, interface lookup, boxing); blocks that only do that bookkeeping are dropped. Then cosmetics: `->` to `.`, `Class__Method(` to `Class.Method(`, `X_TypeInfo->static_fields->F` to `X.F`, `arr->m_Items[i]` to `arr[i]`, `__this` to `this`. Nested types (which dump.cs lists with no namespace) go in their outer type's file.
- As soon as the script prints `Il2CppCode: done.` the app kills Ghidra. Left alone it re-analyses "changes made by post scripts" and saves the project, which took 1 h 50 min more on gta-vr for nothing.
- Measured on gta-vr (250 MB library, 16 threads, 16 GB heap): analysis about 75 min, naming + decompile about 50 min, class files 5 s. 27,742 of 27,748 methods, 2,753 files, 34 MB.
- Not done: turning the pseudo-code into real C# syntax (locals, gotos, casts stay C-like). `translate/translate.py` does that with an LLM, one class file at a time (prompt in `translate/TRANSLATE.md`); it is not wired in.
- Env for testing: `MD_WORK=<folder>` picks the work folder, `MD_KEEP_WORK=1` keeps it and reuses an analysed Ghidra project (only the decompile reruns).
- Test switches: `--cli <apk> <out> --cs --code`, `--layouts <dumper out> <out> <version>`, `--units <dumper out> <dec folder> <libil2cpp.so> <out>`, `--screen working_code|done_code|done_warn_code`.
- Metadata v104+ gets the moved Il2CppClass fields (CLASS_FIX); v39 uses il2cpp.h as is.

## Generic fallback (`src/fallback.rs`)
Used when the game's own loader isn't recognised. Each result is only accepted if the decrypted header is self-consistent (magic, version, offsets inside the file, tables ending at EOF).
- junk bytes before the real file (magic found at a non-zero offset)
- repeating XOR, any key length up to 400 (known plaintext for short keys; per-column statistics against a byte histogram of real metadata for long keys)
- AES-128/256 with the key somewhere in the APK's arm64 libs or dex files, modes ECB, CBC (zero IV, IV=key, IV prefixed to the file, unknown IV recovered from the header layout) and CTR with a zero counter
Tested only on files I encrypted myself with each scheme (all recovered byte-for-byte, including a held-out game's metadata); no real game using these was available.
Not covered: per-game custom loaders other than the xorshift family (each needs its own reverse engineering), keys derived at runtime (device id, network, JNI), AES keys not stored contiguously, striped/partial XOR, compression.

## Known limits
- Unity versions outside those two are mapped by the table above but untested (6000.5.0 alphas/betas -> 104/105 are unverified; 6000.5.x final uses 107 because that's what 6000.5.2f1 needed even though Il2CppDumper's own table says 106).
- Only `lib/arm64-v8a/libil2cpp.so`. A different protector (e.g. Gilla-472349's) is untested and reports "doesn't use the protection this tool knows".
- A library the native path can't read (damaged, or a shape the parser doesn't expect) counts as an unrecognised loader, so the generic fallback still runs. Any other crash during a job ends on the error screen (`ERR` in `--cli`) instead of a stuck progress bar.
- A gap of up to 7 bytes between tables is accepted (gta-vr has one 4-byte gap); anything bigger means the layout wasn't recovered and the app refuses.
- If the metadata is already plain it is copied unchanged.
- In a bundle only the split APKs are read, not OBB files.

## Test switches
- `--cli <apk> <out folder>`: no window, writes `<out>\cli_result.txt` and `cli_log.txt`.
- `--apk <apk> --shot out.png`: runs the real flow in the window, then saves a screenshot.
- `--demo`, `--screen ready|working|done|error --shot out.png`: UI-only.
Build: `cargo build --release`; the exe is copied to `MetadataDecryptor.exe` here.
