//! Optional third stage: rebuild the game's method bodies. An IL2CPP game no longer contains
//! its C#; the code was compiled to machine code. This stage decompiles that machine code with
//! Ghidra (typed and named from the metadata) and writes one .cs file per class.

use crate::layouts;
use crate::units;
use std::io::{BufRead, BufReader, Read};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

static PREP: &str = include_str!("../assets/ghidra/Il2CppPrep.java");
static CODE: &str = include_str!("../assets/ghidra/Il2CppCode.java");
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// The assemblies that hold the game's own scripts.
const GAME: [&str; 2] = ["Assembly-CSharp.dll", "Assembly-CSharp-firstpass.dll"];

pub struct CodeInfo {
    pub dir: PathBuf,
    pub files: usize,
    pub methods: usize,
    pub missing: usize,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetDiskFreeSpaceExW(dir: *const u16, avail: *mut u64, total: *mut u64, free: *mut u64) -> i32;
    fn GetDriveTypeW(root: *const u16) -> u32;
    fn GlobalMemoryStatusEx(buf: *mut MemStatus) -> i32;
}

#[repr(C)]
struct MemStatus {
    len: u32,
    load: u32,
    total_phys: u64,
    avail_phys: u64,
    total_page: u64,
    avail_page: u64,
    total_virt: u64,
    avail_virt: u64,
    avail_ext: u64,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn free_gb(root: &str) -> f64 {
    let mut avail = 0u64;
    let ok = unsafe { GetDiskFreeSpaceExW(wide(root).as_ptr(), &mut avail, std::ptr::null_mut(), std::ptr::null_mut()) };
    if ok == 0 { 0.0 } else { avail as f64 / 1_073_741_824.0 }
}

fn ram_gb() -> u64 {
    let mut m = MemStatus { len: std::mem::size_of::<MemStatus>() as u32, load: 0, total_phys: 0, avail_phys: 0, total_page: 0, avail_page: 0, total_virt: 0, avail_virt: 0, avail_ext: 0 };
    if unsafe { GlobalMemoryStatusEx(&mut m) } == 0 { 8 } else { m.total_phys / 1_073_741_824 }
}

/// Ghidra's project for a big game needs many GB, so it goes on the fixed drive with the most room.
pub fn work_root() -> Result<PathBuf, String> {
    if let Ok(p) = std::env::var("MD_WORK") {
        return Ok(PathBuf::from(p));
    }
    let mut best: Option<(f64, String)> = None;
    for c in b'C'..=b'Z' {
        let root = format!("{}:\\", c as char);
        if unsafe { GetDriveTypeW(wide(&root).as_ptr()) } != 3 {
            continue; // fixed disks only
        }
        if !writable(&PathBuf::from(&root).join("MetadataDecryptorWork")) {
            continue; // e.g. a data drive whose root only admins can write to
        }
        let f = free_gb(&root);
        if best.as_ref().map(|b| f > b.0).unwrap_or(true) {
            best = Some((f, root));
        }
    }
    match best {
        Some((f, root)) if f >= 15.0 => Ok(PathBuf::from(root).join("MetadataDecryptorWork")),
        Some((f, _)) => Err(format!("Decompiling needs about 15 GB of free disk space; the roomiest drive has {f:.0} GB.")),
        None => Err("Couldn't find a drive to work on.".into()),
    }
}

/// Can `dir` be created? Leaves nothing behind that wasn't there before.
fn writable(dir: &Path) -> bool {
    let existed = dir.exists();
    let ok = std::fs::create_dir_all(dir).is_ok();
    if ok && !existed {
        let _ = std::fs::remove_dir(dir);
    }
    ok
}

#[cfg(test)]
mod tests {
    #[test]
    fn work_root_is_writable() {
        if let Ok(p) = super::work_root() {
            assert!(super::writable(&p), "picked {} but can't create it", p.display());
        }
    }
}

fn subdirs(p: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(p).map(|r| r.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect()).unwrap_or_default()
}

fn places() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(h) = dirs::home_dir() {
        v.push(h.join("tools"));
        v.push(h.clone());
        v.push(h.join("Downloads"));
        v.push(h.join("Documents"));
        v.push(h.join("scoop").join("apps"));
    }
    if let Some(l) = dirs::data_local_dir() {
        v.push(l.join("Ripper").join("tools"));
        v.push(l.join("Programs"));
    }
    for e in ["ProgramFiles", "ProgramFiles(x86)", "ProgramData"] {
        if let Ok(p) = std::env::var(e) {
            v.push(PathBuf::from(p));
        }
    }
    for c in ["C:\\", "D:\\", "C:\\tools", "D:\\tools"] {
        v.push(PathBuf::from(c));
    }
    v
}

/// support\analyzeHeadless.bat of the newest Ghidra found.
pub fn find_ghidra() -> Option<PathBuf> {
    let bat = |d: &Path| {
        let b = d.join("support").join("analyzeHeadless.bat");
        b.is_file().then_some(b)
    };
    if let Ok(d) = std::env::var("GHIDRA_INSTALL_DIR") {
        if let Some(b) = bat(Path::new(&d)) {
            return Some(b);
        }
    }
    let mut found: Vec<PathBuf> = Vec::new();
    for p in places() {
        for d in subdirs(&p) {
            let n = d.file_name().map(|s| s.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
            if !n.contains("ghidra") {
                continue;
            }
            if let Some(b) = bat(&d) {
                found.push(b);
            }
            // e.g. scoop\apps\ghidra\current or Ghidra\ghidra_12.1_PUBLIC
            for d2 in subdirs(&d) {
                if let Some(b) = bat(&d2) {
                    found.push(b);
                }
            }
        }
    }
    found.sort();
    found.pop()
}

fn java_major(home: &Path) -> Option<u32> {
    let rel = std::fs::read_to_string(home.join("release")).ok()?;
    let line = rel.lines().find(|l| l.starts_with("JAVA_VERSION="))?;
    line.split('"').nth(1)?.split('.').next()?.parse().ok()
}

/// A JDK that Ghidra can run on (21 or newer).
pub fn find_jdk() -> Option<PathBuf> {
    let ok = |d: &Path| d.join("bin").join("java.exe").is_file() && d.join("bin").join("javac.exe").is_file() && java_major(d).map(|v| v >= 21).unwrap_or(false);
    if let Ok(d) = std::env::var("JAVA_HOME") {
        if ok(Path::new(&d)) {
            return Some(PathBuf::from(d));
        }
    }
    let mut found: Vec<(u32, PathBuf)> = Vec::new();
    let mut roots = places();
    for e in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Ok(p) = std::env::var(e) {
            for v in ["Java", "Eclipse Adoptium", "Microsoft", "Zulu", "Amazon Corretto", "BellSoft", "OpenJDK"] {
                roots.push(PathBuf::from(&p).join(v));
            }
        }
    }
    for p in roots {
        for d in subdirs(&p) {
            let n = d.file_name().map(|s| s.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
            if (n.contains("jdk") || n.contains("java") || n.contains("temurin") || n.contains("zulu")) && ok(&d) {
                found.push((java_major(&d).unwrap_or(0), d));
            }
        }
    }
    found.sort();
    found.pop().map(|x| x.1)
}

/// What is missing for this stage, in words for the user; None when everything is there.
pub fn missing_tools() -> Option<String> {
    match (find_ghidra().is_some(), find_jdk().is_some()) {
        (true, true) => None,
        (false, true) => Some("Decompiling needs Ghidra, which wasn't found. Unzip it into your user folder's \"tools\" folder (ghidra-sre.org).".into()),
        (true, false) => Some("Decompiling needs a Java JDK (version 21 or newer), which wasn't found (adoptium.net).".into()),
        (false, false) => Some("Decompiling needs Ghidra (ghidra-sre.org) and a Java JDK 21 or newer (adoptium.net); neither was found.".into()),
    }
}

/// `cs_dir` is the output folder (holds dump.cs); `aux` holds the dumper's script.json and il2cpp.h.
/// `prog` receives (fraction of this stage, text).
pub fn decompile(
    name: &str,
    lib: &Path,
    cs_dir: &Path,
    aux: &Path,
    meta_version: u32,
    prog: &dyn Fn(f32, &str),
) -> Result<CodeInfo, String> {
    let ghidra = find_ghidra();
    let jdk = find_jdk();
    let (Some(ghidra), Some(jdk)) = (ghidra, jdk) else {
        return Err(missing_tools().unwrap_or_default());
    };
    let safe: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect();
    let work = work_root()?.join(if safe.is_empty() { "game".to_string() } else { safe });
    let keep = std::env::var("MD_KEEP_WORK").is_ok();
    let (prep, dec, proj, scripts, tmp) = (work.join("prep"), work.join("dec"), work.join("proj"), work.join("scripts"), work.join("tmp"));
    if !keep {
        let _ = std::fs::remove_dir_all(&work);
    }
    for d in [&prep, &dec, &proj, &scripts, &tmp] {
        std::fs::create_dir_all(d).map_err(|e| format!("Couldn't create the work folder {}: {e}", d.display()))?;
    }
    let _ = std::fs::remove_file(dec.join("_code.txt"));
    let cleanup = |r: Result<CodeInfo, String>| {
        if !keep {
            let _ = std::fs::remove_dir_all(&work);
            if let Some(p) = work.parent() {
                let _ = std::fs::remove_dir(p); // only goes if empty
            }
        }
        r
    };

    prog(0.0, "Reading the class list");
    let src = std::fs::read_to_string(cs_dir.join("dump.cs")).map_err(|e| format!("Couldn't read dump.cs: {e}"))?.replace("\r\n", "\n");
    let dump = layouts::parse_dump(&src);
    let game = dump.ranges(&GAME);
    if game.is_empty() {
        return cleanup(Err("This game has no Assembly-CSharp, so there is no game code to decompile.".into()));
    }
    let script = aux.join("script.json");
    let built = match layouts::build(&dump, &game, &aux.join("il2cpp.h"), &script, &prep, meta_version >= 104, &|t| prog(0.01, t)) {
        Ok(b) => b,
        Err(e) => return cleanup(Err(e)),
    };

    std::fs::write(scripts.join("Il2CppPrep.java"), PREP).map_err(|e| format!("Couldn't write the Ghidra scripts: {e}"))?;
    std::fs::write(scripts.join("Il2CppCode.java"), CODE).map_err(|e| format!("Couldn't write the Ghidra scripts: {e}"))?;

    // An already analysed project (kept with MD_KEEP_WORK) is reused: only the decompile runs.
    let lib_name = lib.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "libil2cpp.so".into());
    let reuse = keep && proj.join("game.rep").is_dir();
    let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).saturating_sub(2).max(1);
    let heap = (ram_gb() / 2).clamp(4, 16);
    let mut cmd = Command::new(&ghidra);
    cmd.arg(&proj).arg("game");
    if reuse {
        cmd.arg("-process").arg(&lib_name).arg("-noanalysis");
    } else {
        cmd.arg("-import").arg(lib).arg("-overwrite");
    }
    cmd.arg("-scriptPath").arg(&scripts);
    if !reuse {
        cmd.arg("-preScript").arg("Il2CppPrep.java").arg(&script);
    }
    cmd.arg("-postScript").arg("Il2CppCode.java").arg(&script).arg(prep.join("layouts.json")).arg(prep.join("game_rvas.txt")).arg(&dec)
        .arg("-max-cpu").arg(cpus.to_string())
        .arg("-analysisTimeoutPerFile").arg("28800")
        .env("JAVA_HOME", &jdk)
        .env("PATH", format!("{};{}", jdk.join("bin").display(), std::env::var("PATH").unwrap_or_default()))
        .env("GHIDRA_HEADLESS_MAXMEM", format!("{heap}G"))
        .env("MAXMEM", format!("{heap}G"))
        // Ghidra keeps its working database in the temp and cache folders until it saves:
        // several GB for a big game, so they must be on the work drive too.
        .env("TEMP", &tmp)
        .env("TMP", &tmp)
        .env("XDG_CACHE_HOME", &tmp)
        .env("GHIDRA_HEADLESS_JAVA_OPTIONS", format!("-Djava.io.tmpdir={} -Dapplication.cachedir={}", tmp.display(), tmp.display()))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return cleanup(Err(format!("Couldn't start Ghidra: {e}"))),
    };
    let stderr = child.stderr.take();
    let err_thread = std::thread::spawn(move || {
        let mut s = String::new();
        if let Some(mut e) = stderr {
            let _ = e.read_to_string(&mut s);
        }
        s
    });

    // Analysis prints nothing useful while it runs, so its progress is estimated from the
    // library size (about 14 s per MB with the slow analyzers off) on a curve that never
    // reaches the end by itself. The decompile reports real counts.
    let lib_mb = std::fs::metadata(lib).map(|m| m.len() as f32 / 1_048_576.0).unwrap_or(64.0);
    let expect = (lib_mb * 14.0).max(120.0);
    let t0 = Instant::now();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let out = child.stdout.take();
    let reader = std::thread::spawn(move || {
        if let Some(o) = out {
            for line in BufReader::new(o).split(b'\n').flatten() {
                if tx.send(String::from_utf8_lossy(&line).trim().to_string()).is_err() {
                    break;
                }
            }
        }
    });
    let log_path = work.join("ghidra.log");
    let mut log = String::new();
    let mut phase = if reuse { 2 } else { 0 }; // 0 import, 1 analysis, 2 naming, 3 decompile
    let mut last_error = String::new();
    let mut done_line = false;
    loop {
        match rx.recv_timeout(std::time::Duration::from_millis(1000)) {
            Ok(line) => {
                if line.contains("ANALYZING all memory") { phase = 1; }
                if line.contains("Il2CppCode: ") && phase < 2 { phase = 2; }
                if let Some(i) = line.find("Il2CppCode: decompiled ") {
                    phase = 3;
                    let mut it = line[i + 23..].split(' ');
                    let (a, b) = (it.next().and_then(|x| x.parse::<f32>().ok()), it.nth(1).and_then(|x| x.parse::<f32>().ok()));
                    if let (Some(a), Some(b)) = (a, b) {
                        prog(0.72 + 0.20 * (a / b.max(1.0)), &format!("Decompiling the game's methods ({} of {})", a as u64, b as u64));
                    }
                } else if line.contains("Il2CppCode: decompiling ") {
                    phase = 3;
                    prog(0.72, "Decompiling the game's methods");
                } else if line.contains("Il2CppCode: done.") {
                    done_line = true;
                    // Everything needed is on disk now. Left alone, Ghidra re-analyses and
                    // saves a multi-GB project that is about to be deleted (two more hours
                    // on a big game), so it is stopped here unless the project is being kept.
                    if !keep || reuse {
                        let _ = Command::new("taskkill").args(["/PID", &child.id().to_string(), "/T", "/F"])
                            .stdout(Stdio::null()).stderr(Stdio::null()).creation_flags(CREATE_NO_WINDOW).status();
                        log.push_str(&line);
                        log.push('\n');
                        break;
                    }
                }
                if line.contains("ERROR") || line.contains("OutOfMemoryError") {
                    last_error = line.clone();
                }
                log.push_str(&line);
                log.push('\n');
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(_) => break,
        }
        let mins = t0.elapsed().as_secs() / 60;
        match phase {
            0 => prog(0.03, "Loading the game library into Ghidra"),
            1 => {
                let x = t0.elapsed().as_secs_f32() / expect;
                prog(0.04 + 0.60 * (1.0 - (-1.6 * x).exp()), &format!("Ghidra is analysing the game's code · {mins} min so far"));
            }
            2 => prog(0.66, "Naming and typing every method"),
            _ => {}
        }
    }
    let _ = reader.join();
    let _ = child.wait();
    let err_text = err_thread.join().unwrap_or_default();
    let _ = std::fs::write(&log_path, format!("{log}\n--- stderr ---\n{err_text}"));

    if !done_line || !dec.join("_code.txt").is_file() {
        let all = format!("{log}\n{err_text}");
        let msg = if all.contains("OutOfMemoryError") || all.contains("Java heap space") {
            "Ghidra ran out of memory on this game.".to_string()
        } else if all.contains("LockException") || all.contains("Unable to lock project") {
            "Another Ghidra is using the work folder. Close it and try again.".to_string()
        } else if !last_error.is_empty() {
            format!("Ghidra stopped: {}", last_error.chars().take(220).collect::<String>())
        } else {
            "Ghidra stopped before it finished decompiling.".to_string()
        };
        // keep the log where the user can find it
        let _ = std::fs::copy(&log_path, cs_dir.join("ghidra.log"));
        return cleanup(Err(msg));
    }

    let code_dir = cs_dir.join("Code");
    let w = units::write(&dump, &game, &dec, lib, &code_dir, &|f, t| prog(0.93 + 0.07 * f, t));
    let _ = built;
    cleanup(w.map(|w| CodeInfo { dir: code_dir, files: w.files, methods: w.methods, missing: w.missing }))
}
