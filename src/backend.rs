//! Glue between the UI (main.rs) and the workers (engine.rs, csharp.rs).
//! The UI calls `decrypt_apk` and listens for `Event`s on a channel.

use crate::code;
use crate::csharp::{self, CsInfo};
use crate::engine;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::thread;
use std::time::Duration;

#[derive(Clone, Copy, Default)]
pub struct Options {
    /// Also turn the decrypted metadata into C# (dump.cs + DLLs).
    pub csharp: bool,
    /// With C#: also write the large IDA / Ghidra files.
    pub scripts: bool,
    /// With C#: also rebuild the method bodies by decompiling the game's code (slow, needs Ghidra).
    pub code: bool,
}

pub struct Outcome {
    pub meta: PathBuf,
    pub cs: Option<CsInfo>,
    /// C# extraction was requested but failed; the metadata itself is fine.
    pub warn: Option<String>,
    /// The warning is about the method bodies; dump.cs and the DLLs were written.
    pub warn_code: bool,
}

/// Messages a background job sends to the UI.
pub enum Event {
    /// Overall progress 0.0..=1.0 plus a short line of status text.
    Progress(f32, String),
    /// A pipeline step (index into `steps()`) started.
    StepStarted(usize),
    Done(Outcome),
    Failed(String),
}

/// File types the app opens: an APK, or a bundle of split APKs.
pub const INPUTS: [&str; 4] = ["apk", "xapk", "apks", "apkm"];

/// Deleted when the job ends, however it ends.
struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The steps shown while an APK is processed.
pub fn steps(csharp: bool, code: bool) -> Vec<&'static str> {
    let mut v = vec![
        "Read the APK",
        "Extract the metadata and game library",
        "Find the metadata loader",
        "Read its keys and layout",
        "Decrypt the tables",
        "Check the result",
        "Save the result",
    ];
    if csharp { v.push("Extract the C# declarations"); }
    if csharp && code { v.push("Decompile the game's code"); }
    v
}

/// The folder picked in the app, else Desktop\Decrypted Metadata.
pub fn output_dir() -> PathBuf {
    // A picked folder that's gone (e.g. an unplugged drive) falls back to the default.
    std::fs::read_to_string(saved_output()).ok().map(|s| PathBuf::from(s.trim())).filter(|p| p.is_dir()).unwrap_or_else(|| {
        dirs::desktop_dir()
            .unwrap_or_else(|| dirs::home_dir().unwrap_or_default().join("Desktop"))
            .join("Decrypted Metadata")
    })
}

pub fn set_output_dir(dir: &Path) -> std::io::Result<()> {
    let f = saved_output();
    std::fs::create_dir_all(f.parent().unwrap())?;
    std::fs::write(f, dir.to_string_lossy().as_bytes())
}

fn saved_output() -> PathBuf {
    dirs::data_local_dir().unwrap_or_else(|| PathBuf::from(".")).join("MetadataDecryptor").join("output_dir.txt")
}

/// The whole job. `prog` receives (step index, overall fraction, text).
pub fn run(apk: &Path, opts: Options, prog: &dyn Fn(usize, f32, &str)) -> Result<Outcome, String> {
    run_to(apk, &output_dir(), opts, prog)
}

pub fn run_to(apk: &Path, out_root: &Path, opts: Options, prog: &dyn Fn(usize, f32, &str)) -> Result<Outcome, String> {
    // Damaged game files can make a parser panic; report it instead of leaving the UI waiting forever.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job(apk, out_root, opts, prog))).unwrap_or_else(|p| {
        let why = p.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_default();
        Err(format!("This game's files look damaged or use a layout this tool doesn't understand. ({why})"))
    })
}

fn job(apk: &Path, out_root: &Path, opts: Options, prog: &dyn Fn(usize, f32, &str)) -> Result<Outcome, String> {
    let (tmp, merged);
    let apk = if apk.extension().is_some_and(|e| !e.eq_ignore_ascii_case("apk")) {
        tmp = TempDir(std::env::temp_dir().join("MetadataDecryptor-bundle"));
        prog(0, 0.0, "Unpacking the bundle");
        merged = engine::unbundle(apk, &tmp.0)?;
        merged.as_path()
    } else {
        apk
    };
    let code = opts.csharp && opts.code;
    // share of the bar: decrypting, the dumper, the decompile
    let (a, b) = if code { (0.03, 0.10) } else if opts.csharp { (0.30, 1.0) } else { (1.0, 1.0) };
    let meta = engine::decrypt(apk, out_root, &|s, f, t| prog(s, f * a, t))?;
    if !opts.csharp {
        return Ok(Outcome { meta, cs: None, warn: None, warn_code: false });
    }
    let step = 7;
    prog(step, a, "Starting the C# tool");
    let out_dir = meta.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| out_root.to_path_buf());
    let mut cs = match csharp::extract(apk, &meta, &out_dir, opts.scripts, code, &|f, t| prog(step, a + (b - a) * f, t)) {
        Ok(cs) => cs,
        Err(e) => return Ok(Outcome { meta, cs: None, warn: Some(e), warn_code: false }),
    };
    if !code {
        return Ok(Outcome { meta, cs: Some(cs), warn: None, warn_code: false });
    }
    let step = 8;
    prog(step, b, "Getting ready to decompile");
    let version = std::fs::File::open(&meta).ok().and_then(|mut f| {
        use std::io::Read;
        let mut h = [0u8; 8];
        f.read_exact(&mut h).ok().map(|_| u32::from_le_bytes([h[4], h[5], h[6], h[7]]))
    }).unwrap_or(0);
    let name = apk.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let lib = cs.lib.take();
    let r = match &lib {
        Some(lib) => code::decompile(&name, lib, &cs.dir, &cs.aux, version, &|f, t| prog(step, b + (1.0 - b) * f, t)),
        None => Err("The game library wasn't kept for decompiling.".into()),
    };
    if let Some(lib) = &lib {
        let _ = std::fs::remove_file(lib);
    }
    if let Some(s) = cs.stage.take() {
        let _ = std::fs::remove_dir_all(&s);
        if let Some(p) = s.parent() {
            let _ = std::fs::remove_dir(p); // only goes if empty
        }
    }
    match r {
        Ok(c) => {
            cs.code = Some(c);
            Ok(Outcome { meta, cs: Some(cs), warn: None, warn_code: false })
        }
        Err(e) => Ok(Outcome { meta, cs: Some(cs), warn: Some(e), warn_code: true }),
    }
}
pub fn decrypt_apk(apk: PathBuf, opts: Options, tx: Sender<Event>, demo: bool) {
    thread::spawn(move || {
        if demo {
            let st = steps(opts.csharp, opts.code);
            let n = st.len();
            for s in 0..n {
                let _ = tx.send(Event::StepStarted(s));
                for k in 0..10 {
                    let f = (s as f32 + k as f32 / 10.0) / n as f32;
                    let _ = tx.send(Event::Progress(f, st[s].to_string()));
                    thread::sleep(Duration::from_millis(45));
                }
            }
            let name = apk.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "apk".into());
            let dir = output_dir().join(&name);
            let _ = tx.send(Event::Progress(1.0, "Finished".into()));
            let cs = opts.csharp.then(|| CsInfo {
                dump: dir.join("C#").join("dump.cs"),
                dir: dir.join("C#"),
                types: 34028,
                assemblies: 212,
                size_mb: 93.6,
                lib: None,
                aux: dir.join("C#"),
                stage: None,
                code: opts.code.then(|| code::CodeInfo { dir: dir.join("C#").join("Code"), files: 2113, methods: 26709, missing: 12 }),
            });
            let _ = tx.send(Event::Done(Outcome { meta: dir.join("global-metadata.dat"), cs, warn: None, warn_code: false }));
            return;
        }
        let t2 = tx.clone();
        let last = std::cell::Cell::new(usize::MAX);
        let r = run(&apk, opts, &|step, frac, text| {
            if step != last.get() {
                last.set(step);
                let _ = t2.send(Event::StepStarted(step));
            }
            let _ = t2.send(Event::Progress(frac, text.to_string()));
        });
        match r {
            Ok(o) => { let _ = tx.send(Event::Done(o)); }
            Err(e) => { let _ = tx.send(Event::Failed(e)); }
        }
    });
}
