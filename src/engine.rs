//! The decryptor itself.
//!
//! Protected IL2CPP builds ship `global-metadata.dat` in a private format:
//!   * the 0x420-byte header is XOR-encrypted and its 32 (count, offset, size)
//!     slots are shuffled among decoys, with every offset biased by a constant;
//!   * 7 of the 32 tables are XOR-encrypted too (xorshift64 keystream + S-box);
//!   * the rest are plain, and located only through the biased offsets.
//! `libil2cpp.so` contains the code that undoes all of this. Rather than
//! hardcoding keys we read them out of that code (seeds, S-boxes, field
//! numbers, offset biases) with a small abstract interpreter, then rebuild
//! the standard (version 107) metadata file that Il2CppDumper understands.

use crate::fallback;
use std::io::Read;
use std::path::{Path, PathBuf};

pub type Prog<'a> = &'a dyn Fn(usize, f32, &str);

const LIB_PATH: &str = "lib/arm64-v8a/libil2cpp.so";
const META_PATH: &str = "assets/bin/Data/Managed/Metadata/global-metadata.dat";
const GGM_PATH: &str = "assets/bin/Data/globalgamemanagers";
const SANITY: u32 = 0xFAB1_1BAF;

// ---------------------------------------------------------------- ELF ----

struct Elf<'a> {
    d: &'a [u8],
    segs: Vec<(u64, u64, u64)>,  // vaddr, offset, filesz
    exec: Vec<(u64, u64, u64)>,  // vaddr, offset, size
    ehdr: Option<(u64, u64, u64)>, // .eh_frame_hdr vaddr, offset, size
}

fn u16le(d: &[u8], o: usize) -> u64 { u16::from_le_bytes([d[o], d[o + 1]]) as u64 }
fn u32le(d: &[u8], o: usize) -> u64 { u32::from_le_bytes(d[o..o + 4].try_into().unwrap()) as u64 }
fn u64le(d: &[u8], o: usize) -> u64 { u64::from_le_bytes(d[o..o + 8].try_into().unwrap()) }

impl<'a> Elf<'a> {
    fn parse(d: &'a [u8]) -> Result<Self, String> {
        if d.len() < 64 || &d[..4] != b"\x7fELF" || d[4] != 2 {
            return Err("libil2cpp.so is not a 64-bit ELF file".into());
        }
        if u16le(d, 0x12) != 183 {
            return Err("libil2cpp.so is not an arm64 library".into());
        }
        let phoff = u64le(d, 0x20) as usize;
        let shoff = u64le(d, 0x28) as usize;
        let phent = u16le(d, 0x36) as usize;
        let phnum = u16le(d, 0x38) as usize;
        let shent = u16le(d, 0x3A) as usize;
        let shnum = u16le(d, 0x3C) as usize;
        let shstr = u16le(d, 0x3E) as usize;
        let mut segs = Vec::new();
        for i in 0..phnum {
            let p = phoff + i * phent;
            if p + 56 > d.len() { break; }
            if u32le(d, p) == 1 {
                segs.push((u64le(d, p + 16), u64le(d, p + 8), u64le(d, p + 32)));
            }
        }
        let sec = |i: usize| shoff + i * shent;
        if shoff == 0 || sec(shnum) > d.len() || shstr >= shnum {
            return Err("libil2cpp.so has no section table".into());
        }
        let stro = u64le(d, sec(shstr) + 24) as usize;
        let mut exec = Vec::new();
        let mut ehdr = None;
        for i in 0..shnum {
            let p = sec(i);
            let name_off = stro + u32le(d, p) as usize;
            let end = d[name_off..].iter().position(|&b| b == 0).unwrap_or(0);
            let name = &d[name_off..name_off + end];
            let (ty, flags, addr, off, size) = (u32le(d, p + 4), u64le(d, p + 8), u64le(d, p + 16), u64le(d, p + 24), u64le(d, p + 32));
            if ty == 1 && flags & 4 != 0 {
                exec.push((addr, off, size));
            }
            if name == b".eh_frame_hdr" {
                ehdr = Some((addr, off, size));
            }
        }
        Ok(Elf { d, segs, exec, ehdr })
    }

    fn va2off(&self, a: u64) -> Option<usize> {
        for &(va, off, sz) in &self.segs {
            if a >= va && a < va + sz {
                return Some((a - va + off) as usize);
            }
        }
        None
    }

    fn word(&self, va: u64) -> u32 {
        match self.va2off(va) {
            Some(o) if o + 4 <= self.d.len() => u32::from_le_bytes(self.d[o..o + 4].try_into().unwrap()),
            _ => 0,
        }
    }

    /// Sorted function start addresses from .eh_frame_hdr.
    fn func_starts(&self) -> Result<Vec<u64>, String> {
        let (addr, off, _) = self.ehdr.ok_or("no .eh_frame_hdr in libil2cpp.so")?;
        let o = off as usize;
        let (ver, pe, ce, te) = (self.d[o], self.d[o + 1], self.d[o + 2], self.d[o + 3]);
        if ver != 1 || pe != 0x1b || ce != 0x03 || te != 0x3b {
            return Err("unexpected .eh_frame_hdr encoding".into());
        }
        let cnt = u32le(self.d, o + 8) as usize;
        let mut v = Vec::with_capacity(cnt);
        for i in 0..cnt {
            let p = o + 12 + i * 8;
            let rel = i32::from_le_bytes(self.d[p..p + 4].try_into().unwrap()) as i64;
            v.push((addr as i64 + rel) as u64);
        }
        v.sort_unstable();
        Ok(v)
    }

    fn exec_words(&self) -> impl Iterator<Item = (u64, u32)> + '_ {
        self.exec.iter().flat_map(move |&(va, off, size)| {
            let end = ((off + size) as usize).min(self.d.len());
            self.d[off as usize..end]
                .chunks_exact(4)
                .enumerate()
                .map(move |(i, c)| (va + (i as u64) * 4, u32::from_le_bytes([c[0], c[1], c[2], c[3]])))
        })
    }
}

// ------------------------------------------------- abstract interpreter ----

#[derive(Clone, Copy, PartialEq, Debug)]
enum V {
    U,
    C(u64),
    F(u32, i64), // header field at byte offset, plus a constant added so far
    Hdr,
    Raw,
}

struct Interp {
    r: [V; 32],
    hdr_g: Option<u64>,
    raw_g: Option<u64>,
}

enum Ev {
    None,
    /// `base + field` where base is the raw mapped file: (field offset, delta)
    RawAdd(u32, i64),
    /// any add whose operand is a header field: (field offset, delta)
    FldAdd(u32, i64),
    /// 64-bit store: (value being stored, address if known)
    Store(V, Option<u64>),
}

fn sx(v: u64, bits: u32) -> i64 {
    ((v << (64 - bits)) as i64) >> (64 - bits)
}

impl Interp {
    fn new(hdr_g: Option<u64>, raw_g: Option<u64>) -> Self {
        Interp { r: [V::U; 32], hdr_g, raw_g }
    }

    fn get(&self, i: u32) -> V {
        if i >= 31 { V::U } else { self.r[i as usize] }
    }
    fn set(&mut self, i: u32, v: V) {
        if i < 31 { self.r[i as usize] = v; }
    }

    fn arith(&mut self, a: V, b: V, sub: bool, rd: u32) -> Ev {
        let neg = |x: i64| if sub { x.wrapping_neg() } else { x };
        let (res, ev) = match (a, b) {
            (V::F(f, d), V::C(c)) => (V::F(f, d.wrapping_add(neg(c as i64))), Ev::None),
            (V::C(c), V::F(f, d)) if !sub => (V::F(f, d.wrapping_add(c as i64)), Ev::None),
            (V::C(x), V::C(y)) => (V::C(if sub { x.wrapping_sub(y) } else { x.wrapping_add(y) }), Ev::None),
            (V::Raw, V::F(f, d)) if !sub => (V::U, Ev::RawAdd(f, d)),
            (V::U, V::F(f, d)) if !sub => (V::U, Ev::FldAdd(f, d)),
            (V::F(f, d), V::U) | (V::F(f, d), V::Raw) | (V::F(f, d), V::Hdr) if !sub => (V::U, Ev::FldAdd(f, d)),
            _ => (V::U, Ev::None),
        };
        self.set(rd, res);
        ev
    }

    fn clobber_call(&mut self) {
        for i in 0..19 { self.r[i] = V::U; }
        self.r[30] = V::U;
    }

    fn step(&mut self, pc: u64, w: u32) -> Ev {
        let rd = w & 31;
        let rn = (w >> 5) & 31;
        let rm = (w >> 16) & 31;
        // adrp
        if w & 0x9F00_0000 == 0x9000_0000 {
            let imm = sx((((w >> 5) & 0x7FFFF) << 2 | ((w >> 29) & 3)) as u64, 21);
            self.set(rd, V::C(((pc & !0xFFF) as i64 + (imm << 12)) as u64));
            return Ev::None;
        }
        // add / sub immediate
        if w & 0x7F80_0000 == 0x1100_0000 || w & 0x7F80_0000 == 0x5100_0000 {
            let imm = (((w >> 10) & 0xFFF) as u64) << if w & (1 << 22) != 0 { 12 } else { 0 };
            let sub = w & 0x4000_0000 != 0;
            return self.arith(self.get(rn), V::C(imm), sub, rd);
        }
        // movz / movn / movk
        let top = w & 0x7F80_0000;
        if top == 0x5280_0000 || top == 0x1280_0000 || top == 0x7280_0000 {
            let sh = 16 * ((w >> 21) & 3);
            let imm = (((w >> 5) & 0xFFFF) as u64) << sh;
            let wide = w >> 31 == 1;
            let v = if top == 0x5280_0000 {
                V::C(imm)
            } else if top == 0x1280_0000 {
                V::C(!imm)
            } else {
                match self.get(rd) {
                    V::C(c) => V::C((c & !(0xFFFFu64 << sh)) | imm),
                    _ => V::U,
                }
            };
            let v = match v {
                V::C(c) if !wide => V::C(sx(c & 0xFFFF_FFFF, 32) as u64),
                o => o,
            };
            self.set(rd, v);
            return Ev::None;
        }
        // mov Xd, Xm (orr with xzr)
        if w & 0x7FE0_FFE0 == 0x2A00_03E0 {
            let v = self.get(rm);
            self.set(rd, v);
            return Ev::None;
        }
        // add / sub shifted register (no shift)
        if (w & 0x7F20_0000 == 0x0B00_0000 || w & 0x7F20_0000 == 0x4B00_0000) && (w >> 10) & 0x3F == 0 && (w >> 22) & 3 == 0 {
            let sub = w & 0x4000_0000 != 0;
            return self.arith(self.get(rn), self.get(rm), sub, rd);
        }
        // add / sub extended register
        if (w & 0x7FE0_0000 == 0x0B20_0000 || w & 0x7FE0_0000 == 0x4B20_0000) && (w >> 10) & 7 == 0 {
            let sub = w & 0x4000_0000 != 0;
            return self.arith(self.get(rn), self.get(rm), sub, rd);
        }
        // ldr w/x/ldrsw unsigned immediate
        let lt = w & 0xFFC0_0000;
        if lt == 0xB940_0000 || lt == 0xF940_0000 || lt == 0xB980_0000 {
            let sc = if lt == 0xF940_0000 { 3 } else { 2 };
            let imm = (((w >> 10) & 0xFFF) as u64) << sc;
            let v = match self.get(rn) {
                V::Hdr => V::F(imm as u32, 0),
                V::C(page) if lt == 0xF940_0000 => {
                    let a = page + imm;
                    if Some(a) == self.hdr_g { V::Hdr } else if Some(a) == self.raw_g { V::Raw } else { V::U }
                }
                _ => V::U,
            };
            self.set(rd, v);
            return Ev::None;
        }
        // ldp w/x signed offset
        let pt = w & 0xFFC0_0000;
        if pt == 0x2940_0000 || pt == 0xA940_0000 {
            let sc = if pt == 0xA940_0000 { 3 } else { 2 };
            let imm = sx(((w >> 15) & 0x7F) as u64, 7) << sc;
            let rt2 = (w >> 10) & 31;
            if self.get(rn) == V::Hdr {
                self.set(rd, V::F(imm as u32, 0));
                self.set(rt2, V::F((imm + (1 << sc)) as u32, 0));
            } else {
                self.set(rd, V::U);
                self.set(rt2, V::U);
            }
            return Ev::None;
        }
        // str x unsigned immediate
        if w & 0xFFC0_0000 == 0xF900_0000 {
            let imm = (((w >> 10) & 0xFFF) as u64) << 3;
            let addr = match self.get(rn) { V::C(p) => Some(p + imm), _ => None };
            return Ev::Store(self.get(rd), addr);
        }
        // calls
        if w >> 26 == 0b100101 || w & 0xFFFF_FC1F == 0xD63F_0000 {
            self.clobber_call();
            return Ev::None;
        }
        // other branches: no destination
        if w >> 26 == 0b000101
            || w & 0x7E00_0000 == 0x3400_0000
            || w & 0x7E00_0000 == 0x3600_0000
            || w & 0xFF00_0010 == 0x5400_0000
            || w & 0xFFFF_FC1F == 0xD65F_0000
            || w & 0xFFFF_FC1F == 0xD61F_0000
        {
            return Ev::None;
        }
        // loads and stores
        if (w >> 27) & 1 == 1 && (w >> 25) & 1 == 0 {
            if (w >> 26) & 1 == 1 { return Ev::None; } // SIMD
            let g = (w >> 27) & 7;
            if g == 0b111 {
                if (w >> 22) & 1 == 1 || (w >> 23) & 1 == 1 { self.set(rd, V::U); }
            } else if g == 0b101 {
                if (w >> 22) & 1 == 1 {
                    self.set(rd, V::U);
                    self.set((w >> 10) & 31, V::U);
                }
            } else {
                self.set(rd, V::U);
            }
            return Ev::None;
        }
        self.set(rd, V::U);
        Ev::None
    }
}

// ------------------------------------------------------- loader analysis ----

fn is_xorshift13(w: u32) -> bool {
    // eor Xd, Xn, Xm, lsl #13 with d == n == m
    w & 0xFFE0_FC00 == 0xCA00_3400 && (w & 31) == (w >> 5) & 31 && (w & 31) == (w >> 16) & 31
}

struct Loop {
    seed: u64,
    sbox: Vec<u8>,
    len: Option<u32>,
}

struct Section {
    off_field: u32,
    delta: i64,
    size_field: u32,
    seed: u64,
    sbox: Vec<u8>,
}

struct Loader {
    header_seed: u64,
    header_sbox: Vec<u8>,
    header_len: usize,
    sections: Vec<Section>,
    hdr_global: u64,
    raw_global: u64,
}

fn func_range(starts: &[u64], a: u64) -> (u64, u64) {
    let i = match starts.binary_search(&a) { Ok(i) => i, Err(i) => i.saturating_sub(1) };
    (starts[i], starts.get(i + 1).copied().unwrap_or(starts[i] + 4))
}

fn analyse_loader(elf: &Elf, starts: &[u64], hits: &[u64]) -> Result<Loader, String> {
    let bad = |m: &str| Err(format!("Unrecognised loader layout ({m})."));
    if hits.len() < 3 {
        return bad("too few cipher loops");
    }
    let (fstart, fend) = func_range(starts, hits[0]);
    let words: Vec<(u64, u32)> = (fstart..fend).step_by(4).map(|a| (a, elf.word(a))).collect();
    let idx_of = |a: u64| ((a - fstart) / 4) as usize;

    // Per-loop: seed, S-box, length.
    let mut it = Interp::new(None, None);
    let mut loops: Vec<Loop> = Vec::new();
    let mut hi = 0usize;
    for (n, &(pc, w)) in words.iter().enumerate() {
        if hi < hits.len() && pc == hits[hi] {
            let state = w & 31;
            let V::C(seed) = it.get(state) else { return bad("cipher seed not constant") };
            // loop-shape check and S-box register
            let body = &words[n..(n + 20).min(words.len())];
            let find = |pred: &dyn Fn(u32) -> bool, from: usize| body.iter().skip(from).position(|&(_, x)| pred(x)).map(|p| p + from);
            let e7 = find(&|x| x & 0xFFE0_FC00 == 0xCA40_1C00, 1);
            let e17 = e7.and_then(|i| find(&|x| x & 0xFFE0_FC00 == 0xCA00_4400, i + 1));
            let ub = e17.and_then(|i| find(&|x| x & 0xFFFF_FC00 == 0xD350_7C00, i + 1));
            let e8 = ub.and_then(|i| find(&|x| x & 0xFFE0_FC00 == 0x4A40_2000, i + 1));
            let e24 = e8.and_then(|i| find(&|x| x & 0xFFE0_FC00 == 0x4A40_6000, i + 1));
            let (Some(_), Some(_), Some(_), Some(_), Some(e24)) = (e7, e17, ub, e8, e24) else {
                return bad("cipher loop has a different shape");
            };
            let and = find(&|x| x & 0xFFFF_FC00 == 0x9240_1C00 && (x & 31) == (x >> 5) & 31, e24 + 1);
            let Some(and) = and else { return bad("no byte mask in loop") };
            let idxreg = body[and].1 & 31;
            let tbl = body.iter().skip(and + 1).find(|&&(_, x)| x & 0xFFE0_EC00 == 0x3860_6800 && (x >> 16) & 31 == idxreg);
            let Some(&(_, tw)) = tbl else { return bad("no S-box lookup in loop") };
            let V::C(sb) = it.get((tw >> 5) & 31) else { return bad("S-box address not constant") };
            let so = elf.va2off(sb).ok_or("S-box outside the file")?;
            if so + 256 > elf.d.len() { return bad("S-box outside the file"); }
            let len = body.iter().find(|&&(_, x)| x & 0xFF80_001F == 0xF100_001F).map(|&(_, x)| (x >> 10) & 0xFFF);
            loops.push(Loop { seed, sbox: elf.d[so..so + 256].to_vec(), len });
            hi += 1;
        }
        it.step(pc, w);
    }
    if loops.len() != hits.len() {
        return bad("could not walk every cipher loop");
    }

    // header buffer register: base of the first ldrsw after the header loop
    let hdr_loop_idx = idx_of(hits[1]);
    let mut xh = None;
    for &(_, w) in &words[hdr_loop_idx..] {
        if w & 0xFFC0_0000 == 0xB980_0000 { xh = Some((w >> 5) & 31); break; }
    }
    let Some(xh) = xh else { return bad("header buffer not found") };

    // sections: for loop k>=2, nearest preceding ldrsw [xh,#size] and ldr w [xh,#off]
    let mut sections = Vec::new();
    for k in 2..hits.len() {
        let lo = idx_of(hits[k - 1]);
        let hi = idx_of(hits[k]);
        let mut size_field = None;
        let mut off_at = None;
        for i in (lo..hi).rev() {
            let w = words[i].1;
            if w & 0xFFC0_0000 == 0xB980_0000 && (w >> 5) & 31 == xh {
                size_field = Some(((w >> 10) & 0xFFF) << 2);
                // the offset load sits between this ldrsw and the loop
                for j in i + 1..hi {
                    let x = words[j].1;
                    if x & 0xFFC0_0000 == 0xB940_0000 && (x >> 5) & 31 == xh {
                        off_at = Some(j);
                        break;
                    }
                }
                break;
            }
        }
        let (Some(sf), Some(oa)) = (size_field, off_at) else { return bad("section fields not found") };
        let of = ((words[oa].1 >> 10) & 0xFFF) << 2;
        // delta: interpret from the offset load until it is added to the file pointer
        let mut ip = Interp::new(None, None);
        ip.set(xh, V::Hdr);
        let mut delta = None;
        for &(pc, w) in &words[oa..hi] {
            if let Ev::FldAdd(f, d) | Ev::RawAdd(f, d) = ip.step(pc, w) {
                if f == of { delta = Some(d); break; }
            }
        }
        let Some(delta) = delta else { return bad("offset bias not found") };
        sections.push(Section { off_field: of, delta, size_field: sf, seed: loops[k].seed, sbox: loops[k].sbox.clone() });
    }

    // the two globals: header copy and raw file pointer
    let mut ip = Interp::new(None, None);
    let mut hdr_global = None;
    let mut raw_global = None;
    let mut hit = 0usize;
    for &(pc, w) in &words {
        if hit < hits.len() && pc == hits[hit] { hit += 1; }
        if hit >= 2 && hdr_global.is_none() { ip.set(xh, V::Hdr); }
        if let Ev::Store(v, Some(a)) = ip.step(pc, w) {
            if hit == 1 && raw_global.is_none() && v == V::U && (w & 31) == 0 {
                raw_global = Some(a);
            }
            if hit >= 2 && hdr_global.is_none() && v == V::Hdr {
                hdr_global = Some(a);
            }
        }
    }
    let (Some(hdr_global), Some(raw_global)) = (hdr_global, raw_global) else { return bad("globals not found") };
    let hl = &loops[1];
    Ok(Loader {
        header_seed: hl.seed,
        header_sbox: hl.sbox.clone(),
        header_len: hl.len.unwrap_or(0x420) as usize,
        sections,
        hdr_global,
        raw_global,
    })
}

/// Header fields (offset slots) used by the plain-table accessors, with their bias.
fn plain_tables(elf: &Elf, starts: &[u64], ld: &Loader) -> Result<Vec<(u32, i64)>, String> {
    // functions that load the header-copy global
    let mut funcs: Vec<u64> = Vec::new();
    let mut last: [(u64, usize); 32] = [(0, usize::MAX); 32];
    let mut n = 0usize;
    for (pc, w) in elf.exec_words() {
        n += 1;
        if w & 0x9F00_0000 == 0x9000_0000 {
            let imm = sx((((w >> 5) & 0x7FFFF) << 2 | ((w >> 29) & 3)) as u64, 21);
            last[(w & 31) as usize] = (((pc & !0xFFF) as i64 + (imm << 12)) as u64, n);
        } else if w & 0xFFC0_0000 == 0xF940_0000 {
            let (page, at) = last[((w >> 5) & 31) as usize];
            if at != usize::MAX && n - at <= 200 && page + ((((w >> 10) & 0xFFF) as u64) << 3) == ld.hdr_global {
                funcs.push(func_range(starts, pc).0);
            }
        }
    }
    funcs.sort_unstable();
    funcs.dedup();
    let mut found: Vec<(u32, i64)> = Vec::new();
    for f in funcs {
        let (s, e) = func_range(starts, f);
        let mut ip = Interp::new(Some(ld.hdr_global), Some(ld.raw_global));
        for a in (s..e).step_by(4) {
            if let Ev::RawAdd(fld, d) = ip.step(a, elf.word(a)) {
                match found.iter().find(|(x, _)| *x == fld) {
                    Some((_, od)) if *od != d => return Err("Conflicting offset bias in loader accessors.".into()),
                    Some(_) => {}
                    None => found.push((fld, d)),
                }
            }
        }
    }
    Ok(found)
}

// ---------------------------------------------------------- the cipher ----

fn keystream_xor(data: &mut [u8], seed: u64, sbox: &[u8]) {
    let mut x = seed;
    for b in data.iter_mut() {
        let a = x ^ (x << 13);
        let bb = a ^ (a >> 7);
        let c = bb ^ (bb << 17);
        let w13 = (((c >> 16) & 0xFFFF) ^ ((c >> 8) & 0xFFFF_FFFF) ^ ((c >> 24) & 0xFFFF_FFFF)) as u32;
        let idx = (w13 ^ (bb as u32)) & 0xFF;
        *b ^= sbox[idx as usize];
        x = c;
    }
}

fn entropy(b: &[u8]) -> f64 {
    let mut c = [0u64; 256];
    for &x in b { c[x as usize] += 1; }
    let n = b.len() as f64;
    -c.iter().filter(|&&v| v > 0).map(|&v| { let p = v as f64 / n; p * p.log2() }).sum::<f64>()
}

/// Parses "6000.3.12f1" into (major, minor, patch, kind, n).
fn parse_unity(u: &str) -> Option<(u32, u32, u32, char, u32)> {
    let mut it = u.splitn(3, '.');
    let maj: u32 = it.next()?.parse().ok()?;
    let min: u32 = it.next()?.parse().ok()?;
    let rest = it.next()?;
    let pd: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    let patch: u32 = pd.parse().ok()?;
    let mut r = rest[pd.len()..].chars();
    let kind = r.next()?;
    let n: u32 = r.collect::<String>().chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse().unwrap_or(0);
    Some((maj, min, patch, kind, n))
}

/// Metadata version for a Unity version (same ranges Il2CppDumper uses).
fn metadata_version(unity: Option<&str>, ntab: usize) -> i32 {
    let Some((maj, min, patch, kind, n)) = unity.and_then(parse_unity) else {
        return if ntab == 31 { 39 } else { 107 };
    };
    if maj < 6000 || min <= 2 { return 31; }
    match min {
        3 if patch == 0 && kind == 'a' => match n { 0 | 1 => 33, 2..=4 => 35, _ => 38 },
        3 | 4 => 39,
        5 => match kind {
            'a' => if n <= 4 { 104 } else { 105 },
            'b' => 105,
            _ => 107, // verified on 6000.5.2f1
        },
        6 => 108,
        _ => 111,
    }
}

fn find_unity_version(z: &mut zip::ZipArchive<std::fs::File>) -> Option<String> {
    let d = read_entry(z, GGM_PATH).ok()?;
    let head = &d[..d.len().min(4096)];
    let mut i = 0;
    while i + 6 < head.len() {
        if head[i].is_ascii_digit() {
            let mut j = i;
            while j < head.len() && (head[j].is_ascii_alphanumeric() || head[j] == b'.') { j += 1; }
            let t = std::str::from_utf8(&head[i..j]).ok()?;
            if t.matches('.').count() == 2 && t.len() >= 8 && t.chars().any(|c| "fabp".contains(c)) && t.chars().next()?.is_ascii_digit() && (t.starts_with("20") || t.starts_with("60")) {
                return Some(t.to_string());
            }
            i = j;
        } else { i += 1; }
    }
    None
}

// --------------------------------------------------------------- driver ----

fn read_entry(z: &mut zip::ZipArchive<std::fs::File>, name: &str) -> Result<Vec<u8>, String> {
    let mut f = z.by_name(name).map_err(|_| {
        if name == META_PATH {
            "This APK has no global-metadata.dat, so it probably isn't an IL2CPP game.".to_string()
        } else {
            format!("This APK has no {name} (only 64-bit arm APKs are supported).")
        }
    })?;
    let mut v = Vec::with_capacity(f.size() as usize);
    f.read_to_end(&mut v).map_err(|e| format!("Couldn't read {name}: {e}"))?;
    Ok(v)
}

/// Everything `decrypt` and the C# stage read from an APK.
fn wanted(n: &str) -> bool {
    n == META_PATH || n == GGM_PATH || (n.starts_with("lib/arm64-v8a/") && n.ends_with(".so")) || (n.starts_with("classes") && n.ends_with(".dex"))
}

/// Merges the split APKs of a bundle (.xapk, .apks, .apkm) into one APK in `dir`, keeping only the entries this tool reads.
pub fn unbundle(bundle: &Path, dir: &Path) -> Result<PathBuf, String> {
    let io = |e: std::io::Error| format!("Couldn't unpack the bundle: {e}");
    let zerr = |e: zip::result::ZipError| format!("Couldn't read the bundle: {e}");
    let file = std::fs::File::open(bundle).map_err(|e| format!("Couldn't open the file: {e}"))?;
    let mut outer = zip::ZipArchive::new(file).map_err(|_| "That file isn't a valid app bundle.".to_string())?;
    std::fs::create_dir_all(dir).map_err(io)?;
    let stem = bundle.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "apk".into());
    let out = dir.join(format!("{stem}.apk"));
    let mut w = zip::ZipWriter::new(std::fs::File::create(&out).map_err(io)?);
    let tmp = dir.join("inner.apk");
    let mut seen = std::collections::HashSet::new();
    for i in 0..outer.len() {
        let mut e = outer.by_index(i).map_err(zerr)?;
        if !e.name().to_ascii_lowercase().ends_with(".apk") { continue; }
        // shortcut: each split is copied to disk to open it; read stored ones in place if huge bundles get slow.
        std::io::copy(&mut e, &mut std::fs::File::create(&tmp).map_err(io)?).map_err(io)?;
        let Ok(mut inner) = zip::ZipArchive::new(std::fs::File::open(&tmp).map_err(io)?) else { continue };
        for j in 0..inner.len() {
            let f = inner.by_index_raw(j).map_err(zerr)?;
            let n = f.name().to_string();
            if wanted(&n) && seen.insert(n) {
                w.raw_copy_file(f).map_err(zerr)?;
            }
        }
    }
    w.finish().map_err(zerr)?;
    let _ = std::fs::remove_file(&tmp);
    Ok(out)
}

fn native_decrypt(zip: &mut zip::ZipArchive<std::fs::File>, enc: &[u8], unity_version: Option<String>, prog: Prog) -> Result<Vec<u8>, String> {
    prog(1, 0.16, "Extracting libil2cpp.so");
    let lib = read_entry(zip, LIB_PATH)?;
    let elf = Elf::parse(&lib)?;

    prog(2, 0.30, "Looking for the metadata loader");
    let starts = elf.func_starts()?;
    let mut counts: Vec<(u64, usize)> = Vec::new();
    for (pc, w) in elf.exec_words() {
        if is_xorshift13(w) {
            let f = func_range(&starts, pc).0;
            match counts.last_mut() {
                Some((lf, n)) if *lf == f => *n += 1,
                _ => counts.push((f, 1)),
            }
        }
    }
    let Some(&(loader_fn, nloops)) = counts.iter().max_by_key(|c| c.1) else {
        return Err("This library doesn't use the protection this tool knows.".into());
    };
    if nloops < 3 {
        return Err("This library doesn't use the protection this tool knows.".into());
    }
    let (_, fend) = func_range(&starts, loader_fn);
    let hits: Vec<u64> = (loader_fn..fend).step_by(4).filter(|&a| is_xorshift13(elf.word(a))).collect();

    prog(3, 0.42, "Reading the keys and layout from the loader");
    let ld = analyse_loader(&elf, &starts, &hits)?;
    prog(3, 0.55, "Reading the table layout");
    let plain = plain_tables(&elf, &starts, &ld)?;

    // ---- decrypt
    prog(4, 0.70, "Decrypting the header");
    if enc.len() < ld.header_len {
        return Err("global-metadata.dat is too small.".into());
    }
    let mut hdr = enc[..ld.header_len].to_vec();
    keystream_xor(&mut hdr, ld.header_seed, &ld.header_sbox);

    struct T { off: i64, size: usize, count: u32, key: Option<(u64, Vec<u8>)> }
    // Each 12-byte slot holds offset, size and count, but their positions within the slot
    // vary by build (seen: offset/size/count, count/offset/size, size/count/offset, ...).
    // The encrypted sections give both the offset and size field numbers, so learn the
    // slot-relative positions from them and apply the same layout to the plain tables,
    // which give only the offset field. Any build whose slots disagree is rejected.
    let bad = || "Unrecognised header layout.".to_string();
    let Some(s0) = ld.sections.first() else { return Err(bad()) };
    let (poff, psize) = (s0.off_field % 12, s0.size_field % 12);
    if poff == psize || poff % 4 != 0 || psize % 4 != 0 { return Err(bad()); }
    let slot = |off_field: u32| -> Result<(u32, i32, i32), String> {
        if off_field % 12 != poff { return Err(bad()); }
        let b = off_field - poff;
        let (size_field, count_field) = (b + psize, b + (12 - poff - psize));
        if b as usize + 12 > hdr.len() { return Err(bad()); }
        let g = |o: u32| i32::from_le_bytes(hdr[o as usize..o as usize + 4].try_into().unwrap());
        Ok((g(count_field) as u32, g(off_field), g(size_field)))
    };
    let mut tabs: Vec<T> = Vec::new();
    for s in &ld.sections {
        if s.off_field % 12 != poff || s.size_field % 12 != psize { return Err(bad()); }
        let (c, o, z) = slot(s.off_field)?;
        tabs.push(T { off: o as i64 + s.delta, size: z as usize, count: c, key: Some((s.seed, s.sbox.clone())) });
    }
    for &(f, d) in &plain {
        if ld.sections.iter().any(|s| s.off_field == f) { continue; }
        let (c, o, z) = slot(f)?;
        tabs.push(T { off: o as i64 + d, size: z as usize, count: c, key: None });
    }
    let version = metadata_version(unity_version.as_deref(), tabs.len());
    // Builds 104-107 have a typeInlineArrays table (after typeDefinitions). When it is empty
    // nothing reads it, so it can't be found in the loader and has to be added back.
    if (104..=107).contains(&version) && tabs.len() == 31 {
        let off = tabs.get(20).map(|t| t.off).unwrap_or(0);
        tabs.insert(20, T { off, size: 0, count: 0, key: None });
    }
    let ntab = tabs.len();
    if !(24..=45).contains(&ntab) {
        return Err(format!("Found {ntab} metadata tables, which isn't a layout this tool knows."));
    }
    tabs.sort_by_key(|t| (t.off, t.size));

    // ---- check the layout tiles the file
    prog(5, 0.80, "Checking the layout");
    let mut prev_end = tabs[0].off;
    for t in &tabs {
        if t.off < 0 || t.off as usize + t.size > enc.len() {
            return Err("A table points outside the file, so the layout wasn't recovered correctly.".into());
        }
        let gap = t.off - prev_end;
        if !(0..=7).contains(&gap) {
            return Err("The recovered tables don't line up, so the layout wasn't recovered correctly.".into());
        }
        prev_end = t.off + t.size as i64;
    }

    // ---- assemble the standard file
    // Versions before 38 store (offset, size) pairs; 38 and later (offset, size, count) triples.
    let classic = version < 38;
    let stride = if classic { 8 } else { 12 };
    let mut out = vec![0u8; 8 + stride * ntab];
    out[..4].copy_from_slice(&SANITY.to_le_bytes());
    out[4..8].copy_from_slice(&version.to_le_bytes());
    for (i, t) in tabs.iter().enumerate() {
        while out.len() % 4 != 0 { out.push(0); }
        let at = out.len();
        let mut data = enc[t.off as usize..t.off as usize + t.size].to_vec();
        if let Some((seed, sbox)) = &t.key {
            keystream_xor(&mut data, *seed, sbox);
            if data.len() > 4096 && entropy(&data[..4096]) > 7.6 {
                return Err("A table still looks random after decrypting, so a key was wrong.".into());
            }
        }
        out.extend_from_slice(&data);
        let p = 8 + stride * i;
        out[p..p + 4].copy_from_slice(&(at as u32).to_le_bytes());
        out[p + 4..p + 8].copy_from_slice(&(t.size as u32).to_le_bytes());
        if !classic {
            out[p + 8..p + 12].copy_from_slice(&t.count.to_le_bytes());
        }
        prog(4, 0.70 + 0.2 * (i + 1) as f32 / ntab as f32, "Decrypting the tables");
    }

    Ok(out)
}

pub fn decrypt(apk: &Path, out_root: &Path, prog: Prog) -> Result<PathBuf, String> {
    prog(0, 0.0, "Opening the APK");
    let file = std::fs::File::open(apk).map_err(|e| format!("Couldn't open the file: {e}"))?;
    let mut zip = zip::ZipArchive::new(file).map_err(|_| "That file isn't a valid APK.".to_string())?;
    prog(0, 0.08, "Reading the APK");

    prog(1, 0.10, "Extracting global-metadata.dat");
    let enc = read_entry(&mut zip, META_PATH)?;
    let stem = apk.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "apk".into());
    let out_dir = out_root.join(&stem);
    let out_file = out_dir.join("global-metadata.dat");

    // Already plain? Then there is nothing to decrypt.
    if enc.len() >= 8 && u32::from_le_bytes(enc[..4].try_into().unwrap()) == SANITY {
        prog(6, 0.95, "Metadata isn't encrypted; copying it");
        std::fs::create_dir_all(&out_dir).map_err(|e| format!("Couldn't create the folder: {e}"))?;
        std::fs::write(&out_file, &enc).map_err(|e| format!("Couldn't save the file: {e}"))?;
        prog(6, 1.0, "Finished");
        return Ok(out_file);
    }

    let unity_version = find_unity_version(&mut zip);
    // The native path indexes the library unchecked; an odd one should still get the generic attacks below.
    let native = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| native_decrypt(&mut zip, &enc, unity_version, prog)))
        .unwrap_or_else(|_| Err("libil2cpp.so looks damaged or uses a layout this tool doesn't understand.".into()));
    let (out, how) = match native {
        Ok(o) => (o, "the game's own loader".to_string()),
        Err(e) => {
            prog(2, 0.30, "Trying generic methods");
            let mut blobs: Vec<(String, Vec<u8>)> = Vec::new();
            let names: Vec<String> = zip.file_names().map(|s| s.to_string()).collect();
            for n in names {
                if (n.starts_with("lib/arm64-v8a/") && n.ends_with(".so")) || (n.starts_with("classes") && n.ends_with(".dex")) {
                    if let Ok(v) = read_entry(&mut zip, &n) { blobs.push((n, v)); }
                }
            }
            match fallback::attack(&enc, &blobs, &|f, t| prog(3, 0.40 + 0.3 * f, t)) {
                Some((o, how)) => (o, how),
                None => return Err(format!("{e} Generic XOR, AES and prefix attacks didn't work either.")),
            }
        }
    };
    let _ = how;
    prog(6, 0.95, "Saving the result");
    std::fs::create_dir_all(&out_dir).map_err(|e| format!("Couldn't create the folder: {e}"))?;
    std::fs::write(&out_file, &out).map_err(|e| format!("Couldn't save the file: {e}"))?;
    prog(6, 1.0, "Finished");
    Ok(out_file)
}
