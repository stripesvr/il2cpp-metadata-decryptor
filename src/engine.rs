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

// --------------------------------------------------------- GillaMetaWrap ----
//
// Gilla's newest builds (e.g. Gilla-495984-sealed) wrap global-metadata.dat in an
// outer "GMW1" container handled at runtime by lib/arm64-v8a/libgmw.so, which binds
// the key to the APK's signing certificate. Once peeled, the inner bytes are the same
// xorshift-protected metadata this tool already decrypts, so GMW1 is just an extra
// layer on top. The whole scheme is standard primitives (HMAC-SHA256 HKDF + chunked
// ChaCha20-Poly1305); it was recovered from libgmw.so and verified byte-exact.
//
//   cert_der  = first X.509 cert in the APK Signature Scheme v2 block (id 0x7109871a)
//   keyctx    = HKDF(salt = SHA256(cert_der), ikm = VM_SECRET, info "GillaMetaWrap cert-bind v1")
//   session   = HKDF(salt = header[0x1c..0x34], ikm = keyctx, info "GillaMetaWrap v1")
//   each 1 MiB chunk: ChaCha20-Poly1305, nonce 00000000|u32le(i)|00000000,
//                     aad = header[0..52] | u32le(i) | u32le(0); then a final auth-only tag.
//
// VM_SECRET is a constant baked into libgmw.so (produced by an obfuscated byte-code VM
// with no runtime input), recovered by emulating that code. Each libgmw.so build ships its
// own secret, so VM_SECRETS lists every one we've recovered and unwrap() tries them in turn;
// the right one is the only one whose first chunk authenticates. A new build just adds a new
// 32-byte entry (recover it by emulating the VM in that build's libgmw.so).
pub mod gmw {
    use hmac::{Hmac, Mac};
    use sha2::{Digest, Sha256};
    use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::{Aead, Payload}};
    use std::io::{Read, Seek, SeekFrom};

    pub const MAGIC: &[u8; 4] = b"GMW1";
    const VM_SECRETS: [[u8; 32]; 2] = [
        // Gilla-495984-sealed era (first sealed builds)
        [
            0x1d, 0xc6, 0x04, 0x87, 0xe6, 0xb6, 0x15, 0x57, 0x9b, 0xe9, 0x6b, 0x52, 0xea, 0x3c, 0xd9, 0xfa,
            0xc6, 0xa1, 0x65, 0xcf, 0x45, 0xd5, 0x18, 0xe9, 0xfb, 0xd4, 0x3e, 0x30, 0x91, 0xec, 0xf4, 0x45,
        ],
        // Gilla-515899-sealed era (libgmw.so changed the baked VM secret)
        [
            0xec, 0xfe, 0xfc, 0x35, 0xdf, 0x6d, 0xd3, 0x07, 0xfe, 0x34, 0x0f, 0x06, 0x3c, 0x7d, 0x6d, 0xb5,
            0x8a, 0x31, 0xd5, 0x02, 0x08, 0x3d, 0x4c, 0xd0, 0x39, 0x68, 0x9a, 0xba, 0xce, 0xa2, 0x64, 0x4f,
        ],
    ];
    const INFO_CERT: &[u8] = b"GillaMetaWrap cert-bind v1";
    const INFO_FILE: &[u8] = b"GillaMetaWrap v1";
    const V2_ID: u32 = 0x7109_871a;
    const V3_ID: u32 = 0xf053_68c0;
    const HEADER_LEN: usize = 52;

    /// What a GMW1 file needs to be rebuilt: its 52-byte header (which carries the
    /// per-file salt) and the ChaCha key derived for it.
    #[derive(Clone)]
    pub struct Gmw1 {
        pub header: Vec<u8>,
        pub session: [u8; 32],
    }

    fn hmac(key: &[u8], msg: &[u8]) -> [u8; 32] {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac key");
        m.update(msg);
        m.finalize().into_bytes().into()
    }

    /// HKDF-SHA256 for a single 32-byte output block (L = 32).
    fn hkdf(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; 32] {
        let prk = hmac(salt, ikm);
        let mut msg = info.to_vec();
        msg.push(1);
        hmac(&prk, &msg)
    }

    fn le_u32(b: &[u8], o: usize) -> Option<u32> {
        Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
    }
    fn le_u64(b: &[u8], o: usize) -> Option<u64> {
        Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
    }

    pub fn is_wrapped(enc: &[u8]) -> bool {
        enc.len() >= HEADER_LEN && &enc[..4] == MAGIC
    }

    /// The first signing certificate (DER) from the APK's v2 (or v3) signing block.
    pub fn signing_cert<R: Read + Seek>(r: &mut R) -> Result<Vec<u8>, String> {
        let err = |_| "Couldn't read the APK's signing block.".to_string();
        let size = r.seek(SeekFrom::End(0)).map_err(err)?;
        let tail = size.min(65557);
        r.seek(SeekFrom::Start(size - tail)).map_err(err)?;
        let mut buf = vec![0u8; tail as usize];
        r.read_exact(&mut buf).map_err(err)?;
        let eocd = buf
            .windows(4)
            .rposition(|w| w == b"PK\x05\x06")
            .ok_or("No end-of-central-directory record in the APK.")?;
        let cd_off = le_u32(&buf, eocd + 16).ok_or("Truncated EOCD record.")? as u64;
        if cd_off < 24 {
            return Err("This APK has no signing block (unsigned?).".into());
        }
        r.seek(SeekFrom::Start(cd_off - 24)).map_err(err)?;
        let mut foot = [0u8; 24];
        r.read_exact(&mut foot).map_err(err)?;
        if &foot[8..24] != b"APK Sig Block 42" {
            return Err("This APK isn't signed with an APK Signature Scheme v2/v3 block.".into());
        }
        let blocksize = le_u64(&foot, 0).unwrap() as usize;
        if blocksize < 24 || (cd_off as usize) < 8 + blocksize {
            return Err("The APK signing block is malformed.".into());
        }
        let blk_start = cd_off as usize - 8 - blocksize;
        r.seek(SeekFrom::Start((blk_start + 8) as u64)).map_err(err)?;
        let mut pairs = vec![0u8; blocksize - 8 - 8 - 16];
        r.read_exact(&mut pairs).map_err(err)?;
        // id-value pairs: u64 len, u32 id, value[len-4]
        let mut p = 0usize;
        let mut block: Option<&[u8]> = None;
        while p + 12 <= pairs.len() {
            let ln = le_u64(&pairs, p).unwrap() as usize;
            if ln < 4 || p + 8 + ln > pairs.len() {
                break;
            }
            let id = le_u32(&pairs, p + 8).unwrap();
            if id == V2_ID {
                block = Some(&pairs[p + 12..p + 8 + ln]);
                break;
            }
            if id == V3_ID && block.is_none() {
                block = Some(&pairs[p + 12..p + 8 + ln]);
            }
            p += 8 + ln;
        }
        let blk = block.ok_or("The APK has no v2/v3 signature block.")?;
        // signers(seq u32) -> signer(u32) -> signed-data(u32) -> digests(seq u32, skip)
        //   -> certificates(seq u32) -> first cert(u32)
        let u = |b: &[u8], o: usize| le_u32(b, o).ok_or_else(|| "Malformed signing block.".to_string());
        let mut o = 0usize;
        o += 4; // signers sequence length
        o += 4; // signer length
        let sd_len = u(blk, o)? as usize;
        o += 4;
        let sd = blk.get(o..o + sd_len).ok_or("Malformed signed-data block.")?;
        let mut oo = 0usize;
        let dig_len = u(sd, oo)? as usize;
        oo += 4 + dig_len; // skip digests
        let _certs_len = u(sd, oo)?;
        oo += 4;
        let cert_len = u(sd, oo)? as usize;
        oo += 4;
        sd.get(oo..oo + cert_len)
            .map(|c| c.to_vec())
            .ok_or_else(|| "Couldn't read the signing certificate.".to_string())
    }

    fn chunk_size(header: &[u8]) -> usize {
        le_u32(header, 8).unwrap_or(0) as usize
    }

    /// Peel the GMW1 container, returning the inner (still xorshift-protected) metadata
    /// and the info needed to wrap it back up.
    pub fn unwrap(enc: &[u8], cert: &[u8]) -> Result<(Vec<u8>, Gmw1), String> {
        if !is_wrapped(enc) {
            return Err("Not a GMW1 file.".into());
        }
        if le_u32(enc, 4).map(|v| v & 0xffff) != Some(1) {
            return Err("Unsupported GMW1 version.".into());
        }
        let csz = chunk_size(enc);
        let ptsize = le_u64(enc, 12).ok_or("Truncated GMW1 header.")? as usize;
        let nchunks = le_u32(enc, 20).ok_or("Truncated GMW1 header.")? as usize;
        if csz == 0 {
            return Err("GMW1 header has a zero chunk size.".into());
        }
        let header = enc[..HEADER_LEN].to_vec();
        let salt = &header[0x1c..0x34];
        let cert_hash = {
            let mut h = Sha256::new();
            h.update(cert);
            h.finalize()
        };
        // Each libgmw.so build bakes its own VM secret. Try every one we've recovered;
        // the correct build's secret is the only one whose chunks authenticate.
        let mut last_err = String::new();
        for secret in &VM_SECRETS {
            let keyctx = hkdf(&cert_hash, secret, INFO_CERT);
            let session = hkdf(salt, &keyctx, INFO_FILE);
            let g = Gmw1 { header: header.clone(), session };
            match decrypt_chunks(enc, &g, csz, ptsize, nchunks) {
                Ok(out) => return Ok((out, g)),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    /// Decrypt and authenticate every chunk of a GMW1 file with an already-derived key.
    fn decrypt_chunks(enc: &[u8], g: &Gmw1, csz: usize, ptsize: usize, nchunks: usize) -> Result<Vec<u8>, String> {
        let cipher = ChaCha20Poly1305::new_from_slice(&g.session).map_err(|_| "bad key".to_string())?;
        // The AAD is the file's own 52-byte header (which carries ptsize and the chunk count).
        // Use the header on `enc`, not the one stored in `g`: after a re-wrap that changed the
        // inner size those differ, and the chunks were sealed against the file's header.
        let file_header = enc.get(..HEADER_LEN).ok_or("Truncated GMW1 header.")?;
        let mut out = Vec::with_capacity(ptsize);
        let mut off = HEADER_LEN;
        let mut done = 0usize;
        for i in 0..nchunks {
            let ln = csz.min(ptsize - done);
            let end = off + ln + 16;
            let ct = enc.get(off..end).ok_or("GMW1 file is truncated.")?;
            let mut nonce = [0u8; 12];
            nonce[4..8].copy_from_slice(&(i as u32).to_le_bytes());
            let mut aad = file_header.to_vec();
            aad.extend_from_slice(&(i as u32).to_le_bytes());
            aad.extend_from_slice(&0u32.to_le_bytes());
            let pt = cipher
                .decrypt(nonce.as_ref().into(), Payload { msg: ct, aad: &aad })
                .map_err(|_| format!("GMW1 chunk {i} failed to authenticate (wrong signing key, or this build changed the wrap key).") )?;
            out.extend_from_slice(&pt);
            off = end;
            done += ln;
        }
        Ok(out)
    }

    /// Decrypt a GMW1 file with a known key (for verifying a just-built wrap). Reads the
    /// size and chunk count from the file's own header.
    pub fn unwrap_with(enc: &[u8], g: &Gmw1) -> Result<Vec<u8>, String> {
        if !is_wrapped(enc) {
            return Err("Not a GMW1 file.".into());
        }
        let csz = chunk_size(enc);
        let ptsize = le_u64(enc, 12).ok_or("Truncated GMW1 header.")? as usize;
        let nchunks = le_u32(enc, 20).ok_or("Truncated GMW1 header.")? as usize;
        if csz == 0 {
            return Err("GMW1 header has a zero chunk size.".into());
        }
        decrypt_chunks(enc, g, csz, ptsize, nchunks)
    }

    /// Rebuild a GMW1 file around (possibly edited) inner metadata, reusing the original
    /// header's salt so the derived key stays valid. Tags and the size/chunk-count fields
    /// are recomputed for the new length.
    pub fn wrap(inner: &[u8], g: &Gmw1) -> Result<Vec<u8>, String> {
        let csz = chunk_size(&g.header);
        if csz == 0 {
            return Err("GMW1 header has a zero chunk size.".into());
        }
        let nchunks = inner.len().div_ceil(csz);
        let mut header = g.header.clone();
        header[12..20].copy_from_slice(&(inner.len() as u64).to_le_bytes());
        header[20..24].copy_from_slice(&(nchunks as u32).to_le_bytes());
        let cipher = ChaCha20Poly1305::new_from_slice(&g.session).map_err(|_| "bad key".to_string())?;
        let mut out = header.clone();
        let mut done = 0usize;
        for i in 0..nchunks {
            let ln = csz.min(inner.len() - done);
            let mut nonce = [0u8; 12];
            nonce[4..8].copy_from_slice(&(i as u32).to_le_bytes());
            let mut aad = header.clone();
            aad.extend_from_slice(&(i as u32).to_le_bytes());
            aad.extend_from_slice(&0u32.to_le_bytes());
            let ct = cipher
                .encrypt(nonce.as_ref().into(), Payload { msg: &inner[done..done + ln], aad: &aad })
                .map_err(|_| "GMW1 re-encrypt failed.".to_string())?;
            out.extend_from_slice(&ct);
            done += ln;
        }
        // final auth-only tag over the header, nonce carrying the chunk count
        let mut nonce = [0u8; 12];
        nonce[4..8].copy_from_slice(&(nchunks as u32).to_le_bytes());
        let tag = cipher
            .encrypt(nonce.as_ref().into(), Payload { msg: &[], aad: &header })
            .map_err(|_| "GMW1 re-encrypt failed.".to_string())?;
        out.extend_from_slice(&tag);
        Ok(out)
    }
}

// ------------------------------------------------- Baboon XXTEA container ----
//
// Some Unity 2022.3 builds (e.g. the "Baboon" Meta/Oculus title, metadata v31)
// wrap global-metadata.dat in a custom container peeled by libil2cpp.so itself,
// with no outer magic (the file just starts with high-entropy bytes):
//   * a small blob at the front is XXTEA-encrypted (Wheeler's length-trailer
//     convention, DELTA 0x9e3779b9, 128-bit key) and decrypts to a 684-byte
//     "descriptor" holding every metadata section's offset and size;
//   * a section lives at file[desc[field] + 0x1e4]; together they tile the file.
//     All are stored plain except the string-literal data (^= 0x0d - i) and the
//     identifier string table (^= i + 0x5f), with i relative to the section.
// The scheme and all constants were recovered from libil2cpp.so and verified by
// dumping the known build from the rebuilt standard file. Re-encryption isn't
// supported yet, so the result is reported read-only (Scheme::Custom).
pub mod baboon {
    use super::SANITY;

    // XXTEA key: the ASCII string the loader derives from obfuscated .rodata.
    const KEY_BYTES: &[u8; 16] = b"b5e412443b9a4032";
    const DELTA: u32 = 0x9e37_79b9;
    // Where each referenced section sits: file[desc[field] + BIAS].
    const BIAS: i64 = 0x1e4;
    // (offset field, size field) in the descriptor for each section of this build, in
    // standard v31 header order. The two Windows Runtime tables (28 and 29) are empty.
    const FIELDS: [(usize, usize); 29] = [
        (0x58, 0x270), (0x1f0, 0x190), (0x90, 0x1d8), (0x158, 0x140), (0x164, 0x24),
        (0x240, 0x21c), (0x200, 0x40), (0x118, 0x268), (0xdc, 0x290), (0xb4, 0x1b0),
        (0x1e8, 0xf4), (0x20c, 0x15c), (0x238, 0x150), (0x1c8, 0x16c), (0x134, 0x10c),
        (0x80, 0x180), (0x1bc, 0x0), (0x84, 0xa8), (0x1a4, 0x27c), (0x98, 0x10),
        (0x228, 0x2c), (0x124, 0x100), (0x254, 0x5c), (0x284, 0xa0), (0x74, 0x68),
        (0x1c, 0x29c), (0x184, 0x104), (0x25c, 0xc0), (0x1dc, 0x230),
    ];
    const VERSION: i32 = 31;
    const PAIRS: usize = 31;

    fn u32le(b: &[u8], o: usize) -> Option<u32> {
        Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
    }
    fn i32le(b: &[u8], o: usize) -> Option<i32> {
        Some(i32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
    }

    fn key() -> [u32; 4] {
        let mut k = [0u32; 4];
        for i in 0..4 {
            k[i] = u32::from_le_bytes(KEY_BYTES[i * 4..i * 4 + 4].try_into().unwrap());
        }
        k
    }

    /// Standard XXTEA decrypt of `v` (n 32-bit words) with a 128-bit key.
    fn xxtea_decrypt(v: &mut [u32], key: &[u32; 4]) {
        let n = v.len();
        if n < 2 {
            return;
        }
        let mut rounds = 6 + 52 / n as u32;
        let mut sum = rounds.wrapping_mul(DELTA);
        let mut y = v[0];
        let mx = |sum: u32, y: u32, z: u32, p: usize, e: u32, key: &[u32; 4]| {
            (((z >> 5) ^ (y << 2)).wrapping_add((y >> 3) ^ (z << 4)))
                ^ ((sum ^ y).wrapping_add(key[((p as u32 & 3) ^ e) as usize] ^ z))
        };
        while rounds > 0 {
            let e = (sum >> 2) & 3;
            let mut p = n - 1;
            while p > 0 {
                let z = v[p - 1];
                v[p] = v[p].wrapping_sub(mx(sum, y, z, p, e, key));
                y = v[p];
                p -= 1;
            }
            let z = v[n - 1];
            v[0] = v[0].wrapping_sub(mx(sum, y, z, 0, e, key));
            y = v[0];
            sum = sum.wrapping_sub(DELTA);
            rounds -= 1;
        }
    }

    /// Decrypt the front XXTEA blob to the descriptor, or None if `enc` doesn't fit.
    fn descriptor(enc: &[u8]) -> Option<Vec<u8>> {
        let fw = u32le(enc, 0)?;
        let idxoff = 0xfffd_0e51u32.wrapping_sub(fw) as usize;
        if idxoff < 4 || idxoff > enc.len() {
            return None;
        }
        let x22 = u32le(enc, idxoff - 4)?.wrapping_add(0x6_21cf) as usize;
        if x22 < 8 || x22 > 0x10_0000 || 4 + x22 > enc.len() {
            return None;
        }
        let blob = &enc[4..4 + x22];
        let n = x22.div_ceil(4);
        let mut v = vec![0u32; n];
        for (i, w) in v.iter_mut().enumerate() {
            let s = i * 4;
            let take = (x22 - s).min(4);
            let mut word = [0u8; 4];
            word[..take].copy_from_slice(&blob[s..s + take]);
            *w = u32::from_le_bytes(word);
        }
        xxtea_decrypt(&mut v, &key());
        let tl = *v.last()? as usize; // length trailer (Wheeler convention)
        if tl < 0x1f4 || tl > n * 4 {
            return None;
        }
        let mut p = Vec::with_capacity(tl);
        for w in &v {
            p.extend_from_slice(&w.to_le_bytes());
        }
        p.truncate(tl);
        // The loader swaps the first and last byte, then patches two header bytes.
        p.swap(0, tl - 1);
        p[5] ^= 0x59;
        p[9] ^= 0x27;
        Some(p)
    }

    /// Try to peel a Baboon container to a standard v31 file. Returns None if `enc`
    /// isn't this scheme (so callers can fall through).
    pub fn try_decrypt(enc: &[u8]) -> Option<Vec<u8>> {
        let p = descriptor(enc)?;
        let mut sections: Vec<&[u8]> = Vec::with_capacity(FIELDS.len());
        let mut next = None;
        for &(off_field, size_field) in &FIELDS {
            let start = usize::try_from(i32le(&p, off_field)? as i64 + BIAS).ok()?;
            let size = usize::try_from(i32le(&p, size_field)?).ok()?;
            let end = start.checked_add(size)?;
            // Sections follow each other with no gap: a strong check that the layout fits.
            if next.is_some_and(|n| n != start) {
                return None;
            }
            next = Some(end);
            sections.push(enc.get(start..end)?);
        }
        // The literal index: {u32 length, u32 dataIndex}, dataIndex the running sum.
        let mut cum: u64 = 0;
        if sections[0].len() % 8 != 0 {
            return None;
        }
        for e in sections[0].chunks_exact(8) {
            let len = u32::from_le_bytes(e[0..4].try_into().ok()?) as u64;
            if u32::from_le_bytes(e[4..8].try_into().ok()?) as u64 != cum {
                return None;
            }
            cum += len;
        }
        if cum > sections[1].len() as u64 {
            return None;
        }
        let head = 8 + 8 * PAIRS;
        let mut out = vec![0u8; head];
        out[..4].copy_from_slice(&SANITY.to_le_bytes());
        out[4..8].copy_from_slice(&VERSION.to_le_bytes());
        let mut rest = sections.iter().enumerate();
        for i in 0..PAIRS {
            let (index, body): (usize, &[u8]) = if i == 28 || i == 29 {
                (i, &[])
            } else {
                let (j, b) = rest.next()?;
                (j, b)
            };
            while out.len() % 4 != 0 {
                out.push(0);
            }
            let at = out.len();
            out.extend_from_slice(body);
            // Position-dependent XOR on the two string blocks.
            for (k, b) in out[at..].iter_mut().enumerate() {
                match (body.is_empty(), index) {
                    (false, 1) => *b ^= 0x0du8.wrapping_sub(k as u8),
                    (false, 2) => *b ^= 0x5fu8.wrapping_add(k as u8),
                    _ => break,
                }
            }
            let hp = 8 + 8 * i;
            out[hp..hp + 4].copy_from_slice(&(at as u32).to_le_bytes());
            out[hp + 4..hp + 8].copy_from_slice(&(body.len() as u32).to_le_bytes());
        }
        Some(out)
    }
}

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

fn find_unity_version<R: std::io::Read + std::io::Seek>(z: &mut zip::ZipArchive<R>) -> Option<String> {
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

fn read_entry<R: std::io::Read + std::io::Seek>(z: &mut zip::ZipArchive<R>, name: &str) -> Result<Vec<u8>, String> {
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

fn native_decrypt<R: std::io::Read + std::io::Seek>(zip: &mut zip::ZipArchive<R>, enc: &[u8], unity_version: Option<String>, prog: Prog) -> Result<Vec<u8>, String> {
    native_decrypt_map(zip, enc, unity_version, prog).map(|(o, _)| o)
}

/// One table of the protected file, in standard order.
#[derive(Clone)]
pub struct EncTable {
    /// offset of the table in the protected file
    pub off: usize,
    pub size: usize,
    pub count: u32,
    /// (seed, S-box) when the table is encrypted
    pub key: Option<(u64, Vec<u8>)>,
    /// byte offset of its 12-byte header slot and the offset bias; None for the
    /// empty typeInlineArrays table the engine adds back
    pub slot: Option<(usize, i64)>,
}

/// Everything needed to turn an edited standard file back into the protected one.
#[derive(Clone)]
pub struct NativeMap {
    pub version: i32,
    pub header_seed: u64,
    pub header_sbox: Vec<u8>,
    pub header_len: usize,
    /// byte positions of (count, offset, size) inside each 12-byte header slot
    pub pos: (usize, usize, usize),
    pub tables: Vec<EncTable>,
}

fn native_decrypt_map<R: std::io::Read + std::io::Seek>(zip: &mut zip::ZipArchive<R>, enc: &[u8], unity_version: Option<String>, prog: Prog) -> Result<(Vec<u8>, NativeMap), String> {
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

    struct T { off: i64, size: usize, count: u32, key: Option<(u64, Vec<u8>)>, slot: Option<(usize, i64)> }
    // Slots are 12 bytes holding count, offset and size; the order differs per build
    // ((count, offset, size), (count, size, offset), (size, count, offset), ...), so it is
    // read from the loader: where it loads the offset and the size of each encrypted table.
    let Some(first) = ld.sections.first() else { return Err("Unrecognised header layout (no encrypted tables).".into()) };
    let (po, ps) = ((first.off_field % 12) as usize, (first.size_field % 12) as usize);
    if po % 4 != 0 || ps % 4 != 0 || po == ps || first.off_field / 12 != first.size_field / 12 {
        return Err("Unrecognised header layout.".into());
    }
    let pos = (12 - po - ps, po, ps);
    let slot_base = |off_field: u32| (off_field / 12 * 12) as usize;
    let slot = |off_field: u32| -> Result<(u32, i32, i32), String> {
        let b = slot_base(off_field);
        if off_field as usize % 12 != po || b + 12 > hdr.len() {
            return Err("Unrecognised header layout.".into());
        }
        let g = |o: usize| i32::from_le_bytes(hdr[o..o + 4].try_into().unwrap());
        Ok((g(b + pos.0) as u32, g(b + pos.1), g(b + pos.2)))
    };
    let mut tabs: Vec<T> = Vec::new();
    for s in &ld.sections {
        if s.off_field / 12 != s.size_field / 12 || (s.size_field % 12) as usize != ps { return Err("Unrecognised header layout.".into()); }
        let (c, o, z) = slot(s.off_field)?;
        tabs.push(T { off: o as i64 + s.delta, size: z as usize, count: c, key: Some((s.seed, s.sbox.clone())), slot: Some((slot_base(s.off_field), s.delta)) });
    }
    for &(f, d) in &plain {
        if ld.sections.iter().any(|s| s.off_field == f) { continue; }
        let (c, o, z) = slot(f)?;
        tabs.push(T { off: o as i64 + d, size: z as usize, count: c, key: None, slot: Some((slot_base(f), d)) });
    }
    let version = metadata_version(unity_version.as_deref(), tabs.len());
    // Builds 104-107 have a typeInlineArrays table (after typeDefinitions). When it is empty
    // nothing reads it, so it can't be found in the loader and has to be added back.
    if (104..=107).contains(&version) && tabs.len() == 31 {
        let off = tabs.get(20).map(|t| t.off).unwrap_or(0);
        tabs.insert(20, T { off, size: 0, count: 0, key: None, slot: None });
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

    let map = NativeMap {
        version,
        header_seed: ld.header_seed,
        header_sbox: ld.header_sbox.clone(),
        header_len: ld.header_len,
        pos,
        tables: tabs.into_iter().map(|t| EncTable { off: t.off as usize, size: t.size, count: t.count, key: t.key, slot: t.slot }).collect(),
    };
    Ok((out, map))
}

// ---------------------------------------------------------- re-encrypt ----

/// How the metadata in an APK is stored.
#[derive(Clone)]
pub enum Scheme {
    /// already a standard file
    Plain,
    /// the xorshift loader this tool reads out of libil2cpp.so
    Native(NativeMap),
    /// recovered by a generic attack; can't be written back
    Fallback(String),
    /// decrypted by a recognised custom scheme (e.g. Baboon); re-encryption not yet supported
    Custom(String),
}

pub struct Analysis {
    /// the inner metadata as stored (after any GMW1 unwrap): what `reencrypt` works against
    pub encrypted: Vec<u8>,
    pub standard: Vec<u8>,
    pub scheme: Scheme,
    pub unity: Option<String>,
    /// present when the APK wrapped the metadata in a GMW1 container; the rebuilt inner
    /// bytes must be re-wrapped with `engine::gmw::wrap` before they go back in the APK
    pub gmw: Option<gmw::Gmw1>,
}

/// Decrypts the metadata of an APK held in memory and remembers how, so it can be re-encrypted.
pub fn analyze<R: std::io::Read + std::io::Seek>(reader: R, prog: Prog) -> Result<Analysis, String> {
    prog(0, 0.0, "Opening the APK");
    let mut zip = zip::ZipArchive::new(reader).map_err(|_| "That file isn't a valid APK.".to_string())?;
    prog(1, 0.10, "Extracting global-metadata.dat");
    let enc = read_entry(&mut zip, META_PATH)?;
    let unity = find_unity_version(&mut zip);
    if enc.len() >= 8 && u32::from_le_bytes(enc[..4].try_into().unwrap()) == SANITY {
        prog(6, 1.0, "Metadata isn't encrypted");
        return Ok(Analysis { standard: enc.clone(), encrypted: enc, scheme: Scheme::Plain, unity, gmw: None });
    }
    // GillaMetaWrap ("GMW1"): an outer container keyed to the APK's signing certificate.
    // Peel it to the inner metadata (which is the ordinary xorshift-protected file), remember
    // the wrapping so the result can be re-wrapped, and carry on as usual.
    if gmw::is_wrapped(&enc) {
        prog(1, 0.12, "Unwrapping GillaMetaWrap (GMW1)");
        let mut reader = zip.into_inner();
        let cert = gmw::signing_cert(&mut reader)?;
        let (inner, g) = gmw::unwrap(&enc, &cert)?;
        let mut zip = zip::ZipArchive::new(reader).map_err(|_| "That file isn't a valid APK.".to_string())?;
        if inner.len() >= 8 && u32::from_le_bytes(inner[..4].try_into().unwrap()) == SANITY {
            prog(6, 1.0, "Finished");
            return Ok(Analysis { standard: inner.clone(), encrypted: inner, scheme: Scheme::Plain, unity, gmw: Some(g) });
        }
        return match native_decrypt_map(&mut zip, &inner, unity.clone(), prog) {
            Ok((out, map)) => {
                prog(6, 1.0, "Finished");
                Ok(Analysis { encrypted: inner, standard: out, scheme: Scheme::Native(map), unity, gmw: Some(g) })
            }
            Err(e) => Err(format!("Unwrapped the GMW1 container, but the inner metadata uses a protection this tool doesn't know: {e}")),
        };
    }
    // Baboon-style XXTEA container (no outer magic; peeled inside libil2cpp.so). Rebuild the
    // standard file. This only needs the metadata bytes, so it runs before the (slow) library scans below.
    if let Some(std) = baboon::try_decrypt(&enc) {
        prog(6, 1.0, "Finished");
        return Ok(Analysis {
            encrypted: enc.clone(),
            standard: std,
            scheme: Scheme::Custom("a Baboon-style XXTEA container (the whole metadata; re-encryption isn't supported yet)".into()),
            unity,
            gmw: None,
        });
    }
    // Any other custom runtime wrapper (its own ASCII tag at the start) is unwrapped in memory,
    // not from the file, so neither the native loader nor the generic attacks can touch it. Stop
    // here rather than reading the whole libil2cpp.so and grinding through every library.
    if let Some(tag) = wrapper_tag(&enc) {
        return Err(format!("This APK uses a custom metadata wrapper ({tag}) that this tool doesn't know; it's unwrapped at runtime, so it can't be decrypted from the file alone."));
    }
    match native_decrypt_map(&mut zip, &enc, unity.clone(), prog) {
        Ok((out, map)) => {
            prog(6, 1.0, "Finished");
            Ok(Analysis { encrypted: enc, standard: out, scheme: Scheme::Native(map), unity, gmw: None })
        }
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
                Some((o, how)) => {
                    prog(6, 1.0, "Finished");
                    Ok(Analysis { encrypted: enc, standard: o, scheme: Scheme::Fallback(how), unity, gmw: None })
                }
                None => Err(format!("{e} Generic XOR, AES and prefix attacks didn't work either.")),
            }
        }
    }
}

/// If the metadata begins with a short printable-ASCII tag (a custom wrapper's magic,
/// e.g. "GMW1") rather than raw-looking ciphertext, return that tag. Real encrypted
/// metadata starts with high-entropy bytes, not letters and digits.
fn wrapper_tag(enc: &[u8]) -> Option<String> {
    let head = enc.get(..4)?;
    let printable = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    if head.iter().all(|&b| printable(b)) && head.iter().any(|b| b.is_ascii_alphabetic()) {
        Some(head.iter().map(|&b| b as char).collect())
    } else {
        None
    }
}

/// Standard header: (offset, size) of table `i`.
pub fn std_table(std: &[u8], i: usize) -> Option<(usize, usize)> {
    let version = i32::from_le_bytes(std.get(4..8)?.try_into().ok()?);
    let stride = if version < 38 { 8 } else { 12 };
    let p = 8 + stride * i;
    let o = u32::from_le_bytes(std.get(p..p + 4)?.try_into().ok()?) as usize;
    let s = u32::from_le_bytes(std.get(p + 4..p + 8)?.try_into().ok()?) as usize;
    if o + s > std.len() { return None; }
    Some((o, s))
}

/// Turns an edited standard file back into the game's protected format.
/// The inverse of `native_decrypt`: every table is re-XORed with its own keystream,
/// tables that grew or shrank move the ones after them, and the header slots get
/// the new offsets (minus their bias) and sizes before the header is re-encrypted.
/// Decoy slots, gaps and anything outside the tables are kept byte for byte, so an
/// unedited file comes back identical to the original.
pub fn reencrypt(orig: &[u8], map: &NativeMap, standard: &[u8]) -> Result<Vec<u8>, String> {
    let n = map.tables.len();
    if orig.len() < map.header_len { return Err("The original file is too small.".into()); }
    let first = map.tables.iter().map(|t| t.off).min().unwrap_or(map.header_len);
    let mut out = orig[..first].to_vec();
    let mut hdr = orig[..map.header_len].to_vec();
    keystream_xor(&mut hdr, map.header_seed, &map.header_sbox);
    let mut prev_end = first;
    let mut placed: Vec<(usize, usize)> = Vec::with_capacity(n);
    for (i, t) in map.tables.iter().enumerate() {
        let (so, ss) = std_table(standard, i).ok_or("The edited metadata's header is broken.")?;
        if t.slot.is_none() && ss != 0 { return Err("An added table can't be written back.".into()); }
        // keep the original gap, then keep the table on the same 4-byte alignment as before
        if t.off >= prev_end {
            out.extend_from_slice(&orig[prev_end..t.off]);
        }
        while out.len() % 4 != t.off % 4 { out.push(0); }
        let at = out.len();
        let mut data = standard[so..so + ss].to_vec();
        if let Some((seed, sbox)) = &t.key { keystream_xor(&mut data, *seed, sbox); }
        out.extend_from_slice(&data);
        placed.push((at, ss));
        prev_end = prev_end.max(t.off + t.size);
    }
    if prev_end < orig.len() { out.extend_from_slice(&orig[prev_end..]); }
    for (t, &(at, ss)) in map.tables.iter().zip(&placed) {
        let Some((base, delta)) = t.slot else { continue };
        let field = (at as i64 - delta) as i32;
        let (op, sp) = (base + map.pos.1, base + map.pos.2);
        hdr[op..op + 4].copy_from_slice(&field.to_le_bytes());
        hdr[sp..sp + 4].copy_from_slice(&(ss as i32).to_le_bytes());
        let _ = t.count; // counts don't change: string edits never add or remove entries
    }
    keystream_xor(&mut hdr, map.header_seed, &map.header_sbox);
    out[..map.header_len].copy_from_slice(&hdr);
    Ok(out)
}

/// Re-runs the decryption on a re-encrypted file with the same keys and layout
/// rules, without the APK: used to check a re-encrypted file before handing it out.
pub fn redecrypt(enc: &[u8], map: &NativeMap) -> Result<Vec<u8>, String> {
    if enc.len() < map.header_len { return Err("File too small.".into()); }
    let mut hdr = enc[..map.header_len].to_vec();
    keystream_xor(&mut hdr, map.header_seed, &map.header_sbox);
    let g = |o: usize| i32::from_le_bytes(hdr[o..o + 4].try_into().unwrap());
    let classic = map.version < 38;
    let stride = if classic { 8 } else { 12 };
    let ntab = map.tables.len();
    let mut rows: Vec<(i64, usize, u32, &EncTable)> = Vec::new();
    let mut synth_off = 0i64;
    for t in &map.tables {
        match t.slot {
            Some((base, delta)) => {
                let (o, s) = (g(base + map.pos.1), g(base + map.pos.2));
                rows.push((o as i64 + delta, s as usize, g(base + map.pos.0) as u32, t));
                synth_off = o as i64 + delta;
            }
            None => rows.push((synth_off, 0, 0, t)),
        }
    }
    let mut out = vec![0u8; 8 + stride * ntab];
    out[..4].copy_from_slice(&SANITY.to_le_bytes());
    out[4..8].copy_from_slice(&map.version.to_le_bytes());
    for (i, &(off, size, count, t)) in rows.iter().enumerate() {
        while out.len() % 4 != 0 { out.push(0); }
        let at = out.len();
        if off < 0 || off as usize + size > enc.len() { return Err("A table points outside the file.".into()); }
        let mut data = enc[off as usize..off as usize + size].to_vec();
        if let Some((seed, sbox)) = &t.key { keystream_xor(&mut data, *seed, sbox); }
        out.extend_from_slice(&data);
        let p = 8 + stride * i;
        out[p..p + 4].copy_from_slice(&(at as u32).to_le_bytes());
        out[p + 4..p + 8].copy_from_slice(&(size as u32).to_le_bytes());
        if !classic { out[p + 8..p + 12].copy_from_slice(&count.to_le_bytes()); }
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

    // Baboon-style XXTEA container: peel to a standard file.
    if let Some(std) = baboon::try_decrypt(&enc) {
        prog(6, 0.95, "Saving to the Desktop");
        std::fs::create_dir_all(&out_dir).map_err(|e| format!("Couldn't create the folder: {e}"))?;
        std::fs::write(&out_file, &std).map_err(|e| format!("Couldn't save the file: {e}"))?;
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
