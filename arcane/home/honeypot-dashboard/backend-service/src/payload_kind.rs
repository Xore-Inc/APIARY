//! Content-based payload classification, ported from dashboard/payload_kind.go.
//! Deliberately content-based, not filename-based: captured artifacts are
//! stored under their SHA-256. `code` values are shared with sandbox
//! submission's target routing (determine_sandbox_target in
//! sandbox_submit.rs) and the Payload Workbench orchestrator.
//!
//! The PE/ELF checks hand-roll the two narrow header fields this needs
//! (COFF Characteristics for the DLL bit; ELF e_type + PT_INTERP presence)
//! instead of pulling in a full binary-parsing crate — this crate has none
//! today and the fields in question are a handful of fixed offsets.

use serde::Serialize;

#[derive(Serialize, Clone, Debug)]
pub struct PayloadClassification {
    pub code: String,
    pub label: String,
    pub platform: String,
    pub category: String,
    pub analysis_path: String,
    pub dynamic: bool,
    /// #4043: an ELF cut short of its own segments or section table. Never dynamic.
    pub truncated: bool,
}

/// #4522: what the Windows sandbox guest can run. Besides Windows-native
/// programs and scripts, the guest opens documents by shell association:
/// Office Open XML and legacy OLE files in Office, PDFs in Acrobat Reader
/// (the runner names the sample with the extension the type needs). These
/// stay non-dynamic or cross-platform for the other routes; only the Windows
/// sandbox takes them. CAPE's guest has no Office, so its route keeps the
/// narrower rule.
pub fn opens_in_windows_guest(c: &PayloadClassification) -> bool {
    (c.dynamic && c.platform == "Windows") || (!c.truncated && matches!(c.code.as_str(), "ooxml" | "ole" | "pdf"))
}

/// `classify_payload` for a capture whose total length is known. A truncated
/// ELF is not dynamic: the loader faults on the missing bytes, so no
/// detonation route applies (the same gate sandbox submission uses).
pub fn classify_payload_sized(head: &[u8], total_size: u64) -> PayloadClassification {
    let mut classification = classify_payload(head);
    if classification.code.starts_with("elf") && elf_truncated(head, total_size) {
        classification.dynamic = false;
        classification.truncated = true;
    }
    classification
}

fn kind(
    code: &str,
    label: &str,
    platform: &str,
    category: &str,
    analysis_path: &str,
    dynamic: bool,
) -> PayloadClassification {
    PayloadClassification {
        code: code.into(),
        label: label.into(),
        platform: platform.into(),
        category: category.into(),
        analysis_path: analysis_path.into(),
        dynamic,
        truncated: false,
    }
}

/// COFF FileHeader.Characteristics bit for IMAGE_FILE_DLL.
const IMAGE_FILE_DLL: u16 = 0x2000;

/// Reads the COFF Characteristics field of a PE file, if the header is
/// well-formed enough to locate it. None means "could not parse" — the
/// same fallback Go's `pe.NewFile` failure path takes.
fn pe_characteristics(data: &[u8]) -> Option<u16> {
    if data.len() < 0x40 {
        return None;
    }
    let lfanew = u32::from_le_bytes(data[0x3C..0x40].try_into().ok()?) as usize;
    // 4-byte "PE\0\0" signature, then the 20-byte COFF header; Characteristics
    // is its last field (Machine 2 + NumberOfSections 2 + TimeDateStamp 4 +
    // PointerToSymbolTable 4 + NumberOfSymbols 4 + SizeOfOptionalHeader 2 =
    // 18 bytes in, 2 bytes wide).
    let sig_end = lfanew.checked_add(4)?;
    let characteristics_start = sig_end.checked_add(18)?;
    let characteristics_end = characteristics_start.checked_add(2)?;
    if characteristics_end > data.len() || sig_end > data.len() {
        return None;
    }
    if &data[lfanew..sig_end] != b"PE\0\0" {
        return None;
    }
    Some(u16::from_le_bytes(
        data[characteristics_start..characteristics_end].try_into().ok()?,
    ))
}

const ET_DYN: u16 = 3;
const PT_INTERP: u32 = 3;

/// Reads e_type and scans program headers for PT_INTERP. None means "could
/// not parse" — same fallback posture as the PE side.
fn elf_is_dyn_without_interpreter(data: &[u8]) -> Option<bool> {
    if data.len() < 20 {
        return None;
    }
    let is_64 = match data[4] {
        1 => false, // ELFCLASS32
        2 => true,  // ELFCLASS64
        _ => return None,
    };
    let little_endian = match data[5] {
        1 => true,
        2 => false,
        _ => return None,
    };
    // Every sample this stack captures is x86/x86_64 (little-endian); a
    // big-endian ELF is exotic enough here that "could not parse" (elf-exe
    // fallback) is an acceptable simplification, matching this classifier's
    // general "best-effort, never fatal" posture.
    if !little_endian {
        return None;
    }
    let u16_at = |off: usize| -> Option<u16> { Some(u16::from_le_bytes(data.get(off..off + 2)?.try_into().ok()?)) };
    let u32_at = |off: usize| -> Option<u32> { Some(u32::from_le_bytes(data.get(off..off + 4)?.try_into().ok()?)) };
    let u64_at = |off: usize| -> Option<u64> { Some(u64::from_le_bytes(data.get(off..off + 8)?.try_into().ok()?)) };

    let e_type = u16_at(16)?;
    let (e_phoff, e_phentsize, e_phnum): (u64, u16, u16) = if is_64 {
        (u64_at(32)?, u16_at(54)?, u16_at(56)?)
    } else {
        (u32_at(28)? as u64, u16_at(42)?, u16_at(44)?)
    };
    if e_type != ET_DYN {
        return Some(false);
    }
    let mut has_interp = false;
    for i in 0..e_phnum as u64 {
        let base = e_phoff.checked_add(i * e_phentsize as u64)?;
        let base = usize::try_from(base).ok()?;
        let p_type = u32_at(base)?;
        if p_type == PT_INTERP {
            has_interp = true;
            break;
        }
    }
    Some(!has_interp)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// #4182: "odf" when the ZIP's stored first entry is ODF's `mimetype`,
/// "ooxml" when it carries `[Content_Types].xml` and a word/, xl/ or ppt/
/// part (both within the first 256 KiB, where every producer puts them).
/// #4182: a ZIP whose entries include AndroidManifest.xml and classes.dex or
/// resources.arsc (the entry names stand in the local file headers).
fn android_package(data: &[u8]) -> bool {
    let head = &data[..data.len().min(262_144)];
    contains(head, b"AndroidManifest.xml") && (contains(head, b"classes.dex") || contains(head, b"resources.arsc"))
}

fn office_package(data: &[u8]) -> Option<&'static str> {
    let head = &data[..data.len().min(262_144)];
    if head.len() > 38 && &head[30..38] == b"mimetype" && contains(&head[38..head.len().min(120)], b"application/vnd.oasis.opendocument.") {
        return Some("odf");
    }
    if contains(head, b"[Content_Types].xml") && [b"word/".as_slice(), b"xl/", b"ppt/"].iter().any(|part| contains(head, part)) {
        return Some("ooxml");
    }
    None
}

fn has_any(value: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| value.contains(needle))
}

/// Byte-capped prefix of `s`, cut at a character boundary (#2118). Rust
/// panics on a str slice whose end offset splits a character, so a fixed
/// cap must walk back to the nearest boundary — at most three steps for
/// UTF-8. The Go original sliced raw bytes, which cannot fail; this keeps
/// the port in the same total order.
fn capped_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn mostly_text(text: &[u8]) -> bool {
    if text.is_empty() {
        return false;
    }
    let total = text.len().min(8192);
    let printable = text[..total]
        .iter()
        .filter(|&&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..0x7f).contains(&b))
        .count();
    total > 0 && printable * 100 / total >= 85
}

/// UTF-16LE BOM decode (mirrors Go's normalizedPayloadText) or UTF-8 BOM
/// strip, capped to 1MiB — same cap Go uses before any text heuristic runs.
fn normalized_text(data: &[u8]) -> Vec<u8> {
    let data = &data[..data.len().min(1 << 20)];
    if data.len() >= 2 && data[0] == 0xff && data[1] == 0xfe {
        // `as_chunks::<2>()` rather than `chunks_exact(2)`: for a constant
        // chunk size it yields `&[[u8; 2]]`, so `from_le_bytes` takes the
        // array directly instead of re-indexing a slice whose length the
        // compiler cannot see. clippy::chunks_exact_to_as_chunks enforces
        // this from Rust 1.98 on (#1720). `.1` is the <2-byte remainder of
        // an odd-length buffer, deliberately dropped — a trailing half
        // code unit is not decodable, which is what chunks_exact did too.
        let units: Vec<u16> = data[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        return char::decode_utf16(units)
            .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect::<String>()
            .into_bytes();
    }
    data.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(data).to_vec()
}

pub fn classify_payload(data: &[u8]) -> PayloadClassification {
    if data.len() >= 2 && &data[..2] == b"MZ" {
        return match pe_characteristics(data) {
            Some(characteristics) if characteristics & IMAGE_FILE_DLL != 0 => kind(
                "pe-dll",
                "Windows DLL",
                "Windows",
                "library",
                "PE forensics and Wine DLL detonation",
                true,
            ),
            Some(_) => kind(
                "pe-exe",
                "Windows PE executable",
                "Windows",
                "executable",
                "PE forensics and Wine detonation",
                true,
            ),
            None => kind(
                "pe-exe",
                "Windows PE/DOS executable",
                "Windows",
                "executable",
                "PE forensics and Wine detonation",
                true,
            ),
        };
    }
    if data.len() >= 4 && data[..4] == [0x7f, b'E', b'L', b'F'] {
        if elf_is_dyn_without_interpreter(data) == Some(true) {
            return kind(
                "elf-library",
                "Linux ELF shared object",
                "Linux",
                "library",
                "ELF static metadata; library is not invoked automatically",
                false,
            );
        }
        return kind(
            "elf-exe",
            "Linux ELF executable",
            "Linux",
            "executable",
            "Native Linux detonation under strace",
            true,
        );
    }

    // #2118: cap in BYTES before lossy conversion. Slicing the decoded
    // String at a fixed byte offset panics unless that offset lands on a
    // character boundary, and attacker-controlled multibyte text straddles
    // those offsets routinely (one CJK character across offset 256 was
    // enough to crash classification — and through it the whole inventory
    // scan cycle, the workbench analyzers route, and sandbox routing).
    // Cutting raw bytes first means from_utf8_lossy absorbs any split
    // character exactly as its contract intends.
    let text_bytes = normalized_text(data);
    let head_bytes = &text_bytes[..text_bytes.len().min(65536)];
    let lower = String::from_utf8_lossy(head_bytes).to_lowercase();
    let head = capped_prefix(&lower, 65536);
    let first = capped_prefix(head, 256);
    let first_trimmed = first.trim();

    if first_trimmed.starts_with("<?php") {
        return kind(
            "php",
            "PHP script",
            "Cross-platform",
            "script",
            "PHP CLI under strace",
            true,
        );
    }
    if has_any(
        head,
        &[
            "wscript.createobject",
            "createobject(",
            "wscript.shell",
            "on error resume next",
        ],
    ) && has_any(head, &["dim ", "set ", "wscript.", "cscript"])
    {
        return kind(
            "vbscript",
            "Windows VBScript",
            "Windows",
            "script",
            "Wine cscript.exe under strace",
            true,
        );
    }
    if has_any(head, &["@echo off", "%comspec%", "setlocal", "cmd.exe /c", "cmd /c "]) {
        return kind(
            "batch",
            "Windows batch script",
            "Windows",
            "script",
            "Wine cmd.exe under strace",
            true,
        );
    }
    if has_any(
        head,
        &[
            "powershell",
            "invoke-webrequest",
            "invoke-expression",
            "frombase64string",
            "new-object net.webclient",
            "$env:",
            "param(",
        ],
    ) {
        return kind(
            "powershell",
            "PowerShell script",
            "Windows",
            "script",
            "Wine PowerShell route with static fallback",
            true,
        );
    }
    if has_any(head, &["wscript.", "activexobject(", "cscript.exe"])
        && has_any(head, &["function", "var ", "eval(", "createobject"])
    {
        return kind(
            "jscript",
            "Windows JScript",
            "Windows",
            "script",
            "Wine cscript.exe JScript engine under strace",
            true,
        );
    }
    if first_trimmed.starts_with("#!") && has_any(first, &["/sh", "/bash", "/dash", "/zsh", "/ksh"]) {
        return kind(
            "shell",
            "POSIX shell script",
            "Linux",
            "script",
            "Bash under strace",
            true,
        );
    }
    if first_trimmed.starts_with("#!") && first.contains("python") {
        return kind(
            "python",
            "Python script",
            "Cross-platform",
            "script",
            "Python 3 under strace",
            true,
        );
    }
    if first_trimmed.starts_with("#!") && has_any(first, &["node", "javascript"]) {
        return kind(
            "javascript",
            "JavaScript / Node.js script",
            "Cross-platform",
            "script",
            "Node.js under strace",
            true,
        );
    }
    if has_any(head, &["import os", "import sys", "subprocess.", "__name__ =="])
        && has_any(head, &["def ", "print(", "python"])
    {
        return kind(
            "python",
            "Python script",
            "Cross-platform",
            "script",
            "Python 3 under strace",
            true,
        );
    }
    if has_any(
        head,
        &["#!/bin/", "curl ", "wget ", "chmod +x", "/dev/tcp/", "export path="],
    ) {
        return kind(
            "shell",
            "POSIX shell command/script",
            "Linux",
            "script",
            "Bash under strace",
            true,
        );
    }
    if has_any(head, &["require(", "module.exports", "process.env", "const ", "let "])
        && has_any(head, &["function", "=>", "console.", "eval("])
    {
        return kind(
            "javascript",
            "JavaScript / Node.js script",
            "Cross-platform",
            "script",
            "Node.js under strace",
            true,
        );
    }

    if data.len() >= 5 && &data[..5] == b"%PDF-" {
        return kind(
            "pdf",
            "PDF document",
            "Cross-platform",
            "document",
            "Static document metadata and strings",
            false,
        );
    }
    if data.len() >= 8 && data[..8] == [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1] {
        return kind(
            "ole",
            "OLE / legacy Office document",
            "Windows",
            "document",
            "Static document metadata and strings",
            false,
        );
    }
    if data.len() >= 4 && data[..4] == [b'P', b'K', 3, 4] {
        // #4182: an OpenDocument or Office Open XML package opens in
        // LibreOffice on the Linux desktop guest; any other ZIP stays static.
        // #4182: an Android package (AndroidManifest.xml and its dex or resources)
        // installs and runs on the Linux sandbox's Android 14 guest.
        if android_package(data) {
            return kind("apk", "Android application package (APK)", "Android", "mobile-app", "Installed and run on the Android 14 guest", true);
        }
        if let Some(code) = office_package(data) {
            let label = if code == "odf" { "OpenDocument file" } else { "Office Open XML document" };
            return kind(code, label, "Cross-platform", "document", "Opened in LibreOffice on the Linux desktop guest", true);
        }
        return kind(
            "zip",
            "ZIP / OOXML / JAR archive",
            "Cross-platform",
            "archive",
            "Static archive metadata and strings",
            false,
        );
    }
    if data.len() >= 8 && data[..8] == [b'R', b'a', b'r', b'!', 0x1a, 0x07, 0x00] {
        return kind(
            "rar",
            "RAR archive",
            "Cross-platform",
            "archive",
            "Static archive metadata and strings",
            false,
        );
    }
    if data.len() >= 6 && data[..6] == [b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c] {
        return kind(
            "7z",
            "7-Zip archive",
            "Cross-platform",
            "archive",
            "Static archive metadata and strings",
            false,
        );
    }
    if data.len() >= 2 && data[..2] == [0x1f, 0x8b] {
        return kind(
            "gzip",
            "Gzip-compressed data",
            "Cross-platform",
            "archive",
            "Static compressed-file metadata and strings",
            false,
        );
    }
    if mostly_text(&text_bytes) {
        return kind(
            "text",
            "Plain-text artifact",
            "Unknown",
            "text",
            "Static text, IOC, deobfuscation, and YARA analysis",
            false,
        );
    }
    kind(
        "binary",
        "Unknown binary data",
        "Unknown",
        "binary",
        "Static binary metadata, strings, hashes, and YARA analysis",
        false,
    )
}

/// #4043: an ELF whose last PT_LOAD segment, or whose section-header table,
/// runs past the end of the file is a truncated capture. The loader maps the
/// segment anyway, so the sample dies at once in the guest (SIGBUS) and its
/// report reads like an inactive sample. `head` is the start of the file and
/// `total_size` its full length. Anything that is not an ELF, or whose header
/// tables are not inside `head`, is not judged (false).
pub fn elf_truncated(head: &[u8], total_size: u64) -> bool {
    if head.len() < 64 || &head[..4] != b"\x7fELF" {
        return false;
    }
    let little = match head[5] {
        1 => true,
        2 => false,
        _ => return false,
    };
    let is64 = match head[4] {
        1 => false,
        2 => true,
        _ => return false,
    };
    let read = |off: usize, n: usize| -> Option<u64> {
        let bytes = head.get(off..off.checked_add(n)?)?;
        Some(if little {
            bytes.iter().rev().fold(0u64, |acc, b| (acc << 8) | *b as u64)
        } else {
            bytes.iter().fold(0u64, |acc, b| (acc << 8) | *b as u64)
        })
    };
    let (phoff, shoff, phentsize, phnum, shentsize, shnum) = if is64 {
        (read(0x20, 8), read(0x28, 8), read(0x36, 2), read(0x38, 2), read(0x3a, 2), read(0x3c, 2))
    } else {
        (read(0x1c, 4), read(0x20, 4), read(0x2a, 2), read(0x2c, 2), read(0x2e, 2), read(0x30, 2))
    };
    let (Some(phoff), Some(shoff), Some(phentsize), Some(phnum), Some(shentsize), Some(shnum)) =
        (phoff, shoff, phentsize, phnum, shentsize, shnum)
    else {
        return false;
    };
    if shnum > 0 && shentsize > 0 && shoff.saturating_add(shnum.saturating_mul(shentsize)) > total_size {
        return true;
    }
    for i in 0..phnum {
        let Ok(entry) = usize::try_from(phoff.saturating_add(i.saturating_mul(phentsize))) else {
            return false;
        };
        let Some(p_type) = read(entry, 4) else { return false };
        let (offset, filesz) = if is64 {
            (read(entry + 8, 8), read(entry + 32, 8))
        } else {
            (read(entry + 4, 4), read(entry + 16, 4))
        };
        let (Some(offset), Some(filesz)) = (offset, filesz) else { return false };
        if p_type == 1 && offset.saturating_add(filesz) > total_size {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod truncation_tests {
    use super::*;

    /// A minimal little-endian ELF64 with one PT_LOAD and an optional section table.
    fn elf64(filesz: u64, shoff: u64, shnum: u16) -> Vec<u8> {
        let mut b = vec![0u8; 120];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        b[0x28..0x30].copy_from_slice(&shoff.to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        b[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes());
        b[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
        b[0x3c..0x3e].copy_from_slice(&shnum.to_le_bytes());
        b[64..68].copy_from_slice(&1u32.to_le_bytes());
        b[72..80].copy_from_slice(&0u64.to_le_bytes());
        b[96..104].copy_from_slice(&filesz.to_le_bytes());
        b
    }

    #[test]
    fn pt_load_past_eof_is_truncated() {
        let head = elf64(200, 0, 0);
        assert!(elf_truncated(&head, 150));
        assert!(!elf_truncated(&head, 200));
    }

    #[test]
    fn section_table_past_eof_is_truncated() {
        let head = elf64(10, 1000, 3);
        assert!(elf_truncated(&head, 500));
        assert!(!elf_truncated(&head, 1200));
    }

    #[test]
    fn truncated_elf_is_never_dynamic() {
        let head = elf64(200, 0, 0);
        let cut = classify_payload_sized(&head, 150);
        assert!(cut.truncated);
        assert!(!cut.dynamic);
        let whole = classify_payload_sized(&head, 200);
        assert!(!whole.truncated);
    }

    #[test]
    fn non_elf_is_not_judged() {
        assert!(!elf_truncated(b"MZ\x90\x00 not an elf but long enough to pass the length guard................................................", 10));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zip_entry(name: &str, data: &[u8]) -> Vec<u8> {
        let mut b = vec![b'P', b'K', 3, 4];
        b.extend_from_slice(&[0u8; 22]);
        b.extend_from_slice(&(name.len() as u16).to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(name.as_bytes());
        b.extend_from_slice(data);
        b
    }

    /// #4182: ODF and OOXML packages are documents the Linux desktop opens;
    /// every other ZIP stays a static archive.
    #[test]
    fn office_packages_are_dynamic_documents() {
        let odt = zip_entry("mimetype", b"application/vnd.oasis.opendocument.textPK\x03\x04...");
        let c = classify_payload(&odt);
        assert_eq!((c.code.as_str(), c.category.as_str(), c.platform.as_str(), c.dynamic), ("odf", "document", "Cross-platform", true));
        let mut docm = zip_entry("[Content_Types].xml", b"<Types/>");
        docm.extend(zip_entry("word/document.xml", b"<w:document/>"));
        docm.extend(zip_entry("word/vbaProject.bin", b"\xd0\xcf"));
        assert_eq!(classify_payload(&docm).code, "ooxml");
        let plain = zip_entry("readme.txt", b"hello");
        let c = classify_payload(&plain);
        assert_eq!((c.code.as_str(), c.dynamic), ("zip", false));
    }

    /// #4522: the Windows sandbox opens Office and PDF documents; archives,
    /// text and Linux programs stay off its route.
    #[test]
    fn the_windows_guest_opens_office_and_pdf_documents() {
        let mut docx = zip_entry("[Content_Types].xml", b"<Types/>");
        docx.extend(zip_entry("word/document.xml", b"<w:document/>"));
        let ole = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1 legacy office".to_vec();
        for (bytes, opens) in [
            (docx, true),
            (b"%PDF-1.7\n1 0 obj".to_vec(), true),
            (ole, true),
            (b"MZ\x90\x00".to_vec(), true),
            (zip_entry("readme.txt", b"hello"), false),
            (b"just some notes\n".to_vec(), false),
            (b"\x7fELF\x02\x01\x01\x00".to_vec(), false),
        ] {
            let c = classify_payload(&bytes);
            assert_eq!(opens_in_windows_guest(&c), opens, "{}", c.code);
        }
    }

    #[test]
    fn android_packages_are_dynamic_apps() {
        let mut apk = zip_entry("AndroidManifest.xml", b"\x03\x00\x08\x00");
        apk.extend(zip_entry("classes.dex", b"dex\n035\0"));
        let c = classify_payload(&apk);
        assert_eq!((c.code.as_str(), c.platform.as_str(), c.category.as_str(), c.dynamic), ("apk", "Android", "mobile-app", true));
        let manifest_only = zip_entry("AndroidManifest.xml", b"<manifest/>");
        assert_eq!(classify_payload(&manifest_only).code, "zip");
    }

    /// #2118 regression: U+4E00 encodes to 3 bytes, so character boundaries
    /// sit at multiples of three — and byte offset 256 ≡ 1 (mod 3). A file
    /// beginning with enough CJK text (script comments are a common carrier)
    /// used to panic on the fixed-offset slice of the decoded string before
    /// any heuristic ran, taking down the inventory scan, the workbench
    /// analyzers route, and sandbox routing for that sample.
    #[test]
    fn multibyte_text_across_the_256_byte_cut_does_not_panic() {
        let data = "\u{4e00}".repeat(300);
        let classification = classify_payload(data.as_bytes());
        assert_eq!(classification.code, "binary");
    }

    #[test]
    fn multibyte_text_across_the_64k_cut_does_not_panic() {
        // Same defect at the second cap: 'a' * 65535 puts a 3-byte
        // character exactly across offset 65536 (65536 ≡ 1 mod 3).
        let mut data = "a".repeat(65535);
        data.push_str(&"\u{4e00}".repeat(5));
        let classification = classify_payload(data.as_bytes());
        assert_eq!(classification.code, "text");
    }

    #[test]
    fn utf16_decoded_text_split_by_the_byte_cap_still_classifies() {
        // The UTF-16LE BOM path decodes to UTF-8 inside normalized_text, so
        // the byte cap cuts already-decoded bytes; a split character must
        // come back as replacement text via from_utf8_lossy, not a panic.
        let mut units = vec![0xff, 0xfe];
        for _ in 0..40000 {
            units.extend_from_slice(&0x4e00u16.to_le_bytes());
        }
        let classification = classify_payload(&units);
        assert_eq!(classification.code, "binary");
    }

    #[test]
    fn capped_prefix_cuts_at_boundaries_without_losing_more_than_one_char() {
        assert_eq!(capped_prefix("abcde", 3), "abc");
        // Walks back to the nearest boundary rather than panicking.
        assert_eq!(capped_prefix("a\u{4e00}b", 2), "a");
        assert_eq!(capped_prefix("a\u{4e00}b", 4), "a\u{4e00}");
        // Under the cap is a no-op; over-long ASCII loses nothing.
        assert_eq!(capped_prefix("", 256), "");
        assert_eq!(capped_prefix("ab", 100), "ab");
    }
}
