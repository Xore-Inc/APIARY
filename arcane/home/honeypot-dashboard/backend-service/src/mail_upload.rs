//! Emails uploaded as analysis targets (APIARY #4222): `.eml` (RFC 5322) and
//! Outlook `.msg` (OLE compound file).
//!
//! An uploaded email is stored as a payload like any other file. This module
//! then reads it from that stored copy: each attachment becomes its own
//! payload, and the links in the body become URL targets (run_target.rs
//! checks every one). Nothing is executed, rendered or fetched. Archives are
//! not expanded (a zip attachment is one payload), compressed RTF bodies are
//! not decompressed, and an attached message is kept as one payload rather
//! than opened, so there is no decompression or nesting depth to bound.
//! Bounds: the email itself (MAX_EMAIL_BYTES, enforced while it was
//! streamed), at most MAX_ATTACHMENTS attachments and MAX_URLS links.

use std::io::Read;
use std::path::Path;

pub const MAX_EMAIL_BYTES: u64 = 32 << 20;
pub const MAX_ATTACHMENTS: usize = 50;
pub const MAX_URLS: usize = 200;
/// Bytes of a body read for links.
const MAX_BODY_SCAN: usize = 4 << 20;

#[derive(Debug, Default, Clone, PartialEq)]
pub struct ParsedMail {
    /// "eml" or "msg".
    pub format: &'static str,
    pub subject: String,
    pub from: String,
    pub attachments: Vec<MailAttachment>,
    pub urls: Vec<String>,
    /// What was found but not extracted, with the reason.
    pub skipped: Vec<String>,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct MailAttachment {
    pub name: String,
    pub data: Vec<u8>,
}

const CFB_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

/// Header names an RFC 5322 message starts with.
const MAIL_HEADERS: &[&str] = &[
    "received", "return-path", "from", "to", "subject", "date", "message-id", "mime-version", "delivered-to", "x-", "reply-to",
    "content-type", "dkim-signature", "authentication-results", "arc-",
];

/// True when the first line of `head` is a header field an email starts with.
fn looks_like_eml(head: &[u8]) -> bool {
    let line = head.split(|b| *b == b'\n').next().unwrap_or(&[]);
    let Ok(line) = std::str::from_utf8(line) else { return false };
    let Some((name, _)) = line.split_once(':') else { return false };
    let name = name.trim().to_ascii_lowercase();
    !name.is_empty() && !name.contains(' ') && MAIL_HEADERS.iter().any(|h| name == *h || (h.ends_with('-') && name.starts_with(h)))
}

/// Which email format a stored upload may be, by its content only (the
/// client's file name and content type are never trusted): a compound file
/// is checked for Outlook's property stream by `parse_msg`, header-like text
/// is parsed as RFC 5322.
pub fn detect(head: &[u8]) -> Option<&'static str> {
    if head.starts_with(&CFB_MAGIC) {
        return Some("msg");
    }
    if looks_like_eml(head) {
        return Some("eml");
    }
    None
}

/// Parses a stored upload as an email. `Ok(None)` when it is not one (a
/// compound file that is a Word document, a text file that only looks like
/// headers): the upload then stays a plain sample.
pub fn parse(path: &Path, head: &[u8]) -> Result<Option<ParsedMail>, String> {
    match detect(head) {
        Some("eml") => parse_eml(path),
        Some(_) => parse_msg(path),
        None => Ok(None),
    }
}

fn read_bounded(path: &Path) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut data = Vec::new();
    file.take(MAX_EMAIL_BYTES + 1).read_to_end(&mut data).map_err(|e| e.to_string())?;
    if data.len() as u64 > MAX_EMAIL_BYTES {
        return Err(format!("the email is larger than {MAX_EMAIL_BYTES} bytes"));
    }
    Ok(data)
}

fn parse_eml(path: &Path) -> Result<Option<ParsedMail>, String> {
    let raw = read_bounded(path)?;
    let Some(message) = mail_parser::MessageParser::default().parse(&raw) else {
        return Ok(None);
    };
    if message.from().is_none() && message.subject().is_none() && message.date().is_none() {
        return Ok(None);
    }
    let mut out = ParsedMail { format: "eml", subject: message.subject().unwrap_or("").to_string(), ..Default::default() };
    out.from = message
        .from()
        .and_then(|list| list.first())
        .map(|m| m.address().unwrap_or("").to_string())
        .unwrap_or_default();
    for (index, part) in message.attachments().enumerate() {
        if out.attachments.len() >= MAX_ATTACHMENTS {
            out.skipped.push(format!("attachments past the first {MAX_ATTACHMENTS} were not extracted"));
            break;
        }
        let name = crate::upload_store::safe_name(part.attachment_name().unwrap_or(""));
        let name = if name.is_empty() { format!("attachment-{}{}", index + 1, if part.is_message() { ".eml" } else { ".bin" }) } else { name };
        let data = part.decoded().into_owned();
        if data.is_empty() {
            out.skipped.push(format!("{name}: empty"));
            continue;
        }
        out.attachments.push(MailAttachment { name, data });
    }
    let mut text = String::new();
    for body in message.text_bodies().chain(message.html_bodies()) {
        if text.len() >= MAX_BODY_SCAN {
            break;
        }
        text.push_str(&body);
        text.push('\n');
    }
    out.urls = crate::run_target::extract_urls(&text[..floor_char(&text, MAX_BODY_SCAN)], MAX_URLS);
    Ok(Some(out))
}

fn floor_char(text: &str, max: usize) -> usize {
    let mut at = text.len().min(max);
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// A property stream's text: `001F` streams are UTF-16LE, `001E` 8-bit.
fn msg_text<F: Read + std::io::Seek>(file: &mut cfb::CompoundFile<F>, storage: &str, tag: &str) -> Option<String> {
    for (suffix, wide) in [("001F", true), ("001E", false)] {
        let path = format!("{storage}/__substg1.0_{tag}{suffix}");
        if !file.is_stream(&path) {
            continue;
        }
        let mut data = Vec::new();
        file.open_stream(&path).ok()?.take(MAX_BODY_SCAN as u64).read_to_end(&mut data).ok()?;
        let text = if wide {
            let units: Vec<u16> = data.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
            String::from_utf16_lossy(&units)
        } else {
            String::from_utf8_lossy(&data).into_owned()
        };
        return Some(text.trim_end_matches('\0').to_string());
    }
    None
}

fn parse_msg(path: &Path) -> Result<Option<ParsedMail>, String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if meta.len() > MAX_EMAIL_BYTES {
        return Err(format!("the email is larger than {MAX_EMAIL_BYTES} bytes"));
    }
    let Ok(mut file) = cfb::open(path) else {
        return Ok(None);
    };
    // An Outlook message has its property stream at the root; a Word or
    // Excel compound file does not.
    if !file.is_stream("/__properties_version1.0") {
        return Ok(None);
    }
    let mut out = ParsedMail { format: "msg", ..Default::default() };
    out.subject = msg_text(&mut file, "", "0037").unwrap_or_default();
    out.from = msg_text(&mut file, "", "0C1F").or_else(|| msg_text(&mut file, "", "0C1A")).unwrap_or_default();
    let storages: Vec<String> = file
        .read_root_storage()
        .filter(|e| e.is_storage() && e.name().starts_with("__attach_version1.0_#"))
        .map(|e| e.path().to_string_lossy().into_owned())
        .collect();
    for (index, storage) in storages.iter().enumerate() {
        if out.attachments.len() >= MAX_ATTACHMENTS {
            out.skipped.push(format!("attachments past the first {MAX_ATTACHMENTS} were not extracted"));
            break;
        }
        let name = msg_text(&mut file, storage, "3707")
            .or_else(|| msg_text(&mut file, storage, "3704"))
            .map(|n| crate::upload_store::safe_name(&n))
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| format!("attachment-{}.bin", index + 1));
        let data_path = format!("{storage}/__substg1.0_37010102");
        if !file.is_stream(&data_path) {
            // Attach method 5 (an embedded message) or 6 (OLE object) keeps a
            // storage, not bytes; it is not opened.
            out.skipped.push(format!("{name}: embedded object, not extracted"));
            continue;
        }
        let mut data = Vec::new();
        let stream = file.open_stream(&data_path).map_err(|e| e.to_string())?;
        stream.take(MAX_EMAIL_BYTES).read_to_end(&mut data).map_err(|e| e.to_string())?;
        if data.is_empty() {
            out.skipped.push(format!("{name}: empty"));
            continue;
        }
        out.attachments.push(MailAttachment { name, data });
    }
    let mut text = msg_text(&mut file, "", "1000").unwrap_or_default();
    let html_path = "/__substg1.0_10130102";
    if file.is_stream(html_path) {
        let mut html = Vec::new();
        if let Ok(stream) = file.open_stream(html_path) {
            let _ = stream.take(MAX_BODY_SCAN as u64).read_to_end(&mut html);
        }
        text.push('\n');
        text.push_str(&String::from_utf8_lossy(&html));
    }
    out.urls = crate::run_target::extract_urls(&text[..floor_char(&text, MAX_BODY_SCAN)], MAX_URLS);
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch_file(name: &str, data: &[u8]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("mail-upload-{}-{}", std::process::id(), rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, data).unwrap();
        path
    }

    const EML: &str = "From: Billing <billing@evil.example>\r\nTo: victim@corp.example\r\nSubject: Invoice 4711\r\nDate: Tue, 1 Dec 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n--b1\r\nContent-Type: text/plain\r\n\r\nPay here: https://evil.example/pay?id=1 and see http://10.0.0.1/x\r\n--b1\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"../../invoice.exe\"\r\nContent-Transfer-Encoding: base64\r\n\r\nTVqQAAMAAAAEAAAA//8AAA==\r\n--b1--\r\n";

    #[test]
    fn an_eml_yields_its_attachments_and_public_links() {
        let path = scratch_file("x.eml", EML.as_bytes());
        let mail = parse(&path, EML.as_bytes()).unwrap().unwrap();
        assert_eq!(mail.format, "eml");
        assert_eq!(mail.subject, "Invoice 4711");
        assert_eq!(mail.from, "billing@evil.example");
        assert_eq!(mail.attachments.len(), 1);
        assert_eq!(mail.attachments[0].name, "invoice.exe");
        assert!(mail.attachments[0].data.starts_with(b"MZ"));
        assert_eq!(mail.urls, vec!["https://evil.example/pay?id=1"]);
    }

    #[test]
    fn plain_files_are_not_emails() {
        let text = b"hello world\nnot a header";
        assert_eq!(detect(text), None);
        let path = scratch_file("a.txt", text);
        assert_eq!(parse(&path, text).unwrap(), None);
        assert_eq!(detect(b"MZ\x90\x00"), None);
    }

    #[test]
    fn a_compound_file_that_is_not_a_message_stays_a_sample() {
        let dir = std::env::temp_dir().join(format!("mail-cfb-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("doc.msg");
        {
            let mut comp = cfb::create(&path).unwrap();
            let mut s = comp.create_stream("/WordDocument").unwrap();
            std::io::Write::write_all(&mut s, b"not outlook").unwrap();
        }
        let head = std::fs::read(&path).unwrap();
        assert_eq!(parse(&path, &head[..512]).unwrap(), None);
    }

    #[test]
    fn an_outlook_message_yields_attachments_and_links() {
        let dir = std::env::temp_dir().join(format!("mail-msg-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("m.msg");
        let wide = |s: &str| s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect::<Vec<u8>>();
        {
            let mut comp = cfb::create(&path).unwrap();
            let mut put = |p: &str, data: &[u8]| {
                let mut s = comp.create_stream(p).unwrap();
                std::io::Write::write_all(&mut s, data).unwrap();
            };
            put("/__properties_version1.0", &[0u8; 32]);
            put("/__substg1.0_0037001F", &wide("Your parcel"));
            put("/__substg1.0_1000001F", &wide("Track it at https://parcel.example/t/42 today"));
            drop(put);
            comp.create_storage("/__attach_version1.0_#00000000").unwrap();
            let mut s = comp.create_stream("/__attach_version1.0_#00000000/__substg1.0_3707001F").unwrap();
            std::io::Write::write_all(&mut s, &wide("label.js")).unwrap();
            drop(s);
            let mut s = comp.create_stream("/__attach_version1.0_#00000000/__substg1.0_37010102").unwrap();
            std::io::Write::write_all(&mut s, b"WScript.Echo(1)").unwrap();
            drop(s);
            comp.create_storage("/__attach_version1.0_#00000001").unwrap();
        }
        let head = std::fs::read(&path).unwrap();
        let mail = parse(&path, &head[..512]).unwrap().unwrap();
        assert_eq!(mail.format, "msg");
        assert_eq!(mail.subject, "Your parcel");
        assert_eq!(mail.attachments.len(), 1);
        assert_eq!(mail.attachments[0].name, "label.js");
        assert_eq!(mail.attachments[0].data, b"WScript.Echo(1)");
        assert_eq!(mail.urls, vec!["https://parcel.example/t/42"]);
        assert_eq!(mail.skipped.len(), 1, "{:?}", mail.skipped);
    }
}
