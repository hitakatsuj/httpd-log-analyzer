use chrono::NaiveDate;

/// Parsed Apache Combined (or extended/vhost Combined) log entry.
/// Zero-copy slices referencing the input line buffer for maximum throughput on multi-GB logs.
#[derive(Debug)]
pub struct ParsedLine<'a> {
    pub vhost: Option<&'a str>,
    pub ip: &'a str,
    pub timestamp: i64,
    pub method: &'a str,
    pub raw_path: &'a str,
    pub clean_path: &'a str,
    pub protocol: &'a str,
    pub status: u16,
    pub bytes: u64,
    pub referer: &'a str,
    pub user_agent: &'a str,
}

/// Ultra-fast, zero-allocation byte scanner for Apache Combined logs.
/// Supports:
/// - Standard Combined: `IP ident user [time] "REQ" status bytes "ref" "ua"`
/// - VirtualHost prefix: `example.com:443 IP ident user [time] "REQ" status bytes "ref" "ua"`
/// - Extended Combined: extra trailing fields (response time, cache status, upstream, etc.)
/// - Common Log Format fallback (missing referer/UA)
#[inline]
pub fn parse_apache_line(line: &str) -> Option<ParsedLine<'_>> {
    let trimmed = line.trim_end_matches(|c| c == '\r' || c == '\n');
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let bytes = trimmed.as_bytes();

    // Locate `[` marking start of timestamp: everything before it holds (optional vhost,) ip, ident, user.
    let ts_start = memchr_byte(bytes, b'[')?;
    let ts_end_rel = memchr_byte(&bytes[ts_start + 1..], b']')?;
    let ts_end = ts_start + 1 + ts_end_rel;

    let prefix = trimmed[..ts_start].trim();
    let (vhost, ip) = extract_vhost_and_ip(prefix)?;
    if ip.is_empty() {
        return None;
    }

    let ts_str = &trimmed[ts_start + 1..ts_end];
    let timestamp = parse_apache_timestamp(ts_str)?;

    // Advance past `]` and whitespace to request quote `"`
    let mut pos = skip_spaces(bytes, ts_end + 1);
    if pos >= bytes.len() || bytes[pos] != b'"' {
        return None;
    }
    let (request_str, next_pos) = read_quoted(trimmed, bytes, pos)?;
    pos = skip_spaces(bytes, next_pos);

    // Status code
    let (status_str, next_pos) = read_token(trimmed, bytes, pos)?;
    let status: u16 = status_str.parse().ok()?;
    pos = skip_spaces(bytes, next_pos);

    // Bytes sent (`-` means 0)
    let (bytes_str, next_pos) = read_token(trimmed, bytes, pos)?;
    let resp_bytes: u64 = if bytes_str == "-" {
        0
    } else {
        bytes_str.parse().unwrap_or(0)
    };
    pos = skip_spaces(bytes, next_pos);

    // Optional Referer & User-Agent (Combined format)
    let mut referer = "-";
    let mut user_agent = "-";

    if pos < bytes.len() && bytes[pos] == b'"' {
        if let Some((r, np)) = read_quoted(trimmed, bytes, pos) {
            referer = if r.is_empty() { "-" } else { r };
            pos = skip_spaces(bytes, np);
            if pos < bytes.len() && bytes[pos] == b'"' {
                if let Some((ua, _)) = read_quoted(trimmed, bytes, pos) {
                    user_agent = if ua.is_empty() { "-" } else { ua };
                }
            }
        }
    }

    let (method, raw_path, protocol) = parse_request_line(request_str);
    let clean_path = match raw_path.find('?') {
        Some(idx) => &raw_path[..idx],
        None => raw_path,
    };

    Some(ParsedLine {
        vhost,
        ip,
        timestamp,
        method,
        raw_path,
        clean_path,
        protocol,
        status,
        bytes: resp_bytes,
        referer,
        user_agent,
    })
}

#[inline]
fn extract_vhost_and_ip(prefix: &str) -> Option<(Option<&str>, &str)> {
    let mut parts = prefix.split_ascii_whitespace();
    let first = parts.next()?;
    let second = parts.next();

    if looks_like_ip(first) {
        let clean_ip = first.split(',').next().unwrap_or(first).trim();
        return Some((None, clean_ip));
    }

    // First token may be VirtualHost (e.g., `example.com:443` or `www.example.com`)
    if let Some(sec) = second {
        if looks_like_ip(sec) {
            let clean_ip = sec.split(',').next().unwrap_or(sec).trim();
            return Some((Some(first), clean_ip));
        }
        // Check third token just in case (e.g., vhost + port)
        if let Some(third) = parts.next() {
            if looks_like_ip(third) {
                let clean_ip = third.split(',').next().unwrap_or(third).trim();
                return Some((Some(first), clean_ip));
            }
        }
    }

    // Fallback: treat first token as client host/IP
    let clean_ip = first.split(',').next().unwrap_or(first).trim();
    Some((None, clean_ip))
}

#[inline]
fn looks_like_ip(token: &str) -> bool {
    let t = token.split(',').next().unwrap_or(token);
    if t.is_empty() || t == "-" {
        return false;
    }
    let bytes = t.as_bytes();
    // IPv4 quick check: digits and dots only, with at least 1 dot and starting with digit
    if bytes[0].is_ascii_digit() && memchr_byte(bytes, b'.').is_some() {
        let mut dots = 0u8;
        let mut ok = true;
        for &b in bytes {
            if b == b'.' {
                dots += 1;
            } else if !b.is_ascii_digit() {
                ok = false;
                break;
            }
        }
        if ok && dots == 3 {
            return true;
        }
    }
    // IPv6 check: contains at least two colons and hex chars
    let mut colons = 0u8;
    for &b in bytes {
        if b == b':' {
            colons += 1;
        } else if !b.is_ascii_hexdigit() && b != b'.' {
            return false;
        }
    }
    colons >= 2
}

#[inline]
fn parse_request_line(req: &str) -> (&str, &str, &str) {
    if req.is_empty() || req == "-" {
        return ("-", "-", "-");
    }
    let mut iter = req.split_ascii_whitespace();
    let method = iter.next().unwrap_or("-");
    let path = iter.next().unwrap_or("/");
    let protocol = iter.next().unwrap_or("HTTP/1.1");
    // Guard against malformed non-method garbage
    let clean_method = if method.len() <= 12 && method.bytes().all(|b| b.is_ascii_uppercase()) {
        method
    } else {
        "OTHER"
    };
    (clean_method, path, protocol)
}

/// Fast parser for Apache timestamp: `10/Oct/2000:13:55:36 -0700`
#[inline]
pub fn parse_apache_timestamp(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20 {
        return None;
    }
    let day = parse_2digits(b[0], b[1])? as u32;
    if b[2] != b'/' || b[6] != b'/' || b[11] != b':' || b[14] != b':' || b[17] != b':' {
        return None;
    }
    let month = match &b[3..6] {
        b"Jan" => 1,
        b"Feb" => 2,
        b"Mar" => 3,
        b"Apr" => 4,
        b"May" => 5,
        b"Jun" => 6,
        b"Jul" => 7,
        b"Aug" => 8,
        b"Sep" => 9,
        b"Oct" => 10,
        b"Nov" => 11,
        b"Dec" => 12,
        _ => return None,
    };
    let year = parse_4digits(b[7], b[8], b[9], b[10])? as i32;
    let hour = parse_2digits(b[12], b[13])? as u32;
    let min = parse_2digits(b[15], b[16])? as u32;
    let sec = parse_2digits(b[18], b[19])? as u32;

    let naive = NaiveDate::from_ymd_opt(year, month, day)?.and_hms_opt(hour, min, sec)?;
    let mut ts = naive.and_utc().timestamp();

    // Parse timezone offset if present (e.g., ` +0900` or ` -0700`)
    if b.len() >= 26 && b[20] == b' ' && (b[21] == b'+' || b[21] == b'-') {
        if let (Some(tz_h), Some(tz_m)) = (parse_2digits(b[22], b[23]), parse_2digits(b[24], b[25])) {
            let offset_secs = (tz_h as i64) * 3600 + (tz_m as i64) * 60;
            if b[21] == b'+' {
                ts -= offset_secs;
            } else {
                ts += offset_secs;
            }
        }
    }
    Some(ts)
}

#[inline]
fn parse_2digits(a: u8, b: u8) -> Option<u32> {
    if !a.is_ascii_digit() || !b.is_ascii_digit() {
        return None;
    }
    Some(((a - b'0') as u32) * 10 + ((b - b'0') as u32))
}

#[inline]
fn parse_4digits(a: u8, b: u8, c: u8, d: u8) -> Option<u32> {
    if !a.is_ascii_digit() || !b.is_ascii_digit() || !c.is_ascii_digit() || !d.is_ascii_digit() {
        return None;
    }
    Some(
        ((a - b'0') as u32) * 1000
            + ((b - b'0') as u32) * 100
            + ((c - b'0') as u32) * 10
            + ((d - b'0') as u32),
    )
}

#[inline]
fn memchr_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    haystack.iter().position(|&b| b == needle)
}

#[inline]
fn skip_spaces(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && (bytes[pos] == b' ' || bytes[pos] == b'\t') {
        pos += 1;
    }
    pos
}

#[inline]
fn read_token<'a>(s: &'a str, bytes: &[u8], start: usize) -> Option<(&'a str, usize)> {
    if start >= bytes.len() {
        return None;
    }
    let mut end = start;
    while end < bytes.len() && bytes[end] != b' ' && bytes[end] != b'\t' {
        end += 1;
    }
    Some((&s[start..end], end))
}

#[inline]
fn read_quoted<'a>(s: &'a str, bytes: &[u8], start: usize) -> Option<(&'a str, usize)> {
    if start >= bytes.len() || bytes[start] != b'"' {
        return None;
    }
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            return Some((&s[start + 1..i], i + 1));
        }
        i += 1;
    }
    None
}

/// Extracts content type / extension category from clean path.
#[inline]
pub fn classify_content_type(clean_path: &str) -> &'static str {
    let last_seg = clean_path.rsplit('/').next().unwrap_or("");
    let ext = match last_seg.rsplit_once('.') {
        Some((_, e)) if e.len() <= 8 => e,
        _ => {
            if clean_path.starts_with("/api/") || clean_path.starts_with("/graphql") {
                return "API / JSON";
            }
            return "HTML / Page";
        }
    };
    match ext.to_ascii_lowercase().as_str() {
        "html" | "htm" | "php" | "asp" | "aspx" | "jsp" | "shtml" => "HTML / Page",
        "json" | "xml" | "rss" | "atom" => "API / JSON",
        "js" | "mjs" | "cjs" | "map" => "JavaScript",
        "css" => "CSS",
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "svg" | "ico" | "avif" | "bmp" => "Image",
        "woff" | "woff2" | "ttf" | "otf" | "eot" => "Font",
        "mp4" | "webm" | "mp3" | "m3u8" | "ts" | "ogg" | "wav" | "avi" | "mov" => "Media",
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "csv" => "Document",
        "zip" | "gz" | "tar" | "tgz" | "7z" | "rar" | "bz2" | "xz" | "exe" | "dmg" => "Archive / Bin",
        _ => "Other",
    }
}

/// Extracts host domain from referer URL without heavy allocations.
#[inline]
pub fn extract_referer_domain(referer: &str) -> &str {
    if referer.is_empty() || referer == "-" {
        return "(Direct / None)";
    }
    let rest = if let Some(r) = referer.strip_prefix("https://") {
        r
    } else if let Some(r) = referer.strip_prefix("http://") {
        r
    } else {
        return "(Other)";
    };
    let host_port = rest.split('/').next().unwrap_or("");
    let host = host_port.split(':').next().unwrap_or("");
    if host.is_empty() {
        "(Other)"
    } else {
        host
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_standard_combined() {
        let line = r#"203.0.113.42 - frank [26/Nov/2026:10:15:30 +0900] "GET /products/item?id=12 HTTP/2.0" 200 4521 "https://www.google.com/search?q=test" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0.0.0 Safari/537.36""#;
        let parsed = parse_apache_line(line).unwrap();
        assert_eq!(parsed.vhost, None);
        assert_eq!(parsed.ip, "203.0.113.42");
        assert_eq!(parsed.method, "GET");
        assert_eq!(parsed.clean_path, "/products/item");
        assert_eq!(parsed.protocol, "HTTP/2.0");
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.bytes, 4521);
        assert_eq!(extract_referer_domain(parsed.referer), "www.google.com");
    }

    #[test]
    fn test_vhost_extended_combined() {
        let line = r#"shop.example.jp:443 198.51.100.7 - - [26/Nov/2026:01:15:30 +0000] "POST /api/v1/checkout HTTP/1.1" 201 812 "-" "curl/8.4.0" 0.042 HIT"#;
        let parsed = parse_apache_line(line).unwrap();
        assert_eq!(parsed.vhost, Some("shop.example.jp:443"));
        assert_eq!(parsed.ip, "198.51.100.7");
        assert_eq!(parsed.method, "POST");
        assert_eq!(parsed.status, 201);
        assert_eq!(parsed.bytes, 812);
    }
}
