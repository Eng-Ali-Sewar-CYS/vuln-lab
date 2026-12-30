//! Small helpers: URL decoding, HTML escaping, query/form/cookie parsing.

use tiny_http::Request;

pub fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < b.len() => match (hexval(b[i + 1]), hexval(b[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push(h * 16 + l);
                    i += 3;
                }
                _ => {
                    out.push(b'%');
                    i += 1;
                }
            },
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub fn split_url(url: &str) -> (String, String) {
    match url.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (url.to_string(), String::new()),
    }
}

/// Read one parameter from a query string or a urlencoded form body.
pub fn get_param(qs: &str, name: &str) -> Option<String> {
    for pair in qs.split('&') {
        let (k, v) = match pair.split_once('=') {
            Some(x) => x,
            None => (pair, ""),
        };
        if url_decode(k) == name {
            return Some(url_decode(v));
        }
    }
    None
}

pub fn cookie_value(req: &Request, name: &str) -> Option<String> {
    for h in req.headers() {
        if h.field.equiv("Cookie") {
            for part in h.value.as_str().split(';') {
                if let Some((k, v)) = part.split_once('=') {
                    if k.trim() == name {
                        return Some(v.trim().to_string());
                    }
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_url_encoding() {
        assert_eq!(url_decode("hello+world"), "hello world");
        assert_eq!(url_decode("a%27b%20c"), "a'b c");
        assert_eq!(url_decode("bad%zz"), "bad%zz");
    }

    #[test]
    fn escapes_html() {
        assert_eq!(html_escape("<script>"), "&lt;script&gt;");
        assert_eq!(html_escape("a & \"b\""), "a &amp; &quot;b&quot;");
    }

    #[test]
    fn reads_query_params() {
        assert_eq!(get_param("q=hello&page=2", "q"), Some("hello".into()));
        assert_eq!(get_param("q=hello&page=2", "page"), Some("2".into()));
        assert_eq!(get_param("q=hello", "missing"), None);
    }
}
