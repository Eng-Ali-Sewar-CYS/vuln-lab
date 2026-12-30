//! Routing and challenge handlers.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use rusqlite::params;
use tiny_http::{Header, Request, Response, StatusCode};

use crate::flags;
use crate::util::{cookie_value, get_param, html_escape, split_url};
use crate::AppState;

pub fn handle(state: &Arc<AppState>, req: Request) {
    let url = req.url().to_string();
    let (path, query) = split_url(&url);
    let method = req.method().as_str().to_string();

    match (method.as_str(), path.as_str()) {
        ("GET", "/") => send(req, 200, "text/html; charset=utf-8", index_page(), &[]),
        ("GET", "/health") => send(req, 200, "text/plain; charset=utf-8", "ok".into(), &[]),

        ("GET", "/login") => send(req, 200, "text/html; charset=utf-8", login_page(""), &[]),
        ("POST", "/login") => handle_login(state, req),

        ("GET", "/dashboard") => handle_dashboard(state, req),
        ("GET", "/search") => handle_search(req, &query),

        ("GET", "/guestbook") => handle_guestbook(state, req),
        ("POST", "/guestbook") => handle_guestbook_post(state, req),

        ("GET", "/invoice") => handle_invoice(state, req, &query),
        ("GET", "/files") => handle_files(req, &query),
        ("GET", "/admin") => handle_admin(req),
        ("GET", "/ping") => handle_ping(req, &query),

        ("GET", "/otp") => send(req, 200, "text/html; charset=utf-8", otp_page(""), &[]),
        ("POST", "/otp") => handle_otp(state, req),

        _ => send(
            req,
            404,
            "text/html; charset=utf-8",
            page(
                "404",
                "<div class=card><h2>404 - not found</h2><p><a href=\"/\">back to challenges</a></p></div>",
            ),
            &[],
        ),
    }
}

// ------------------------------------------------------------------ helpers

fn send(req: Request, status: u16, ctype: &str, body: String, extra: &[(&str, String)]) {
    let mut resp = Response::from_string(body).with_status_code(StatusCode(status));
    resp = resp.with_header(Header::from_bytes("Content-Type", ctype).unwrap());
    for (k, v) in extra {
        if let Ok(h) = Header::from_bytes(k.as_bytes().to_vec(), v.as_bytes().to_vec()) {
            resp = resp.with_header(h);
        }
    }
    let _ = req.respond(resp);
}

fn redirect(req: Request, location: &str) {
    send(req, 302, "text/plain; charset=utf-8", String::new(), &[("Location", location.to_string())]);
}

fn page(title: &str, body: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} · vuln-lab</title>
<style>
 body{{font-family:system-ui,Segoe UI,Roboto,sans-serif;background:#0f1117;color:#e6e6e6;margin:0;padding:2rem}}
 a{{color:#7dd3fc}} .card{{background:#171a23;border:1px solid #2a2f3d;border-radius:10px;padding:1.2rem;margin:1rem 0;max-width:820px}}
 code,pre{{background:#0b0d12;padding:.15rem .35rem;border-radius:4px;overflow:auto}}
 input,textarea{{background:#0b0d12;color:#e6e6e6;border:1px solid #2a2f3d;border-radius:6px;padding:.45rem}}
 button{{background:#2563eb;color:#fff;border:0;border-radius:6px;padding:.5rem 1rem;cursor:pointer}}
 .flag{{background:#14532d;border:1px solid #22c55e;padding:.6rem .9rem;border-radius:6px;font-family:monospace;margin:.6rem 0}}
 .err{{color:#f87171}} .muted{{color:#94a3b8;font-size:.9rem}}
 ul.chal li{{margin:.5rem 0}}
</style></head><body>{body}</body></html>"#,
        title = title,
        body = body
    )
}

fn flag_box(challenge: &str, flag: &str) -> String {
    format!(
        "<div class=flag><b>Challenge solved:</b> {c}<br><code>{f}</code></div>",
        c = html_escape(challenge),
        f = flag
    )
}

// ------------------------------------------------------------------ index

fn index_page() -> String {
    let items = [
        ("SQL Injection — login bypass", "/login", "Bypass the login form and get in as admin."),
        ("Reflected XSS", "/search?q=hello", "The search page reflects your input."),
        ("Stored XSS", "/guestbook", "The guestbook stores your message without escaping."),
        ("IDOR", "/invoice?id=1", "Invoices are fetched by id… whose is id 3?"),
        ("Path Traversal", "/files?name=report.txt", "Read files from the public folder."),
        ("Broken Access Control", "/admin", "The admin page trusts a cookie."),
        ("Command Injection (simulated)", "/ping?host=127.0.0.1", "Ping built by string concatenation."),
        ("No Rate Limit — OTP brute force", "/otp", "A 3-digit code with no lockout."),
    ];

    let mut html = String::from(
        "<h1>vuln-lab</h1><p class=muted>Deliberately vulnerable. Local use only. 8 challenges, 8 flags.</p>",
    );
    html.push_str("<div class=card><ul class=chal>");
    for (title, link, desc) in items {
        html.push_str(&format!(
            "<li><a href=\"{link}\"><b>{title}</b></a> — <span class=muted>{desc}</span></li>"
        ));
    }
    html.push_str("</ul></div>");
    html.push_str("<div class=card><h3>Rules</h3><p class=muted>Every challenge leaks a flag of the form <code>FLAG{{...}}</code>. The point is to understand why each bug exists and how to fix it — see writeups/WRITEUPS.md.</p></div>");
    page("Challenges", &html)
}

// ------------------------------------------------------------------ login (SQLi)

fn login_page(msg: &str) -> String {
    format!(
        r#"<div class=card><h2>Login</h2>{msg}
<form method=post action=/login>
  <input name=username placeholder=username> <input name=password type=text placeholder=password> <button>Log in</button>
</form>
<p class=muted>Hint: the query is built by string concatenation.</p>
</div>"#,
        msg = msg
    )
}

fn handle_login(state: &Arc<AppState>, mut req: Request) {
    let mut body = String::new();
    let _ = req.as_reader().read_to_string(&mut body);
    let username = get_param(&body, "username").unwrap_or_default();
    let password = get_param(&body, "password").unwrap_or_default();

    let sql = format!(
        "SELECT username, role FROM users WHERE username = '{}' AND password = '{}'",
        username, password
    );

    let conn = state.db.lock();
    let res: Result<Vec<(String, String)>, rusqlite::Error> = (|| {
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params![], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    })();
    drop(conn);

    match res {
        Ok(rows) if !rows.is_empty() => {
            let (uname, role) = rows[0].clone();
            let mut html = format!(
                "<div class=card><h2>Welcome, {}</h2><p>role: {}</p>",
                html_escape(&uname),
                html_escape(&role)
            );
            if role == "admin" {
                html.push_str(&flag_box("SQL Injection", flags::SQLI));
            }
            html.push_str("<p><a href=\"/dashboard\">Go to dashboard</a></p></div>");
            send(
                req,
                200,
                "text/html; charset=utf-8",
                page("Login", &html),
                &[("Set-Cookie", format!("session={uname}; Path=/"))],
            );
        }
        Ok(_) => {
            let msg = format!(
                "<p class=err>Invalid credentials.</p><p class=muted>Query: <code>{}</code></p>",
                html_escape(&sql)
            );
            send(req, 401, "text/html; charset=utf-8", login_page(&msg), &[]);
        }
        Err(e) => {
            let msg = format!(
                "<p class=err>SQL error: {}</p><p class=muted>Query: <code>{}</code></p>",
                html_escape(&e.to_string()),
                html_escape(&sql)
            );
            send(req, 500, "text/html; charset=utf-8", login_page(&msg), &[]);
        }
    }
}

fn handle_dashboard(state: &Arc<AppState>, req: Request) {
    let Some(session) = cookie_value(&req, "session") else {
        return send(
            req,
            401,
            "text/html; charset=utf-8",
            page(
                "401",
                "<div class=card><h2>Not logged in</h2><p><a href=\"/login\">login</a></p></div>",
            ),
            &[],
        );
    };

    let conn = state.db.lock();
    let role: Option<String> = conn
        .query_row(
            "SELECT role FROM users WHERE username = ?1",
            params![session],
            |r| r.get(0),
        )
        .ok();
    drop(conn);

    let mut html = format!(
        "<div class=card><h2>Dashboard</h2><p>user: {}</p><p>role: {}</p>",
        html_escape(&session),
        html_escape(role.as_deref().unwrap_or("unknown"))
    );
    if role.as_deref() == Some("admin") {
        html.push_str(&flag_box("SQL Injection", flags::SQLI));
    }
    html.push_str("</div>");
    send(req, 200, "text/html; charset=utf-8", page("Dashboard", &html), &[]);
}

// ------------------------------------------------------------------ search (reflected XSS)

fn handle_search(req: Request, query: &str) {
    let q = get_param(query, "q").unwrap_or_default();

    let mut html = String::from(
        "<div class=card><h2>Search</h2><form method=get action=/search><input name=q placeholder=query> <button>Search</button></form>",
    );
    // VULNERABLE: user input echoed without escaping
    html.push_str(&format!("<p>You searched for: {q}</p>"));
    if q.to_lowercase().contains("<script") {
        html.push_str(&flag_box("Reflected XSS", flags::XSS));
    }
    html.push_str("</div>");
    send(req, 200, "text/html; charset=utf-8", page("Search", &html), &[]);
}

// ------------------------------------------------------------------ guestbook (stored XSS)

fn handle_guestbook(state: &Arc<AppState>, req: Request) {
    let conn = state.db.lock();
    let mut stmt = conn.prepare("SELECT name, message FROM guestbook ORDER BY id DESC").unwrap();
    let notes: Vec<(String, String)> = stmt
        .query_map(params![], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .filter_map(|r| r.ok())
        .collect();
    drop(stmt);
    drop(conn);

    let mut html = String::from(
        "<div class=card><h2>Guestbook</h2><form method=post action=/guestbook><input name=name placeholder=name> <input name=message placeholder=message> <button>Sign</button></form><ul>",
    );
    let mut stored_xss = false;
    for (name, message) in &notes {
        if message.to_lowercase().contains("<script") {
            stored_xss = true;
        }
        // VULNERABLE: stored values rendered without escaping
        html.push_str(&format!("<li><b>{name}</b>: {message}</li>"));
    }
    html.push_str("</ul>");
    if stored_xss {
        html.push_str(&flag_box("Stored XSS", flags::STORED_XSS));
    }
    html.push_str("</div>");
    send(req, 200, "text/html; charset=utf-8", page("Guestbook", &html), &[]);
}

fn handle_guestbook_post(state: &Arc<AppState>, mut req: Request) {
    let mut body = String::new();
    let _ = req.as_reader().read_to_string(&mut body);
    let name = get_param(&body, "name").unwrap_or_else(|| "anon".into());
    let message = get_param(&body, "message").unwrap_or_default();

    let conn = state.db.lock();
    let _ = conn.execute(
        "INSERT INTO guestbook (name, message) VALUES (?1, ?2)",
        params![name, message],
    );
    drop(conn);
    redirect(req, "/guestbook");
}

// ------------------------------------------------------------------ invoice (IDOR)

fn handle_invoice(state: &Arc<AppState>, req: Request, query: &str) {
    let id_raw = get_param(query, "id").unwrap_or_else(|| "1".into());
    let id: i64 = id_raw.trim().parse().unwrap_or(0);

    let conn = state.db.lock();
    let row: Option<(i64, String, String, i64, String)> = conn
        .query_row(
            "SELECT id, owner, item, amount, note FROM invoices WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .ok();
    drop(conn);

    let html = match row {
        Some((id, owner, item, amount, note)) => {
            let mut s = format!(
                "<div class=card><h2>Invoice #{id}</h2><p>owner: {owner}</p><p>item: {item}</p><p>amount: {amount}</p><p>note: <code>{note}</code></p>",
                id = id,
                owner = html_escape(&owner),
                item = html_escape(&item),
                amount = amount,
                note = html_escape(&note)
            );
            if note == flags::IDOR {
                s.push_str(&flag_box("IDOR", flags::IDOR));
            }
            s.push_str("</div>");
            s
        }
        None => "<div class=card><h2>Invoice not found</h2></div>".to_string(),
    };

    send(req, 200, "text/html; charset=utf-8", page("Invoice", &html), &[]);
}

// ------------------------------------------------------------------ files (path traversal)

fn handle_files(req: Request, query: &str) {
    let name = get_param(query, "name").unwrap_or_else(|| "report.txt".into());
    let base = PathBuf::from("labdata/public");
    let target = base.join(&name);

    let root = match fs::canonicalize("labdata") {
        Ok(p) => p,
        Err(e) => {
            return send(
                req,
                500,
                "text/plain; charset=utf-8",
                format!("labdata directory missing: {e}\n"),
                &[],
            )
        }
    };

    let canon = match fs::canonicalize(&target) {
        Ok(p) => p,
        Err(_) => {
            return send(
                req,
                404,
                "text/plain; charset=utf-8",
                format!("file not found: {name}\n"),
                &[],
            )
        }
    };

    // Only files inside labdata/ may be read. This keeps the challenge safe
    // while still allowing ../ traversal inside the lab folder.
    if !canon.starts_with(&root) {
        return send(
            req,
            403,
            "text/plain; charset=utf-8",
            "403 - path outside labdata/ is not allowed\n".into(),
            &[],
        );
    }

    match fs::read_to_string(&canon) {
        Ok(content) => send(req, 200, "text/plain; charset=utf-8", content, &[]),
        Err(e) => send(
            req,
            404,
            "text/plain; charset=utf-8",
            format!("cannot read file: {e}\n"),
            &[],
        ),
    }
}

// ------------------------------------------------------------------ admin (broken access control)

fn handle_admin(req: Request) {
    let role = cookie_value(&req, "role").unwrap_or_default();
    if role == "admin" {
        let html = format!(
            "<div class=card><h2>Admin panel</h2><p>Welcome, administrator.</p>{}</div>",
            flag_box("Broken Access Control", flags::ADMIN_COOKIE)
        );
        send(req, 200, "text/html; charset=utf-8", page("Admin", &html), &[]);
    } else {
        let html = "<div class=card><h2>403 - admins only</h2><p class=muted>The gate checks the <code>role</code> cookie. Can you become admin?</p></div>";
        send(req, 403, "text/html; charset=utf-8", page("403", html), &[]);
    }
}

// ------------------------------------------------------------------ ping (simulated command injection)

fn handle_ping(req: Request, query: &str) {
    let host = get_param(query, "host").unwrap_or_default();
    let mut out = format!(
        "PING {} (simulated) 56(84) bytes of data.\n64 bytes from {}: icmp_seq=1 ttl=64 time=0.041 ms\n",
        host, host
    );

    let lower = host.to_lowercase();
    let injected = lower.contains(';')
        || lower.contains('&')
        || lower.contains('|')
        || lower.contains('`')
        || lower.contains("$(");

    if injected {
        out.push_str("\n[SIMULATED SHELL OUTPUT]\n$ cat /etc/passwd | head -2\nroot:x:0:0:root:/root:/bin/sh\n");
        out.push_str(flags::CMDI);
        out.push('\n');
    }

    let html = format!(
        "<div class=card><h2>Ping</h2><form method=get action=/ping><input name=host placeholder=host> <button>Ping</button></form><pre>{}</pre><p class=muted>This challenge is simulated: no shell is executed.</p></div>",
        html_escape(&out)
    );
    send(req, 200, "text/html; charset=utf-8", page("Ping", &html), &[]);
}

// ------------------------------------------------------------------ otp (no rate limit)

fn otp_page(msg: &str) -> String {
    format!(
        r#"<div class=card><h2>OTP verification</h2><p class=muted>Enter the 3-digit code.</p>{msg}
<form method=post action=/otp><input name=code placeholder=code> <button>Verify</button></form>
<p class=muted>Requests are unlimited — no lockout, no delay.</p></div>"#,
        msg = msg
    )
}

fn handle_otp(state: &Arc<AppState>, mut req: Request) {
    let mut body = String::new();
    let _ = req.as_reader().read_to_string(&mut body);
    let code = get_param(&body, "code").unwrap_or_default();

    let expected = state.otp.lock().clone();
    if code.trim() == expected {
        let html = format!(
            "<div class=card><h2>Code accepted ✔</h2>{}</div>",
            flag_box("No Rate Limit", flags::OTP)
        );
        send(req, 200, "text/html; charset=utf-8", page("OTP", &html), &[]);
    } else {
        send(
            req,
            401,
            "text/html; charset=utf-8",
            otp_page("<p class=err>Wrong code.</p>"),
            &[],
        );
    }
}
