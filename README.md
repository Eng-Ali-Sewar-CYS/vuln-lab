# vuln-lab

[![CI](https://github.com/Eng-Ali-Sewar-CYS/vuln-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/Eng-Ali-Sewar-CYS/vuln-lab/actions)
![Rust](https://img.shields.io/badge/rust-stable-orange)
![License](https://img.shields.io/badge/license-MIT-blue)
![Difficulty](https://img.shields.io/badge/difficulty-beginner%20→%20intermediate-yellow)

A deliberately vulnerable web application written in Rust with **8 OWASP-style challenges**. Each challenge reveals a flag `FLAG{...}` when you exploit it, and each one maps to a fix you can read in `writeups/WRITEUPS.md`.

> **Warning:** this application is intentionally insecure. Run it locally (it binds to `127.0.0.1` by default) and never expose it to the internet.

## Challenges

| # | Challenge | Endpoint | Vulnerability |
|---|---|---|---|
| 1 | SQL Injection | `/login` | String-built SQL query → auth bypass |
| 2 | Reflected XSS | `/search?q=` | Input echoed without escaping |
| 3 | Stored XSS | `/guestbook` | Messages stored and rendered raw |
| 4 | IDOR | `/invoice?id=` | No ownership check on invoice id |
| 5 | Path Traversal | `/files?name=` | `../` escapes the public folder |
| 6 | Broken Access Control | `/admin` | Trusts a client-side `role` cookie |
| 7 | Command Injection (simulated) | `/ping?host=` | Shell metacharacters accepted |
| 8 | No Rate Limit | `/otp` | 3-digit OTP, unlimited attempts |

Every challenge is deliberately small (a handful of lines) so you can read the source (`src/handlers.rs`) next to the exploit and see exactly why it works.

## Run it

```bash
git clone https://github.com/Eng-Ali-Sewar-CYS/vuln-lab.git
cd vuln-lab
cargo run --release
# vuln-lab 0.1.0 listening on http://127.0.0.1:8080
```

Options:

```
vuln-lab [OPTIONS]

  -p, --port <PORT>   Port to listen on [default: 8080]
      --host <HOST>   Bind address [default: 127.0.0.1]
```

Or with Docker:

```bash
docker build -t vuln-lab .
docker run --rm -p 127.0.0.1:8080:8080 vuln-lab
```

## Quick tour with curl

```bash
# 1. SQLi — auth bypass
curl -s -X POST http://127.0.0.1:8080/login \
  --data-urlencode "username=' OR role='admin' -- " --data "password=x"

# 2. Reflected XSS
curl -s "http://127.0.0.1:8080/search?q=%3Cscript%3Ealert(1)%3C/script%3E"

# 4. IDOR — invoice 3 belongs to admin
curl -s "http://127.0.0.1:8080/invoice?id=3"

# 5. Path traversal
curl -s "http://127.0.0.1:8080/files?name=../flag.txt"

# 6. Cookie tampering
curl -s -H "Cookie: role=admin" http://127.0.0.1:8080/admin
```

Full step-by-step solutions (with the fix for each bug) are in [`writeups/WRITEUPS.md`](writeups/WRITEUPS.md).

## Design

- **Single binary** — `tiny_http` server + `rusqlite` in-memory SQLite, no external services.
- **No framework magic** — routing is a single `match` on `(method, path)` in `src/handlers.rs`, so every vulnerability is one function away from its route.
- **Safe by accident, not by design (except where it matters)** — the traversal challenge canonicalises paths and refuses anything outside `labdata/`, and the command-injection challenge is *simulated* (no shell is ever executed).
- **Deterministic seed data** — users `ali/123456` and `admin/…`, three invoices (the third holds the IDOR flag), one guestbook message.

```
src/
├── main.rs      # clap CLI, server loop, labdata setup, OTP generation
├── handlers.rs  # all 8 challenge handlers + HTML
├── db.rs        # schema + seed data
├── flags.rs     # the 8 flags
└── util.rs      # url_decode, html_escape, query/cookie parsing
```

## Tests

Use the current stable Rust toolchain and Python 3 (the smoke tests use local fixtures only).

```bash
cargo test --locked
cargo build --locked --release
python3 tests/smoke.py target/release/vuln-lab
```

5 unit tests: URL decoding, HTML escaping, query parsing, database seeding, and a check that the SQLi payload really returns the admin row.

## License

MIT
