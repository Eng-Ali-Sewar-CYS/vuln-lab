//! In-memory SQLite database with the lab seed data.

use rusqlite::{params, Connection};

use crate::flags;

pub fn init() -> Connection {
    let conn = Connection::open_in_memory().expect("open in-memory sqlite");
    conn.execute_batch(
        "CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL
         );
         CREATE TABLE invoices (
            id INTEGER PRIMARY KEY,
            owner TEXT NOT NULL,
            item TEXT NOT NULL,
            amount INTEGER NOT NULL,
            note TEXT NOT NULL
         );
         CREATE TABLE guestbook (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            message TEXT NOT NULL
         );
         INSERT INTO users (username, password, role) VALUES ('ali', '123456', 'user');
         INSERT INTO users (username, password, role) VALUES ('admin', 'S3cr3t!Passw0rd#2026', 'admin');
         INSERT INTO invoices (owner, item, amount, note) VALUES ('ali', 'Brake pads', 40, 'paid');
         INSERT INTO invoices (owner, item, amount, note) VALUES ('ali', 'Oil filter', 15, 'paid');",
    )
    .expect("create schema");

    conn.execute(
        "INSERT INTO invoices (owner, item, amount, note) VALUES (?1, 'Monthly salary', 9999, ?2)",
        params!["admin", flags::IDOR],
    )
    .expect("seed idor invoice");

    conn.execute(
        "INSERT INTO guestbook (name, message) VALUES ('ali', 'Welcome to the guestbook!')",
        rusqlite::params![],
    )
    .expect("seed guestbook");

    conn
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeds_expected_rows() {
        let conn = init();
        let users: i64 = conn.query_row("SELECT COUNT(*) FROM users", rusqlite::params![], |r| r.get(0)).unwrap();
        let invoices: i64 = conn.query_row("SELECT COUNT(*) FROM invoices", rusqlite::params![], |r| r.get(0)).unwrap();
        assert_eq!(users, 2);
        assert_eq!(invoices, 3);
    }

    #[test]
    fn sql_injection_payload_returns_admin_row() {
        let conn = init();
        let username = "' OR role='admin' -- ";
        let password = "x";
        let sql = format!(
            "SELECT username, role FROM users WHERE username = '{}' AND password = '{}'",
            username, password
        );
        let mut stmt = conn.prepare(&sql).unwrap();
        let rows: Vec<(String, String)> = stmt
            .query_map(rusqlite::params![], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .filter_map(|r| r.ok())
            .collect();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "admin");
    }
}
