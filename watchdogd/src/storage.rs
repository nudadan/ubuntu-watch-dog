//! Lightweight SQLite 3 storage wrapper loaded dynamically from `libsqlite3.so.0`.
//!
//! Avoids compile-time C library header dependencies while providing full ACID
//! SQLite WAL persistence for firewall rules, connection history, settings, and GeoIP cache.

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::path::Path;
use std::sync::Mutex;

use anyhow::{anyhow, Result};
use libloading::{Library, Symbol};

use crate::models::{
    AiAnalysis, AppSummary, ConnectionEvent, DaemonConfig, Direction, FirewallRule, GeoInfo,
    Verdict,
};

const SQLITE_OK: c_int = 0;
const SQLITE_ROW: c_int = 100;
const SQLITE_DONE: c_int = 101;
const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;
const SQLITE_OPEN_FULLMUTEX: c_int = 0x0001_0000;

type Sqlite3Db = c_void;
type Sqlite3Stmt = c_void;
type DestructorFn = Option<unsafe extern "C" fn(*mut c_void)>;

// SQLITE_TRANSIENT = (void(*)(void*))-1
fn sqlite_transient() -> DestructorFn {
    unsafe { std::mem::transmute::<isize, DestructorFn>(-1) }
}

struct SqliteApi {
    _lib: Library,
    open_v2: unsafe extern "C" fn(*const c_char, *mut *mut Sqlite3Db, c_int, *const c_char) -> c_int,
    close: unsafe extern "C" fn(*mut Sqlite3Db) -> c_int,
    exec: unsafe extern "C" fn(
        *mut Sqlite3Db,
        *const c_char,
        *mut c_void,
        *mut c_void,
        *mut *mut c_char,
    ) -> c_int,
    prepare_v2: unsafe extern "C" fn(
        *mut Sqlite3Db,
        *const c_char,
        c_int,
        *mut *mut Sqlite3Stmt,
        *mut *const c_char,
    ) -> c_int,
    bind_text: unsafe extern "C" fn(
        *mut Sqlite3Stmt,
        c_int,
        *const c_char,
        c_int,
        DestructorFn,
    ) -> c_int,
    bind_int64: unsafe extern "C" fn(*mut Sqlite3Stmt, c_int, i64) -> c_int,
    step: unsafe extern "C" fn(*mut Sqlite3Stmt) -> c_int,
    column_text: unsafe extern "C" fn(*mut Sqlite3Stmt, c_int) -> *const u8,
    column_int64: unsafe extern "C" fn(*mut Sqlite3Stmt, c_int) -> i64,
    finalize: unsafe extern "C" fn(*mut Sqlite3Stmt) -> c_int,
    errmsg: unsafe extern "C" fn(*mut Sqlite3Db) -> *const c_char,
    free: unsafe extern "C" fn(*mut c_void),
}

impl SqliteApi {
    fn load() -> Result<Self> {
        let candidates = [
            "libsqlite3.so.0",
            "/usr/lib/x86_64-linux-gnu/libsqlite3.so.0",
            "/usr/lib/aarch64-linux-gnu/libsqlite3.so.0",
            "libsqlite3.so",
        ];
        let mut loaded = None;
        for name in candidates {
            if let Ok(lib) = unsafe { Library::new(name) } {
                loaded = Some(lib);
                break;
            }
        }
        let lib = loaded.ok_or_else(|| anyhow!("Could not load libsqlite3.so.0"))?;

        unsafe {
            let open_v2: Symbol<
                unsafe extern "C" fn(*const c_char, *mut *mut Sqlite3Db, c_int, *const c_char) -> c_int,
            > = lib.get(b"sqlite3_open_v2")?;
            let close: Symbol<unsafe extern "C" fn(*mut Sqlite3Db) -> c_int> =
                lib.get(b"sqlite3_close")?;
            let exec: Symbol<
                unsafe extern "C" fn(
                    *mut Sqlite3Db,
                    *const c_char,
                    *mut c_void,
                    *mut c_void,
                    *mut *mut c_char,
                ) -> c_int,
            > = lib.get(b"sqlite3_exec")?;
            let prepare_v2: Symbol<
                unsafe extern "C" fn(
                    *mut Sqlite3Db,
                    *const c_char,
                    c_int,
                    *mut *mut Sqlite3Stmt,
                    *mut *const c_char,
                ) -> c_int,
            > = lib.get(b"sqlite3_prepare_v2")?;
            let bind_text: Symbol<
                unsafe extern "C" fn(
                    *mut Sqlite3Stmt,
                    c_int,
                    *const c_char,
                    c_int,
                    DestructorFn,
                ) -> c_int,
            > = lib.get(b"sqlite3_bind_text")?;
            let bind_int64: Symbol<unsafe extern "C" fn(*mut Sqlite3Stmt, c_int, i64) -> c_int> =
                lib.get(b"sqlite3_bind_int64")?;
            let step: Symbol<unsafe extern "C" fn(*mut Sqlite3Stmt) -> c_int> =
                lib.get(b"sqlite3_step")?;
            let column_text: Symbol<unsafe extern "C" fn(*mut Sqlite3Stmt, c_int) -> *const u8> =
                lib.get(b"sqlite3_column_text")?;
            let column_int64: Symbol<unsafe extern "C" fn(*mut Sqlite3Stmt, c_int) -> i64> =
                lib.get(b"sqlite3_column_int64")?;
            let finalize: Symbol<unsafe extern "C" fn(*mut Sqlite3Stmt) -> c_int> =
                lib.get(b"sqlite3_finalize")?;
            let errmsg: Symbol<unsafe extern "C" fn(*mut Sqlite3Db) -> *const c_char> =
                lib.get(b"sqlite3_errmsg")?;
            let free: Symbol<unsafe extern "C" fn(*mut c_void)> = lib.get(b"sqlite3_free")?;

            let api = SqliteApi {
                open_v2: *open_v2,
                close: *close,
                exec: *exec,
                prepare_v2: *prepare_v2,
                bind_text: *bind_text,
                bind_int64: *bind_int64,
                step: *step,
                column_text: *column_text,
                column_int64: *column_int64,
                finalize: *finalize,
                errmsg: *errmsg,
                free: *free,
                _lib: lib,
            };
            Ok(api)
        }
    }
}

struct DbHandle {
    api: SqliteApi,
    db: *mut Sqlite3Db,
}

unsafe impl Send for DbHandle {}

impl DbHandle {
    fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let api = SqliteApi::load()?;
        let c_path = CString::new(path.to_string_lossy().as_bytes())?;
        let mut db: *mut Sqlite3Db = std::ptr::null_mut();
        let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
        let rc = unsafe { (api.open_v2)(c_path.as_ptr(), &mut db, flags, std::ptr::null()) };
        if rc != SQLITE_OK || db.is_null() {
            return Err(anyhow!("sqlite3_open_v2 failed with code {rc}"));
        }
        let handle = Self { api, db };
        handle.exec_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA busy_timeout=5000;
             CREATE TABLE IF NOT EXISTS rules (
                 id TEXT PRIMARY KEY,
                 json TEXT NOT NULL,
                 priority INTEGER NOT NULL,
                 created_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS events (
                 id TEXT PRIMARY KEY,
                 timestamp INTEGER NOT NULL,
                 direction TEXT NOT NULL,
                 verdict TEXT NOT NULL,
                 process_name TEXT NOT NULL,
                 exe_path TEXT NOT NULL,
                 package_name TEXT,
                 dst_ip TEXT NOT NULL,
                 hostname TEXT,
                 dst_port INTEGER NOT NULL,
                 search_blob TEXT NOT NULL,
                 json TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp DESC);
             CREATE INDEX IF NOT EXISTS idx_events_exe ON events(exe_path);
             CREATE INDEX IF NOT EXISTS idx_events_verdict ON events(verdict);
             CREATE TABLE IF NOT EXISTS geo_cache (
                 ip TEXT PRIMARY KEY,
                 json TEXT NOT NULL,
                 updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS threat_indicators (
                 indicator TEXT PRIMARY KEY,
                 kind TEXT NOT NULL,
                 feed TEXT NOT NULL,
                 category TEXT NOT NULL,
                 severity TEXT NOT NULL,
                 updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS ai_cache (
                 cache_key TEXT PRIMARY KEY,
                 json TEXT NOT NULL,
                 updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS settings (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );",
        )?;
        Ok(handle)
    }

    fn last_error(&self) -> String {
        unsafe {
            let ptr = (self.api.errmsg)(self.db);
            if ptr.is_null() {
                "unknown sqlite error".to_string()
            } else {
                CStr::from_ptr(ptr).to_string_lossy().into_owned()
            }
        }
    }

    fn exec_batch(&self, sql: &str) -> Result<()> {
        let c_sql = CString::new(sql)?;
        let mut err_ptr: *mut c_char = std::ptr::null_mut();
        let rc = unsafe {
            (self.api.exec)(
                self.db,
                c_sql.as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut err_ptr,
            )
        };
        if rc != SQLITE_OK {
            let msg = if !err_ptr.is_null() {
                let s = unsafe { CStr::from_ptr(err_ptr) }
                    .to_string_lossy()
                    .into_owned();
                unsafe { (self.api.free)(err_ptr as *mut c_void) };
                s
            } else {
                self.last_error()
            };
            return Err(anyhow!("SQLite exec error ({rc}): {msg}"));
        }
        Ok(())
    }

    fn prepare(&self, sql: &str) -> Result<*mut Sqlite3Stmt> {
        let c_sql = CString::new(sql)?;
        let mut stmt: *mut Sqlite3Stmt = std::ptr::null_mut();
        let rc = unsafe {
            (self.api.prepare_v2)(self.db, c_sql.as_ptr(), -1, &mut stmt, std::ptr::null_mut())
        };
        if rc != SQLITE_OK || stmt.is_null() {
            return Err(anyhow!("SQLite prepare failed: {}", self.last_error()));
        }
        Ok(stmt)
    }

    fn bind_str(&self, stmt: *mut Sqlite3Stmt, idx: c_int, val: &str) -> Result<()> {
        let rc = unsafe {
            (self.api.bind_text)(
                stmt,
                idx,
                val.as_ptr() as *const c_char,
                val.len() as c_int,
                sqlite_transient(),
            )
        };
        if rc != SQLITE_OK {
            return Err(anyhow!("SQLite bind_text failed: {}", self.last_error()));
        }
        Ok(())
    }

    fn bind_i64(&self, stmt: *mut Sqlite3Stmt, idx: c_int, val: i64) -> Result<()> {
        let rc = unsafe { (self.api.bind_int64)(stmt, idx, val) };
        if rc != SQLITE_OK {
            return Err(anyhow!("SQLite bind_int64 failed: {}", self.last_error()));
        }
        Ok(())
    }

    fn col_str(&self, stmt: *mut Sqlite3Stmt, idx: c_int) -> Option<String> {
        let ptr = unsafe { (self.api.column_text)(stmt, idx) };
        if ptr.is_null() {
            None
        } else {
            Some(
                unsafe { CStr::from_ptr(ptr as *const c_char) }
                    .to_string_lossy()
                    .into_owned(),
            )
        }
    }

    fn col_i64(&self, stmt: *mut Sqlite3Stmt, idx: c_int) -> i64 {
        unsafe { (self.api.column_int64)(stmt, idx) }
    }
}

impl Drop for DbHandle {
    fn drop(&mut self) {
        unsafe {
            (self.api.close)(self.db);
        }
    }
}

pub struct Storage {
    inner: Mutex<DbHandle>,
}

impl Storage {
    pub fn open(path: &Path) -> Result<Self> {
        Ok(Self {
            inner: Mutex::new(DbHandle::open(path)?),
        })
    }

    pub fn load_rules(&self) -> Result<Vec<FirewallRule>> {
        let db = self.inner.lock().unwrap();
        let stmt = db.prepare("SELECT json FROM rules ORDER BY priority DESC, created_at ASC")?;
        let mut rules = Vec::new();
        loop {
            let rc = unsafe { (db.api.step)(stmt) };
            if rc == SQLITE_ROW {
                if let Some(json) = db.col_str(stmt, 0) {
                    if let Ok(rule) = serde_json::from_str::<FirewallRule>(&json) {
                        rules.push(rule);
                    }
                }
            } else {
                break;
            }
        }
        unsafe { (db.api.finalize)(stmt) };
        Ok(rules)
    }

    pub fn upsert_rule(&self, rule: &FirewallRule) -> Result<()> {
        let db = self.inner.lock().unwrap();
        let json = serde_json::to_string(rule)?;
        let stmt = db.prepare(
            "INSERT INTO rules (id, json, priority, created_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET json=excluded.json, priority=excluded.priority",
        )?;
        let res = (|| {
            db.bind_str(stmt, 1, &rule.id)?;
            db.bind_str(stmt, 2, &json)?;
            db.bind_i64(stmt, 3, rule.priority as i64)?;
            db.bind_i64(stmt, 4, rule.created_at)?;
            let rc = unsafe { (db.api.step)(stmt) };
            if rc != SQLITE_DONE {
                return Err(anyhow!("upsert_rule failed: {}", db.last_error()));
            }
            Ok(())
        })();
        unsafe { (db.api.finalize)(stmt) };
        res
    }

    pub fn delete_rule(&self, rule_id: &str) -> Result<()> {
        let db = self.inner.lock().unwrap();
        let stmt = db.prepare("DELETE FROM rules WHERE id = ?1")?;
        let res = (|| {
            db.bind_str(stmt, 1, rule_id)?;
            let rc = unsafe { (db.api.step)(stmt) };
            if rc != SQLITE_DONE {
                return Err(anyhow!("delete_rule failed: {}", db.last_error()));
            }
            Ok(())
        })();
        unsafe { (db.api.finalize)(stmt) };
        res
    }

    pub fn insert_event(&self, event: &ConnectionEvent) -> Result<()> {
        let db = self.inner.lock().unwrap();
        let json = serde_json::to_string(event)?;
        let verdict_str = match event.verdict {
            Verdict::Allow => "allow",
            Verdict::Deny => "deny",
        };
        let search_blob = format!(
            "{} {} {} {} {} {} {} {} {}",
            event.process.name,
            event.process.exe_path,
            event.process.package_name.as_deref().unwrap_or(""),
            event.src_ip,
            event.dst_ip,
            event.hostname.as_deref().unwrap_or(""),
            event.dst_port,
            event.geo.org.as_deref().unwrap_or(""),
            event.geo.country.as_deref().unwrap_or(""),
        )
        .to_lowercase();

        let stmt = db.prepare(
            "INSERT OR REPLACE INTO events
             (id, timestamp, direction, verdict, process_name, exe_path, package_name, dst_ip, hostname, dst_port, search_blob, json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )?;
        let res = (|| {
            db.bind_str(stmt, 1, &event.id)?;
            db.bind_i64(stmt, 2, event.timestamp)?;
            db.bind_str(stmt, 3, event.direction.as_str())?;
            db.bind_str(stmt, 4, verdict_str)?;
            db.bind_str(stmt, 5, &event.process.name)?;
            db.bind_str(stmt, 6, &event.process.exe_path)?;
            db.bind_str(stmt, 7, event.process.package_name.as_deref().unwrap_or(""))?;
            db.bind_str(stmt, 8, &event.dst_ip)?;
            db.bind_str(stmt, 9, event.hostname.as_deref().unwrap_or(""))?;
            db.bind_i64(stmt, 10, event.dst_port as i64)?;
            db.bind_str(stmt, 11, &search_blob)?;
            db.bind_str(stmt, 12, &json)?;
            let rc = unsafe { (db.api.step)(stmt) };
            if rc != SQLITE_DONE {
                return Err(anyhow!("insert_event failed: {}", db.last_error()));
            }
            Ok(())
        })();
        unsafe { (db.api.finalize)(stmt) };
        res
    }

    pub fn prune_old_events(&self, keep_max: i64) -> Result<()> {
        let db = self.inner.lock().unwrap();
        let sql = format!(
            "DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY timestamp DESC LIMIT {keep_max})"
        );
        db.exec_batch(&sql)
    }

    pub fn clear_events(&self) -> Result<()> {
        let db = self.inner.lock().unwrap();
        db.exec_batch("DELETE FROM events")
    }

    pub fn query_events(
        &self,
        limit: usize,
        search: Option<&str>,
        verdict: Option<Verdict>,
        direction: Option<Direction>,
    ) -> Result<Vec<ConnectionEvent>> {
        let db = self.inner.lock().unwrap();
        let mut clauses = Vec::new();
        let mut binds: Vec<String> = Vec::new();

        if let Some(q) = search.map(|s| s.trim()).filter(|s| !s.is_empty()) {
            binds.push(format!("%{}%", q.to_lowercase()));
            clauses.push(format!("search_blob LIKE ?{}", binds.len()));
        }
        if let Some(v) = verdict {
            binds.push(match v {
                Verdict::Allow => "allow".to_string(),
                Verdict::Deny => "deny".to_string(),
            });
            clauses.push(format!("verdict = ?{}", binds.len()));
        }
        if let Some(d) = direction {
            binds.push(d.as_str().to_string());
            clauses.push(format!("direction = ?{}", binds.len()));
        }

        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };
        let clamped_limit = limit.clamp(1, 2000);
        let sql = format!(
            "SELECT json FROM events {where_sql} ORDER BY timestamp DESC LIMIT {clamped_limit}"
        );

        let stmt = db.prepare(&sql)?;
        for (i, val) in binds.iter().enumerate() {
            db.bind_str(stmt, (i + 1) as c_int, val)?;
        }

        let mut events = Vec::new();
        loop {
            let rc = unsafe { (db.api.step)(stmt) };
            if rc == SQLITE_ROW {
                if let Some(json) = db.col_str(stmt, 0) {
                    if let Ok(ev) = serde_json::from_str::<ConnectionEvent>(&json) {
                        events.push(ev);
                    }
                }
            } else {
                break;
            }
        }
        unsafe { (db.api.finalize)(stmt) };
        Ok(events)
    }

    pub fn query_app_summary(&self) -> Result<Vec<AppSummary>> {
        let db = self.inner.lock().unwrap();
        let stmt = db.prepare(
            "SELECT
                exe_path,
                process_name,
                MAX(package_name),
                COUNT(*) as total,
                SUM(CASE WHEN verdict='allow' THEN 1 ELSE 0 END) as allowed,
                SUM(CASE WHEN verdict='deny' THEN 1 ELSE 0 END) as denied,
                COUNT(DISTINCT CASE WHEN hostname != '' THEN hostname ELSE dst_ip END) as hosts,
                MAX(timestamp) as last_seen
             FROM events
             GROUP BY exe_path, process_name
             ORDER BY total DESC, last_seen DESC
             LIMIT 300",
        )?;
        let mut apps = Vec::new();
        loop {
            let rc = unsafe { (db.api.step)(stmt) };
            if rc == SQLITE_ROW {
                let pkg = db.col_str(stmt, 2).filter(|s| !s.is_empty());
                apps.push(AppSummary {
                    exe_path: db.col_str(stmt, 0).unwrap_or_default(),
                    process_name: db.col_str(stmt, 1).unwrap_or_default(),
                    package_name: pkg,
                    total_connections: db.col_i64(stmt, 3).max(0) as u64,
                    allowed_count: db.col_i64(stmt, 4).max(0) as u64,
                    denied_count: db.col_i64(stmt, 5).max(0) as u64,
                    unique_hosts: db.col_i64(stmt, 6).max(0) as u64,
                    last_seen: db.col_i64(stmt, 7),
                });
            } else {
                break;
            }
        }
        unsafe { (db.api.finalize)(stmt) };
        Ok(apps)
    }

    pub fn load_geo_cache(&self) -> Result<Vec<GeoInfo>> {
        let db = self.inner.lock().unwrap();
        let stmt = db.prepare("SELECT json FROM geo_cache ORDER BY updated_at DESC LIMIT 4000")?;
        let mut list = Vec::new();
        loop {
            let rc = unsafe { (db.api.step)(stmt) };
            if rc == SQLITE_ROW {
                if let Some(json) = db.col_str(stmt, 0) {
                    if let Ok(info) = serde_json::from_str::<GeoInfo>(&json) {
                        list.push(info);
                    }
                }
            } else {
                break;
            }
        }
        unsafe { (db.api.finalize)(stmt) };
        Ok(list)
    }

    pub fn upsert_geo_cache(&self, info: &GeoInfo, now: i64) -> Result<()> {
        let db = self.inner.lock().unwrap();
        let json = serde_json::to_string(info)?;
        let stmt = db.prepare(
            "INSERT INTO geo_cache (ip, json, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(ip) DO UPDATE SET json=excluded.json, updated_at=excluded.updated_at",
        )?;
        let res = (|| {
            db.bind_str(stmt, 1, &info.ip)?;
            db.bind_str(stmt, 2, &json)?;
            db.bind_i64(stmt, 3, now)?;
            unsafe { (db.api.step)(stmt) };
            Ok(())
        })();
        unsafe { (db.api.finalize)(stmt) };
        res
    }

    pub fn load_config(&self) -> Option<DaemonConfig> {
        let db = self.inner.lock().unwrap();
        let stmt = db.prepare("SELECT value FROM settings WHERE key = 'daemon_config'").ok()?;
        let mut result = None;
        if unsafe { (db.api.step)(stmt) } == SQLITE_ROW {
            if let Some(json) = db.col_str(stmt, 0) {
                result = serde_json::from_str::<DaemonConfig>(&json).ok();
            }
        }
        unsafe { (db.api.finalize)(stmt) };
        result
    }

    pub fn save_config(&self, config: &DaemonConfig) -> Result<()> {
        let db = self.inner.lock().unwrap();
        let json = serde_json::to_string(config)?;
        let stmt = db.prepare(
            "INSERT INTO settings (key, value) VALUES ('daemon_config', ?1)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        )?;
        let res = (|| {
            db.bind_str(stmt, 1, &json)?;
            unsafe { (db.api.step)(stmt) };
            Ok(())
        })();
        unsafe { (db.api.finalize)(stmt) };
        res
    }

    pub fn load_setting(&self, key: &str) -> Option<String> {
        let db = self.inner.lock().unwrap();
        let stmt = db
            .prepare("SELECT value FROM settings WHERE key = ?1")
            .ok()?;
        let mut result = None;
        if db.bind_str(stmt, 1, key).is_ok() && unsafe { (db.api.step)(stmt) } == SQLITE_ROW {
            result = db.col_str(stmt, 0);
        }
        unsafe { (db.api.finalize)(stmt) };
        result
    }

    pub fn save_setting(&self, key: &str, value: &str) -> Result<()> {
        let db = self.inner.lock().unwrap();
        let stmt = db.prepare(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        )?;
        let res = (|| {
            db.bind_str(stmt, 1, key)?;
            db.bind_str(stmt, 2, value)?;
            unsafe { (db.api.step)(stmt) };
            Ok(())
        })();
        unsafe { (db.api.finalize)(stmt) };
        res
    }

    pub fn replace_threat_indicators(
        &self,
        items: &[(String, String, String, String, String)],
        now: i64,
    ) -> Result<()> {
        let db = self.inner.lock().unwrap();
        // Fast batch SQL insert inside a single atomic transaction
        db.exec_batch("BEGIN TRANSACTION; DELETE FROM threat_indicators;")?;
        let mut sql = String::with_capacity(64 * 1024);
        let mut count = 0usize;
        for (indicator, kind, feed, category, severity) in items {
            if count == 0 {
                sql.push_str(
                    "INSERT OR REPLACE INTO threat_indicators (indicator, kind, feed, category, severity, updated_at) VALUES ",
                );
            } else {
                sql.push(',');
            }
            sql.push_str(&format!(
                "('{}','{}','{}','{}','{}',{})",
                sql_escape(indicator),
                sql_escape(kind),
                sql_escape(feed),
                sql_escape(category),
                sql_escape(severity),
                now
            ));
            count += 1;
            if count >= 400 {
                sql.push(';');
                if let Err(e) = db.exec_batch(&sql) {
                    let _ = db.exec_batch("ROLLBACK;");
                    return Err(e);
                }
                sql.clear();
                count = 0;
            }
        }
        if count > 0 {
            sql.push(';');
            if let Err(e) = db.exec_batch(&sql) {
                let _ = db.exec_batch("ROLLBACK;");
                return Err(e);
            }
        }
        db.exec_batch("COMMIT;")?;
        Ok(())
    }

    pub fn load_threat_indicators(&self) -> Result<Vec<(String, String, String, String, String)>> {
        let db = self.inner.lock().unwrap();
        let stmt = db.prepare(
            "SELECT indicator, kind, feed, category, severity FROM threat_indicators LIMIT 150000",
        )?;
        let mut out = Vec::new();
        loop {
            let rc = unsafe { (db.api.step)(stmt) };
            if rc == SQLITE_ROW {
                out.push((
                    db.col_str(stmt, 0).unwrap_or_default(),
                    db.col_str(stmt, 1).unwrap_or_default(),
                    db.col_str(stmt, 2).unwrap_or_default(),
                    db.col_str(stmt, 3).unwrap_or_default(),
                    db.col_str(stmt, 4).unwrap_or_default(),
                ));
            } else {
                break;
            }
        }
        unsafe { (db.api.finalize)(stmt) };
        Ok(out)
    }

    pub fn load_ai_cache(&self) -> Result<Vec<(String, AiAnalysis)>> {
        let db = self.inner.lock().unwrap();
        let stmt = db.prepare("SELECT cache_key, json FROM ai_cache ORDER BY updated_at DESC LIMIT 2000")?;
        let mut out = Vec::new();
        loop {
            let rc = unsafe { (db.api.step)(stmt) };
            if rc == SQLITE_ROW {
                if let (Some(k), Some(j)) = (db.col_str(stmt, 0), db.col_str(stmt, 1)) {
                    if let Ok(a) = serde_json::from_str::<AiAnalysis>(&j) {
                        out.push((k, a));
                    }
                }
            } else {
                break;
            }
        }
        unsafe { (db.api.finalize)(stmt) };
        Ok(out)
    }

    pub fn upsert_ai_cache(&self, cache_key: &str, analysis: &AiAnalysis, now: i64) -> Result<()> {
        let db = self.inner.lock().unwrap();
        let json = serde_json::to_string(analysis)?;
        let stmt = db.prepare(
            "INSERT INTO ai_cache (cache_key, json, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(cache_key) DO UPDATE SET json=excluded.json, updated_at=excluded.updated_at",
        )?;
        let res = (|| {
            db.bind_str(stmt, 1, cache_key)?;
            db.bind_str(stmt, 2, &json)?;
            db.bind_i64(stmt, 3, now)?;
            unsafe { (db.api.step)(stmt) };
            Ok(())
        })();
        unsafe { (db.api.finalize)(stmt) };
        res
    }
}

fn sql_escape(s: &str) -> String {
    s.replace('\'', "''")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Protocol, RiskLevel, RuleDirection, RuleDuration, RuleScope};

    #[test]
    fn test_sqlite_roundtrip() {
        let tmp = std::env::temp_dir().join(format!("watchdog_test_{}.db", uuid::Uuid::new_v4()));
        let store = Storage::open(&tmp).expect("open sqlite db");

        let rule = FirewallRule {
            id: "rule-1".into(),
            name: "Allow curl to example.com".into(),
            enabled: true,
            action: Verdict::Allow,
            duration: RuleDuration::Always,
            direction: RuleDirection::Outbound,
            scope: RuleScope::AppHostPort,
            exe_path: Some("/usr/bin/curl".into()),
            process_name: Some("curl".into()),
            dest_host: Some("example.com".into()),
            dest_ip: None,
            dest_port: Some(443),
            protocol: Some("tcp".into()),
            uid: Some(1000),
            priority: 100,
            created_at: 1700000000,
            hit_count: 1,
            last_hit_at: Some(1700000000),
            notes: "test".into(),
        };
        store.upsert_rule(&rule).expect("upsert rule");
        let rules = store.load_rules().expect("load rules");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].name, "Allow curl to example.com");

        let ev = ConnectionEvent {
            id: "ev-1".into(),
            timestamp: 1700000001,
            timestamp_iso: "2026-12-31T00:00:01Z".into(),
            direction: Direction::Outbound,
            protocol: Protocol::Tcp,
            protocol_name: "tcp".into(),
            ip_version: 4,
            src_ip: "192.168.1.5".into(),
            src_port: 51000,
            dst_ip: "93.184.216.34".into(),
            dst_port: 443,
            interface: "eth0".into(),
            service_name: Some("https".into()),
            hostname: Some("example.com".into()),
            hostname_source: Some("dns_cache".into()),
            tls_sni: None,
            reverse_dns: None,
            geo: GeoInfo::default(),
            process: Default::default(),
            risk_level: RiskLevel::Low,
            risk_reasons: vec![],
            threat_intel: Default::default(),
            ai_analysis: None,
            verdict: Verdict::Allow,
            verdict_reason: "rule:rule-1".into(),
            matched_rule_id: Some("rule-1".into()),
            packet_len: 60,
        };
        store.insert_event(&ev).expect("insert event");
        let events = store
            .query_events(10, Some("example"), Some(Verdict::Allow), Some(Direction::Outbound))
            .expect("query events");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].id, "ev-1");

        let _ = std::fs::remove_file(&tmp);
    }
}
