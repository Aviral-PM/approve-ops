import Foundation
import SQLite3

final class Database {
  private let handle: OpaquePointer
  private static let copyText = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

  init(directory: String, create: Bool = false) throws {
    // Darwin's /var is a symlink. Resolve the directory only, leaving
    // SQLITE_OPEN_NOFOLLOW in force for the file itself.
    guard let resolved = realpath(directory, nil) else { throw Problem("store_unavailable") }
    defer { free(resolved) }
    let path = String(cString: resolved) + "/gate.sqlite"
    var attributes = stat()
    guard lstat(directory, &attributes) == 0, attributes.st_uid == geteuid(),
      attributes.st_mode & S_IFMT == S_IFDIR, attributes.st_mode & 0o077 == 0
    else { throw Problem("private_store_required") }
    var db: OpaquePointer?
    let options = SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOFOLLOW | (create ? SQLITE_OPEN_CREATE : 0)
    guard sqlite3_open_v2(path, &db, options, nil) == SQLITE_OK, let db else {
      sqlite3_close(db)
      throw Problem("store_unavailable")
    }
    handle = db
    sqlite3_busy_timeout(handle, 5000)
    try query("PRAGMA synchronous=FULL")
    try query("PRAGMA fullfsync=ON")
  }

  deinit { sqlite3_close(handle) }

  @discardableResult
  func query(_ sql: String, _ values: [String] = []) throws -> [[String]] {
    var statement: OpaquePointer?
    guard sqlite3_prepare_v2(handle, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
      throw Problem("store_error")
    }
    defer { sqlite3_finalize(statement) }
    guard sqlite3_bind_parameter_count(statement) == values.count else {
      throw Problem("store_error")
    }
    for (i, value) in values.enumerated() {
      let result = sqlite3_bind_text(
        statement, Int32(i + 1), value, Int32(value.utf8.count), Self.copyText)
      guard result == SQLITE_OK else { throw Problem("store_error") }
    }
    var rows: [[String]] = []
    while true {
      switch sqlite3_step(statement) {
      case SQLITE_ROW:
        var row: [String] = []
        for i in 0..<sqlite3_column_count(statement) {
          guard let bytes = sqlite3_column_text(statement, i) else { throw Problem("store_error") }
          let count = Int(sqlite3_column_bytes(statement, i))
          row.append(
            String(decoding: UnsafeBufferPointer(start: bytes, count: count), as: UTF8.self))
        }
        rows.append(row)
      case SQLITE_DONE: return rows
      default: throw Problem("store_error")
      }
    }
  }

  func transaction<T>(_ work: () throws -> T) throws -> T {
    try query("BEGIN IMMEDIATE")
    do {
      let result = try work()
      try query("COMMIT")
      return result
    } catch {
      _ = try? query("ROLLBACK")
      throw error
    }
  }

  func initialize(_ policy: Policy) throws {
    try transaction {
      try query("CREATE TABLE policy(gate TEXT PRIMARY KEY, maker TEXT, checker TEXT)")
      try query(
        "INSERT INTO policy VALUES(?,?,?)",
        [
          policy.gate, policy.maker.rawRepresentation.base64EncodedString(),
          policy.checker.rawRepresentation.base64EncodedString(),
        ])
      try query(
        """
        CREATE TABLE proposals(
          id TEXT PRIMARY KEY, proposal TEXT NOT NULL, approval TEXT NOT NULL DEFAULT '',
          state TEXT NOT NULL DEFAULT 'pending', detail TEXT NOT NULL DEFAULT '')
        """)
      try query(
        """
        CREATE TABLE documents(
          collection TEXT, name TEXT, body TEXT NOT NULL, proposal_id TEXT UNIQUE NOT NULL,
          PRIMARY KEY(collection, name))
        """)
      try query(
        """
        CREATE TABLE audit(
          seq INTEGER PRIMARY KEY, time INTEGER, actor TEXT, identity TEXT, operation TEXT,
          id TEXT, request TEXT, ok INTEGER, reason TEXT, detail TEXT)
        """)
      for operation in ["UPDATE", "DELETE"] {
        try query(
          """
          CREATE TRIGGER audit_\(operation) BEFORE \(operation) ON audit
          BEGIN SELECT RAISE(ABORT,'append only'); END
          """)
      }
    }
  }

  func policy() throws -> Policy {
    guard let row = try query("SELECT gate,maker,checker FROM policy").first else {
      throw Problem("uninitialized")
    }
    return try Policy(row[0], row[1], row[2])
  }
}
