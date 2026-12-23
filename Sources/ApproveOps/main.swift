import CryptoKit
import Darwin
import Foundation

let usage = """
  approveops keygen ABSOLUTE_PRIVATE_FILE
  approveops init ABSOLUTE_STORE MAKER_PUBLIC CHECKER_PUBLIC
  approveops propose KEY GATE COLLECTION NAME BODY
  approveops inspect MAKER_PUBLIC GATE < proposal
  approveops approve KEY GATE MAKER_PUBLIC TTL_SECONDS PROPOSAL_FILE
  approveops refuse|withdraw KEY GATE PROPOSAL_ID REASON
  approveops run KEY GATE PROPOSAL_ID COLLECTION NAME BODY
  approveops submit STORE < signed_request
  approveops audit STORE [PROPOSAL_ID]
  approveops read STORE COLLECTION NAME
  """

func emit<T: Encodable>(_ value: T, to file: FileHandle = .standardOutput) throws {
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
  let data = try encoder.encode(value)
  // Keep terminal control and bidirectional formatting characters visible.
  var output = ""
  for unit in String(decoding: data, as: UTF8.self).utf16 {
    if (32...126).contains(unit) {
      output.unicodeScalars.append(UnicodeScalar(UInt8(unit)))
    } else {
      output += String(format: "\\u%04x", unit)
    }
  }
  try file.write(contentsOf: Data((output + "\n").utf8))
}

func readInput(_ input: FileHandle = .standardInput) throws -> Data {
  var data = Data()
  while data.count <= 65536 {
    guard let chunk = try input.read(upToCount: 65537 - data.count),
      !chunk.isEmpty
    else { break }
    data.append(chunk)
  }
  return data
}

func externalPath(_ path: String) throws {
  let url = URL(fileURLWithPath: path).standardizedFileURL
  let parent = url.deletingLastPathComponent().resolvingSymlinksInPath().path
  let cwd = FileManager.default.currentDirectoryPath
  guard path.hasPrefix("/"), parent != cwd, !parent.hasPrefix(cwd + "/") else {
    throw Problem("use_absolute_path_outside_working_directory")
  }
}

func generate(_ path: String) throws {
  try externalPath(path)
  let key = Signer()
  let fd = open(path, O_CREAT | O_WRONLY | O_EXCL | O_NOFOLLOW, 0o600)
  guard fd >= 0 else { throw Problem("cannot_create_key") }
  let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
  try file.write(contentsOf: key.rawRepresentation)
  try file.close()
  print(key.publicKey.rawRepresentation.base64EncodedString())
}

func load(_ path: String) throws -> Signer {
  let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
  guard fd >= 0 else { throw Problem("key_unavailable") }
  defer { close(fd) }
  var info = stat()
  guard fstat(fd, &info) == 0, info.st_uid == geteuid(), info.st_mode & S_IFMT == S_IFREG,
    info.st_mode & 0o077 == 0, info.st_size == 32
  else { throw Problem("private_key_required") }
  return try Signer(
    rawRepresentation: FileHandle(fileDescriptor: fd, closeOnDealloc: false).readToEnd() ?? Data())
}

struct Review: Encodable {
  let gate: String
  let id: String
  let operation: String
  let collection: String
  let name: String
  let body: String
  let bytes: Int
}

func inspect(_ maker: String, _ gate: String, _ input: FileHandle) throws -> Review {
  let data = try readInput(input)
  guard data.count <= 65536 else { throw Problem("request_too_large") }
  let proposal = try Request(data: data)
  guard proposal.op == .propose, proposal.fields[1] == gate,
    try publicKey(maker).isValidSignature(proposal.signature, for: encode(proposal.fields))
  else { throw Problem("invalid_proposal") }
  let action = proposal.action
  return Review(
    gate: gate, id: proposal.id, operation: action[0], collection: action[1],
    name: action[2], body: action[3], bytes: action[3].utf8.count)
}

func audit(_ db: Database, _ id: String?) throws {
  let columns = [
    "seq", "time", "actor", "identity", "operation", "id", "request", "ok", "reason", "detail",
  ]
  let filter = id == nil ? "" : " WHERE id=?"
  for row in try db.query("SELECT * FROM audit" + filter + " ORDER BY seq", id.map { [$0] } ?? []) {
    try emit(Dictionary(uniqueKeysWithValues: zip(columns, row)))
  }
}

func main(_ args: [String]) throws -> Bool {
  let command = args.first ?? "help"
  let fields: [String]
  switch (command, args.count) {
  case ("help", _), ("--help", _):
    print(usage)
    return true
  case ("keygen", 2):
    try generate(args[1])
    return true
  case ("init", 4):
    let policy = try Policy(UUID().uuidString, args[2], args[3])
    try externalPath(args[1])
    guard mkdir(args[1], 0o700) == 0 else { throw Problem("cannot_create_store") }
    try Database(directory: args[1], create: true).initialize(policy)
    print(policy.gate)
    return true
  case ("inspect", 3):
    try emit(inspect(args[1], args[2], .standardInput))
    return true
  case ("submit", 2):
    let result = try Gate(db: Database(directory: args[1])).submit(readInput())
    try emit(result)
    return result.ok
  case ("audit", 2), ("audit", 3):
    try audit(Database(directory: args[1]), args.count == 3 ? args[2] : nil)
    return true
  case ("read", 4):
    let db = try Database(directory: args[1])
    guard
      let body = try db.query(
        "SELECT body FROM documents WHERE collection=? AND name=?",
        [args[2], args[3]]
      ).first?.first
    else { throw Problem("not_found") }
    try FileHandle.standardOutput.write(contentsOf: Data(body.utf8))
    return true
  case ("propose", 6):
    fields = [UUID().uuidString, "publish"] + args[3...]
  case ("run", 7):
    fields = [args[3], "publish"] + args[4...]
  case ("approve", 6):
    guard let ttl = Int64(args[4]), (1...86400).contains(ttl) else { throw Problem("invalid_ttl") }
    let proposal = try FileHandle(forReadingFrom: URL(fileURLWithPath: args[5]))
    let review = try inspect(args[3], args[2], proposal)
    try emit(review, to: .standardError)
    try FileHandle.standardError.write(
      contentsOf: Data("To approve, enter the full proposal ID: ".utf8))
    guard readLine() == review.id else { throw Problem("confirmation_mismatch") }
    fields = [review.id, String(now() + ttl)]
  case ("withdraw", 5), ("refuse", 5):
    fields = Array(args[3...])
  default: throw Problem("invalid_arguments")
  }
  let data = try Request.sign(["approveops-v1", args[2], command] + fields, using: load(args[1]))
  try FileHandle.standardOutput.write(contentsOf: data)
  return true
}

umask(0o077)
do {
  if try !main(Array(CommandLine.arguments.dropFirst())) { exit(1) }
} catch {
  try? emit(Receipt(false, (error as? Problem)?.reason ?? "io_error"))
  exit(2)
}
