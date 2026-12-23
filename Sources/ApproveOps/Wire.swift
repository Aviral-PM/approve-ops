import CryptoKit
import Foundation

typealias Signer = Curve25519.Signing.PrivateKey
typealias Verifier = Curve25519.Signing.PublicKey

struct Problem: Error {
  let reason: String
  init(_ reason: String) { self.reason = reason }
}

// A positional array has no duplicate keys, optional overrides, or numeric coercions.
// Sign and compare bytes, never Swift String equality for document text.
func encode(_ fields: [String]) throws -> Data {
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.withoutEscapingSlashes]
  return try encoder.encode(fields)
}

func digest(_ fields: [String]) throws -> String {
  SHA256.hash(data: try encode(fields)).map { String(format: "%02x", $0) }.joined()
}

func identifier(_ text: String) -> Bool {
  (1...64).contains(text.utf8.count)
    && text.utf8.allSatisfy {
      (97...122).contains($0) || (48...57).contains($0) || $0 == 45 || $0 == 95
    }
}

func validID(_ value: String) -> Bool {
  value.utf8.count == 64
    && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
}

func publicKey(_ text: String) throws -> Verifier {
  guard let bytes = Data(base64Encoded: text),
    let key = try? Verifier(rawRepresentation: bytes),
    key.rawRepresentation.base64EncodedString() == text
  else { throw Problem("invalid_public_key") }
  return key
}

struct Policy {
  let gate: String
  let maker: Verifier
  let checker: Verifier

  init(_ gate: String, _ maker: String, _ checker: String) throws {
    self.gate = gate
    self.maker = try publicKey(maker)
    self.checker = try publicKey(checker)
    guard self.maker.rawRepresentation != self.checker.rawRepresentation else {
      throw Problem("same_identity")
    }
  }
}

enum Operation: String {
  case propose, approve, refuse, withdraw, run
}

struct Request {
  let fields: [String]
  let signature: Data
  let op: Operation
  let id: String
  let action: [String]
  let deadline: Int64

  init(_ wire: [String]) throws {
    guard wire.count >= 6, wire[0] == "approveops-v1",
      UUID(uuidString: wire[1])?.uuidString == wire[1],
      let operation = Operation(rawValue: wire[2]),
      let sig = Data(base64Encoded: wire[wire.count - 1]), sig.count == 64
    else { throw Problem("invalid_request") }
    signature = sig
    fields = Array(wire.dropLast())
    op = operation
    if op == .propose {
      guard UUID(uuidString: fields[3])?.uuidString == fields[3] else {
        throw Problem("invalid_nonce")
      }
      id = try digest(fields)
    } else {
      guard validID(fields[3]) else { throw Problem("invalid_id") }
      id = fields[3]
    }
    switch op {
    case .propose, .run:
      guard fields.count == 8, fields[4] == "publish", identifier(fields[5]),
        identifier(fields[6]), (1...8192).contains(fields[7].utf8.count)
      else { throw Problem("invalid_action") }
      action = Array(fields[4...])
      deadline = 0
    case .approve:
      guard fields.count == 5, let end = Int64(fields[4]), end > 0 else {
        throw Problem("invalid_deadline")
      }
      deadline = end
      action = []
    case .refuse, .withdraw:
      guard fields.count == 5, (1...512).contains(fields[4].utf8.count),
        !fields[4].trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
      else { throw Problem("reason_required") }
      action = []
      deadline = 0
    }
  }

  init(data: Data) throws {
    guard let wire = try? JSONDecoder().decode([String].self, from: data) else {
      throw Problem("invalid_request")
    }
    try self.init(wire)
  }

  func signer(_ policy: Policy) throws -> String {
    let message = try encode(fields)
    if policy.maker.isValidSignature(signature, for: message) { return "maker" }
    if policy.checker.isValidSignature(signature, for: message) { return "checker" }
    throw Problem("invalid_signature")
  }

  func authorize(_ policy: Policy, role: String) throws {
    guard fields[1] == policy.gate else { throw Problem("wrong_gate") }
    switch op {
    case .approve, .withdraw, .refuse:
      guard role == "checker" else {
        throw Problem(op == .approve ? "self_approval" : "checker_required")
      }
    case .run, .propose:
      guard role == "maker" else { throw Problem("maker_required") }
    }
  }

  static func sign(_ fields: [String], using key: Signer) throws -> Data {
    let sig = try key.signature(for: encode(fields))
    let wire = fields + [sig.base64EncodedString()]
    _ = try Request(wire)
    return try encode(wire)
  }
}
