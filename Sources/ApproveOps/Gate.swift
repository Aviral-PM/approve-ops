import Foundation

struct Receipt: Encodable {
  let ok: Bool
  let reason: String
  let id: String
  let detail: String

  init(_ ok: Bool, _ reason: String, _ id: String = "", _ detail: String = "") {
    self.ok = ok
    self.reason = reason
    self.id = id
    self.detail = detail
  }
}

func now() -> Int64 { Int64(Date().timeIntervalSince1970) }

struct Gate {
  let db: Database

  func submit(_ data: Data) throws -> Receipt {
    // Acquire the write lock before reading state or consulting the clock.
    try db.transaction {
      let policy = try db.policy()
      var actor = "unknown"
      var identity = ""
      var operation = "unknown"
      var wire = ""
      var id = ""
      let receipt: Receipt
      let request: Request
      do {
        guard data.count <= 65536 else { throw Problem("request_too_large") }
        request = try Request(data: data)
        operation = request.op.rawValue
        id = request.id
        actor = try request.signer(policy)
        let key = actor == "maker" ? policy.maker : policy.checker
        identity = key.rawRepresentation.base64EncodedString()
        wire = String(
          decoding: try encode(request.fields + [request.signature.base64EncodedString()]),
          as: UTF8.self)
        try request.authorize(policy, role: actor)
      } catch let error as Problem {
        return try record(Receipt(false, error.reason, id), actor, identity, operation, wire)
      }
      receipt = try apply(request, policy, wire)
      return try record(receipt, actor, identity, operation, wire)
    }
  }

  private func record(
    _ result: Receipt, _ actor: String, _ identity: String,
    _ operation: String, _ wire: String
  ) throws -> Receipt {
    try db.query(
      """
      INSERT INTO audit(time,actor,identity,operation,id,request,ok,reason,detail)
      VALUES(?,?,?,?,?,?,?,?,?)
      """,
      [
        String(now()), actor, identity, operation, result.id, wire, result.ok ? "1" : "0",
        result.reason, result.detail,
      ])
    return result
  }

  private func setState(_ id: String, _ state: String, _ detail: String = "") throws {
    try db.query("UPDATE proposals SET state=?,detail=? WHERE id=?", [state, detail, id])
  }

  private func apply(_ request: Request, _ policy: Policy, _ wire: String) throws -> Receipt {
    let id = request.id
    let row = try db.query(
      "SELECT state,proposal,approval,detail FROM proposals WHERE id=?", [id]
    ).first
    if request.op == .propose {
      guard row == nil else { return Receipt(false, "duplicate_proposal", id) }
      try db.query("INSERT INTO proposals(id,proposal) VALUES(?,?)", [id, wire])
      return Receipt(true, "proposed", id)
    }
    guard let row else { return Receipt(false, "unknown_proposal", id) }
    let state = row[0]
    guard state == "pending" || state == "approved" else {
      return Receipt(false, state, id, row[3])
    }

    // The ID commits to the original signed intent, including its unique nonce.
    guard let proposal = try? Request(data: Data(row[1].utf8)),
      proposal.op == .propose, proposal.id == id, proposal.fields[1] == policy.gate,
      (try? proposal.signer(policy)) == "maker"
    else { return Receipt(false, "proposal_integrity", id) }

    if state == "pending" {
      switch request.op {
      case .approve:
        let timestamp = now()
        guard request.deadline > timestamp else {
          try setState(id, "expired")
          return Receipt(false, "expired", id)
        }
        guard request.deadline <= timestamp + 86400 else {
          return Receipt(false, "deadline_too_far", id)
        }
        try db.query("UPDATE proposals SET state='approved',approval=? WHERE id=?", [wire, id])
        return Receipt(true, "approved", id)
      case .refuse:
        try setState(id, "refused", request.fields[4])
        return Receipt(true, "refused", id, request.fields[4])
      default: return Receipt(false, "no_approval", id)
      }
    }

    guard let approval = try? Request(data: Data(row[2].utf8)),
      approval.op == .approve, approval.id == id, approval.fields[1] == policy.gate,
      (try? approval.signer(policy)) == "checker"
    else { return Receipt(false, "approval_integrity", id) }
    guard approval.deadline > now() else {
      try setState(id, "expired")
      return Receipt(false, "expired", id)
    }
    if request.op == .withdraw {
      try setState(id, "withdrawn", request.fields[4])
      return Receipt(true, "withdrawn", id, request.fields[4])
    }
    guard request.op == .run else { return Receipt(false, "already_approved", id) }
    guard try encode(request.action) == encode(proposal.action) else {
      return Receipt(false, "action_mismatch", id)
    }

    // Only the authenticated, immutable proposal reaches the executor.
    let action = proposal.action
    try db.query(
      """
      INSERT INTO documents(collection,name,body,proposal_id) VALUES(?,?,?,?)
      ON CONFLICT(collection,name) DO NOTHING
      """, [action[1], action[2], action[3], id])
    let inserted = try db.query("SELECT changes()").first?.first == "1"
    let result = inserted ? "published" : "destination_exists"
    try setState(id, "used", result)
    return Receipt(inserted, result, id)
  }
}
