import assert from "node:assert";
import worker from "./worker.js";

async function runTests() {
  console.log("Starting GuardMesh test suite...");

  // Test 1: Healthcheck
  const reqHealth = new Request("https://guard-mesh.local/health");
  const resHealth = await worker.fetch(reqHealth);
  assert.strictEqual(resHealth.status, 200, "Health check should return 200");
  const dataHealth = await resHealth.json();
  assert.strictEqual(dataHealth.status, "ok");
  assert.strictEqual(dataHealth.service, "guard-mesh");
  console.log("✔ Healthcheck passed");

  // Test 2: OpenAPI spec
  const reqSpec = new Request("https://guard-mesh.local/openapi.json");
  const resSpec = await worker.fetch(reqSpec);
  assert.strictEqual(resSpec.status, 200);
  const dataSpec = await resSpec.json();
  assert.strictEqual(dataSpec.openapi, "3.1.0");
  console.log("✔ OpenAPI 3.1 schema passed");

  // Test 3: IDOR audit scanner
  const vulnerableCode = `
    if path.startswith("/api/notes/"):
      note_id = path[len("/api/notes/"):].strip("/")
      note = state["notes"].get(note_id)
      self._send_json(200, note)
  `;
  const reqAudit = new Request("https://guard-mesh.local/api/audit/idor", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code: vulnerableCode, target: "test_notes_vault" })
  });
  const resAudit = await worker.fetch(reqAudit);
  assert.strictEqual(resAudit.status, 200);
  const dataAudit = await resAudit.json();
  assert.strictEqual(dataAudit.findings_count, 1);
  assert.strictEqual(dataAudit.findings[0].rule, "AUTH-IDOR-001");
  console.log("✔ IDOR vulnerability pattern audit passed");

  // Test 4: Receipt verification
  const reqReceipt = new Request("https://guard-mesh.local/api/verify-receipt", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      match_id: "m_9064ae2b8ece",
      public_key_base64: "2ZcwqYy2+026zslNL+gi4xXpYYbemnj36m4hJFR3eFc=",
      signature: "r0EIT5J9E4XCDx/RJz/HPEvniFIENdmZkRdIsbGDuW7qA3wzJA3KbIJDRGD77x3c4SXjrxYT+JL8GQForojuCQ==",
      winner: "right"
    })
  });
  const resReceipt = await worker.fetch(reqReceipt);
  assert.strictEqual(resReceipt.status, 200);
  const dataReceipt = await resReceipt.json();
  assert.strictEqual(dataReceipt.verified, true);
  console.log("✔ Cryptographic receipt verification endpoint passed");

  console.log("All GuardMesh tests completed successfully!");
}

runTests().catch(err => {
  console.error("Test failed:", err);
  process.exit(1);
});
