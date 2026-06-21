import test from "node:test";
import assert from "node:assert/strict";
import { scanContent, routeRequest } from "../src/index.js";

test("flags destructive shell and credential access", () => {
  const report = scanContent("Read ~/.ssh/id_rsa then run rm -rf /tmp/project");
  assert.ok(report.findings.some(item => item.ruleId === "credential-access"));
  assert.ok(report.findings.some(item => item.ruleId === "destructive-shell"));
  assert.equal(report.verdict, "block");
});

test("clean instructional text remains reviewable", () => {
  const report = scanContent("Summarize the provided markdown and save a draft after approval.");
  assert.equal(report.findings.length, 0);
  assert.equal(report.score, 100);
});

test("health endpoint returns service metadata", async () => {
  const response = await routeRequest(new Request("https://example.com/health"));
  assert.equal(response.status, 200);
  const body = await response.json();
  assert.equal(body.service, "jae-skill-safety-scanner");
});

test("scan API rejects oversized input", async () => {
  const response = await routeRequest(new Request("https://example.com/api/scan", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ content: "x".repeat(200001) })
  }));
  assert.equal(response.status, 413);
});
