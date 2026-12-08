import { expect, test } from "vitest";
import { addNode, connect, createNode, emptyProject, newInterface, updateNode } from "../editor/model";
import { validateProject } from "../editor/validateProject";
import {
  finalizeImport, groupIssues, issueNodeId, removeNode, renameInterface, setDeviceType,
  unnamedInterfaces, untypedNodes, type ImportIssue,
} from "./corrections";

function imported() {
  let p = emptyProject("imp");
  const pc = { ...createNode(p, "workstation", { x: 0, y: 0 }), id: "dev-0" };
  const itf = { ...newInterface(pc), id: "dev-0:port0", name: "WirelessN (port n°0, nom inconnu)", confidence: "unknown" as const };
  p = addNode(p, { ...pc, interfaces: [itf] });
  p = addNode(p, { ...createNode(p, "other", { x: 10, y: 0 }), id: "dev-1", properties: { pt_type: "Printer" } });
  p = connect(p, "dev-0", "dev-1");
  return p;
}

const issue = (code: string, severity: ImportIssue["severity"], element_id: string | null = null): ImportIssue =>
  ({ code, severity, message: code, element_id });

test("interfaces à nommer et renommage tracé", () => {
  const p = imported();
  expect(unnamedInterfaces(p).map((u) => u.interfaceId)).toEqual(["dev-0:port0"]);
  const q = renameInterface(p, "dev-0", "dev-0:port0", "Wireless0");
  const itf = q.nodes[0].interfaces[0];
  expect(itf).toMatchObject({ name: "Wireless0", confidence: "declared", properties: { user_corrections: ["name"] } });
  expect(unnamedInterfaces(q)).toEqual([]);
  expect(renameInterface(q, "dev-0", "dev-0:port0", "W1").nodes[0].interfaces[0].properties.user_corrections).toEqual(["name"]);
});

test("un nom vidé bloque la création", () => {
  const q = renameInterface(imported(), "dev-0", "dev-0:port0", "");
  expect(validateProject(q)["dev-0:port0"]).toEqual(["Nom d'interface obligatoire."]);
});

test("changement de type tracé, retrait d'un équipement avec ses liens", () => {
  const p = imported();
  expect(untypedNodes(p).map((n) => n.id)).toEqual(["dev-1"]);
  const q = setDeviceType(p, "dev-1", "server");
  expect(q.nodes[1]).toMatchObject({ device_type: "server", properties: { pt_type: "Printer", user_corrections: ["device_type"] } });
  const r = removeNode(p, "dev-1");
  expect(r.nodes.map((n) => n.id)).toEqual(["dev-0"]);
  expect(r.edges).toEqual([]);
});

test("un signalement pointe vers le bon équipement", () => {
  const p = imported();
  expect(issueNodeId(p, issue("a", "info", "dev-1"))).toBe("dev-1");
  expect(issueNodeId(p, issue("a", "info", "dev-0:port0"))).toBe("dev-0");
  expect(issueNodeId(p, issue("a", "info", p.edges[0].id))).toBe("dev-0");
  expect(issueNodeId(p, issue("a", "info", "inconnu"))).toBeNull();
  expect(issueNodeId(p, issue("a", "info"))).toBeNull();
});

test("regroupement : avertissements d'abord, puis par nombre", () => {
  const g = groupIssues([issue("i1", "info"), issue("w", "warning"), issue("i2", "info"), issue("i2", "info")]);
  expect(g.map((x) => [x.code, x.items.length])).toEqual([["w", 1], ["i2", 2], ["i1", 1]]);
});

test("finalisation : métadonnées d'import conservées et complétées", () => {
  let p = imported();
  p = { ...p, metadata: { import: { format: "pkt", pt_version: "8.2.2" } } };
  p = updateNode(p, "dev-0", {});
  const f = finalizeImport(p, [issue("x", "info"), issue("x", "info")]);
  expect(f.metadata.import).toMatchObject({ format: "pkt", pt_version: "8.2.2", issue_counts: { x: 2 } });
});
