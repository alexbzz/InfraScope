import { affectedNodeIds, type Finding } from "./labels";

const project = {
  nodes: [{ id: "a", interfaces: [{ id: "a:g0" }] }, { id: "b", interfaces: [] }, { id: "c", interfaces: [] }],
  edges: [{ id: "e1", source_node_id: "b", target_node_id: "c" }],
};
const finding = (affected: Finding["affected"]) => ({ affected }) as Finding;

test("nœuds concernés : nœuds, extrémités de liens, propriétaires d'interfaces, sans doublon", () => {
  expect(affectedNodeIds(finding([{ kind: "interface", id: "a:g0", label: "" }, { kind: "edge", id: "e1", label: "" },
    { kind: "node", id: "b", label: "" }]), project).sort()).toEqual(["a", "b", "c"]);
});

test("références projet ou inconnues ignorées", () => {
  expect(affectedNodeIds(finding([{ kind: "project", id: "p", label: "" }, { kind: "node", id: "zz", label: "" }]), project)).toEqual([]);
});
