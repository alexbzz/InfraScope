import { describe, expect, test } from "vitest";
import {
  addNode, connect, createNode, emptyProject, moveNodes, newInterface, removeElements, removeInterface,
  updateNode, withPositions,
} from "./model";

function twoNodes() {
  let p = emptyProject("t");
  const a = createNode(p, "router", { x: 10.4, y: 20.6 });
  p = addNode(p, a);
  const b = createNode(p, "router", { x: 100, y: 0 });
  p = addNode(p, b);
  return { p, a, b };
}

describe("opérations sur le projet", () => {
  test("création : nom unique, position arrondie, provenance manuelle", () => {
    const { p, a, b } = twoNodes();
    expect([a.name, b.name]).toEqual(["Routeur 1", "Routeur 2"]);
    expect(a.position).toEqual({ x: 10, y: 21 });
    expect(a.source).toEqual({ origin: "manual" });
    expect(a.confidence).toBe("declared");
    expect(p.nodes).toHaveLength(2);
  });

  test("les fonctions ne modifient pas le projet d'origine", () => {
    const { p, a } = twoNodes();
    const before = JSON.stringify(p);
    moveNodes(p, { [a.id]: { x: 1, y: 1 } });
    updateNode(p, a.id, { name: "X" });
    removeElements(p, [a.id], []);
    expect(JSON.stringify(p)).toBe(before);
  });

  test("liaison : refuse l'auto-boucle et les nœuds inconnus", () => {
    const { p, a, b } = twoNodes();
    expect(connect(p, a.id, a.id)).toBe(p);
    expect(connect(p, a.id, "nope")).toBe(p);
    const q = connect(p, a.id, b.id);
    expect(q.edges).toHaveLength(1);
    expect(q.edges[0]).toMatchObject({ source_node_id: a.id, target_node_id: b.id, connection_type: "ethernet" });
  });

  test("supprimer un nœud supprime ses liens", () => {
    const { p, a, b } = twoNodes();
    const q = removeElements(connect(p, a.id, b.id), [a.id], []);
    expect(q.nodes.map((n) => n.id)).toEqual([b.id]);
    expect(q.edges).toEqual([]);
  });

  test("supprimer une interface détache les liens sans les supprimer", () => {
    const { p, a, b } = twoNodes();
    const itf = newInterface(a);
    let q = updateNode(connect(p, a.id, b.id), a.id, { interfaces: [itf] });
    q = { ...q, edges: [{ ...q.edges[0], source_interface_id: itf.id }] };
    const r = removeInterface(q, a.id, itf.id);
    expect(r.nodes[0].interfaces).toEqual([]);
    expect(r.edges[0].source_interface_id).toBeNull();
  });

  test("positions manquantes placées sur une grille et comptées", () => {
    const { p, a } = twoNodes();
    const q = updateNode(p, a.id, { position: null });
    const { project, placed } = withPositions(q);
    expect(placed).toBe(1);
    expect(project.nodes[0].position).toEqual({ x: 0, y: 0 });
    expect(withPositions(p).placed).toBe(0);
  });
});

test("freePosition : décale tant que la place est prise", async () => {
  const { freePosition } = await import("./model");
  let p = emptyProject("t");
  p = addNode(p, createNode(p, "router", { x: 0, y: 0 }));
  expect(freePosition(p, { x: 500, y: 500 })).toEqual({ x: 500, y: 500 });
  expect(freePosition(p, { x: 10, y: 10 })).toEqual({ x: 50, y: 80 });
});
