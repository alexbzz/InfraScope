import { describe, expect, test } from "vitest";
import { isInterfaceAddress, isIPv4, isIPv6, isMac, isVlan, splitList } from "./validation";
import { validateProject } from "./validateProject";
import { addNode, createNode, emptyProject, newInterface, updateNode } from "./model";

describe("validation", () => {
  test.each(["10.0.0.1", "255.255.255.255", "0.0.0.0"])("IPv4 valide %s", (s) => expect(isIPv4(s)).toBe(true));
  test.each(["256.1.1.1", "10.0.0", "10.0.0.01x", "a.b.c.d", ""])("IPv4 invalide %s", (s) => expect(isIPv4(s)).toBe(false));
  test.each(["::1", "2001:db8::1", "fe80::1:2:3:4", "::ffff:192.168.1.1", "1:2:3:4:5:6:7:8"])("IPv6 valide %s", (s) => expect(isIPv6(s)).toBe(true));
  test.each(["1:2:3:4:5:6:7:8:9", "2001:db8:::1", "12345::", "10.0.0.1", "::g"])("IPv6 invalide %s", (s) => expect(isIPv6(s)).toBe(false));
  test("adresses d'interface", () => {
    expect(isInterfaceAddress("192.168.1.1/24")).toBe(true);
    expect(isInterfaceAddress("2001:db8::1/64")).toBe(true);
    expect(isInterfaceAddress("192.168.1.1")).toBe(false);
    expect(isInterfaceAddress("192.168.1.1/33")).toBe(false);
    expect(isInterfaceAddress("192.168.1.1/24/1")).toBe(false);
  });
  test.each(["00:d0:97:99:32:01", "00-D0-97-99-32-01", "00D0.9799.3201"])("MAC valide %s", (s) => expect(isMac(s)).toBe(true));
  test.each(["00:d0:97:99:32", "zz:zz:zz:zz:zz:zz", "00D097993201X"])("MAC invalide %s", (s) => expect(isMac(s)).toBe(false));
  test("VLAN et découpage de liste", () => {
    expect([0, 1, 4094, 4095, 1.5].map(isVlan)).toEqual([false, true, true, false, false]);
    expect(splitList(" 10.0.0.1/24, 10.0.1.1/24 ;; ")).toEqual(["10.0.0.1/24", "10.0.1.1/24"]);
  });
});

describe("validateProject", () => {
  test("signale chaque problème sur le bon élément", () => {
    let p = emptyProject("lab");
    const r = createNode(p, "router", { x: 0, y: 0 });
    p = addNode(p, r);
    const i1 = { ...newInterface(r), name: "g0", ip_addresses: ["10.0.0.1/24", "10.0.0.300/24"], vlan_id: 5000 };
    const i2 = { ...newInterface(r), id: "x", name: "g0" };
    p = updateNode(p, r.id, {
      name: " ", interfaces: [i1, i2],
      properties: { static_routes: [{ network: "10.1.0.0/16", next_hop: "x" }, { network: "pas-un-cidr", next_hop: "y" }] },
    });
    const probs = validateProject(p);
    expect(probs[r.id]).toEqual(["Nom obligatoire.", "Routes statiques, ligne 2 : Réseau (CIDR) : CIDR attendu (10.0.0.0/24)"]);
    expect(probs[i1.id]).toEqual(["Adresse invalide : 10.0.0.300/24 (format 10.0.0.1/24)", "VLAN entre 1 et 4094."]);
    expect(probs["x"]).toEqual(["Interface « g0 » en double."]);
  });

  test("projet valide : aucun problème", () => {
    const p = emptyProject("ok");
    expect(validateProject(addNode(p, createNode(p, "server", { x: 0, y: 0 })))).toEqual({});
  });
});
