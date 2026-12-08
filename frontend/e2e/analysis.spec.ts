import { expect, test } from "@playwright/test";

const P = { origin: "manual" };
const node = (id: string, device_type: string, extra: object = {}) => ({
  id, name: id.toUpperCase(), device_type, source: P, confidence: "declared",
  position: { x: 0, y: 0 }, interfaces: [], properties: {}, ...extra,
});

test("analyse d'un projet : résultats expliqués et éléments montrés sur le schéma", async ({ page, request }) => {
  const project = {
    name: "lab analyse",
    nodes: [
      { ...node("net", "internet"), position: { x: 0, y: 0 } },
      { ...node("r1", "router", { properties: { running_config: "enable password <masqué>\nline vty 0 4\n transport input telnet\n" } }), position: { x: 300, y: 0 } },
      { ...node("db", "database", { criticality: "critical" }), position: { x: 600, y: 0 } },
    ],
    edges: [
      { id: "e1", source_node_id: "net", target_node_id: "r1", source: P, confidence: "declared" },
      { id: "e2", source_node_id: "r1", target_node_id: "db", source: P, confidence: "declared" },
    ],
  };
  const created = await (await request.post("/api/projects", { data: project })).json();
  await page.goto(`/#/projets/${created.id}`);
  await expect(page.locator(".react-flow__node")).toHaveCount(3);

  await page.getByRole("tab", { name: "Analyse" }).click();
  await page.getByRole("button", { name: "Lancer l'analyse" }).click();
  await expect(page.locator(".disclaimer")).toContainText("ni une preuve de vulnérabilité");

  const expo = page.locator(".finding", { hasText: "Actif sensible joignable sans firewall : DB" });
  await expect(expo.locator(".sev-badge")).toHaveText("Critique");
  // Le plus grave est en tête de liste.
  await expect(page.locator(".finding").first()).toContainText("Actif sensible joignable");
  await expo.locator("summary").click();
  await expect(expo).toContainText("NET → R1 → DB");
  await expect(expo).toContainText("Limites");
  await expo.getByRole("button", { name: /Montrer sur le schéma/ }).click();
  await expect(page.locator(".react-flow__node.selected")).toHaveCount(2);

  const telnet = page.locator(".finding", { hasText: "Telnet autorisé" });
  await telnet.locator("summary").click();
  await expect(telnet).toContainText("ligne 3 : transport input telnet");

  // Filtre par gravité.
  await page.getByLabel(/Critique/).uncheck();
  await expect(expo).toHaveCount(0);

  // Toute modification rend le résultat périmé, sans relancer automatiquement.
  await page.getByRole("tab", { name: "Propriétés" }).click();
  await page.locator(".react-flow__node", { hasText: "R1" }).click();
  await page.getByLabel("Nom", { exact: true }).fill("R1b");
  await page.getByRole("tab", { name: /Analyse/ }).click();
  await expect(page.getByText("Le projet a changé depuis cette analyse.")).toBeVisible();
});

test("rapport HTML et Markdown depuis l'éditeur", async ({ page, request }) => {
  const created = await (await request.post("/api/projects", { data: {
    name: "lab rapport",
    nodes: [{ id: "r1", name: "R1", device_type: "router", source: { origin: "manual" }, confidence: "declared",
              position: { x: 0, y: 0 }, interfaces: [], properties: { running_config: "enable password <masqué>\n" } }],
  } })).json();
  await page.goto(`/#/projets/${created.id}`);
  const [report] = await Promise.all([page.waitForEvent("popup"), page.getByRole("link", { name: "HTML" }).click()]);
  await expect(report.getByRole("heading", { level: 1 })).toHaveText("Rapport InfraScope : lab rapport");
  await expect(report.getByRole("heading", { name: /Mot de passe stocké avec un chiffrement faible/ })).toBeVisible();
  const [download] = await Promise.all([page.waitForEvent("download"), page.getByRole("link", { name: "Markdown" }).click()]);
  expect(download.suggestedFilename()).toBe("rapport-lab_rapport.md");
});
