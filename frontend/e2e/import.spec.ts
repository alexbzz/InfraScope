import { expect, test } from "@playwright/test";
import { join } from "node:path";
import { FIXTURES } from "./global-setup";

test("importer un .pkt : aperçu, signalements, corrections, création", async ({ page, request }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "Importer depuis Packet Tracer" }).click();
  await expect(page.getByText("Versions validées : Packet Tracer 4.1 à 9.0")).toBeVisible();
  await page.getByTestId("pkt-input").setInputFiles(join(FIXTURES, "lab.pkt"));

  // Aperçu
  await expect(page.getByText("Version Packet Tracer")).toBeVisible();
  await expect(page.locator(".import-summary")).toContainText("8.2.2.0400");
  await expect(page.locator(".import-summary")).toContainText("4 / 1");
  await expect(page.locator(".review-canvas .react-flow__node")).toHaveCount(4);
  await expect(page.getByText("Secrets masqués", { exact: true })).toBeVisible();
  await expect(page.getByText("Interface sans fil non reliée (1)")).toBeVisible();

  // Un signalement mène à l'équipement concerné
  await page.locator(".issue-group", { hasText: "Interface sans fil" }).getByRole("button", { name: "Laptop1" }).click();
  await expect(page.getByRole("dialog", { name: "Détails de Laptop1" })).toContainText("nom inconnu");

  // Corrections : nommer l'interface, typer l'imprimante comme « Autre » → serveur
  await page.locator(".corrections").getByRole("textbox").fill("Wireless0");
  await page.getByLabel("Type de Printer1").selectOption("server");

  await page.getByLabel("Nom du projet").fill("Lab importé");
  await page.getByRole("button", { name: "Créer le projet" }).click();

  // Ouverture dans l'éditeur, puis vérification de ce qui est enregistré
  await expect(page.locator(".toolbar .counts")).toHaveText("4 équipement(s), 1 lien(s)");
  const id = decodeURIComponent(new URL(page.url()).hash.replace("#/projets/", ""));
  const saved = await (await request.get(`/api/projects/${id}`)).json();
  expect(saved.name).toBe("Lab importé");
  const laptop = saved.nodes.find((n: { name: string }) => n.name === "Laptop1");
  expect(laptop.interfaces[0]).toMatchObject({ name: "Wireless0", confidence: "declared" });
  const printer = saved.nodes.find((n: { name: string }) => n.name === "Printer1");
  expect(printer.device_type).toBe("server");
  expect(printer.properties.user_corrections).toEqual(["device_type"]);
  expect(saved.metadata.import.issue_counts["pkt.interface.wireless_unlinked"]).toBe(1);
  expect(JSON.stringify(saved)).not.toContain("SECRETHASH");
});

test("un fichier non pris en charge est refusé sans résultat simulé", async ({ page, request }) => {
  const before = (await (await request.get("/api/projects")).json()).length;
  await page.goto("/#/import");
  await page.getByTestId("pkt-input").setInputFiles(join(FIXTURES, "garbage.pkt"));
  await expect(page.getByRole("alert")).toContainText("non pris en charge");
  await expect(page.locator(".review")).toHaveCount(0);
  expect((await (await request.get("/api/projects")).json()).length).toBe(before);
});
