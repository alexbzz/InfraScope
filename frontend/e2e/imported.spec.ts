import { expect, test } from "@playwright/test";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

/** Ouvre dans l'éditeur des projets issus de VRAIS fichiers .pkt (corpus local, facultatif). */
const corpus = process.env.INFRASCOPE_PKT_CORPUS;
const files = corpus
  ? readdirSync(corpus).filter((f) => f.endsWith(".pkt"))
      .map((f) => ({ f, size: statSync(join(corpus, f)).size })).sort((a, b) => a.size - b.size)
  : [];
const picks = files.length ? [files[Math.floor(files.length / 2)], files[files.length - 1]] : [];

test.skip(!corpus, "INFRASCOPE_PKT_CORPUS non défini");

for (const { f } of picks) {
  test(`projet importé : ${f.slice(0, 60)}`, async ({ page, request }) => {
    const errors: string[] = [];
    page.on("pageerror", (e) => errors.push(e.message));
    const preview = await request.post("/api/imports/pkt", {
      multipart: { file: { name: f, mimeType: "application/octet-stream", buffer: readFileSync(join(corpus!, f)) } },
      timeout: 60_000,
    });
    expect(preview.ok()).toBe(true);
    const { project } = await preview.json();
    const created = await (await request.post("/api/projects", { data: project })).json();

    await page.goto(`/#/projets/${created.id}`);
    await expect(page.locator(".react-flow__node").first()).toBeVisible({ timeout: 20_000 });
    await expect(page.locator(".counts")).toHaveText(
      `${project.nodes.length} équipement(s), ${project.edges.length} lien(s)`);

    // Sélection d'un équipement importé : provenance affichée.
    await page.locator(".react-flow__node").first().click();
    await expect(page.getByText(/Importé \(pkt, confiance : extraite/)).toBeVisible();

    // Modifier puis enregistrer : le serveur accepte le projet importé tel quel.
    await page.getByLabel("Nom", { exact: true }).first().fill("Renommé");
    await page.getByRole("button", { name: "Enregistrer" }).click();
    await expect(page.getByRole("button", { name: "Enregistré" })).toBeVisible();
    expect(errors).toEqual([]);
  });
}
