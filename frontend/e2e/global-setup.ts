import { execFileSync } from "node:child_process";
import { resolve } from "node:path";

/** Fichiers .pkt synthétiques générés par le backend (aucun fichier tiers nécessaire). */
export const FIXTURES = resolve(import.meta.dirname, "../test-results/fixtures");

export default function globalSetup() {
  execFileSync(resolve(import.meta.dirname, "../../backend/.venv/bin/python"),
    [resolve(import.meta.dirname, "../../backend/tests/make_pkt_fixture.py"), FIXTURES], { stdio: "inherit" });
}
