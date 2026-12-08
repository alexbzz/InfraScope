import createClient from "openapi-fetch";
import type { components, paths } from "./schema";

export type ProjectSummary = components["schemas"]["ProjectSummary"];
export type NetworkProject = components["schemas"]["NetworkProject"];

export const api = createClient<paths>({
  // Même origine que la page : Vite (dev) ou nginx (prod) relaient /api vers FastAPI.
  baseUrl: globalThis.location?.origin ?? "",
  // Résolution tardive de fetch (permet aussi de le remplacer dans les tests).
  fetch: (request) => globalThis.fetch(request),
});

/** Les routes multipart attendent un champ « file » ; le schéma le type en string (binaire). */
export function fileBody(file: File) {
  return {
    body: { file: file as unknown as string },
    bodySerializer: (b: { file: string }) => {
      const form = new FormData();
      form.append("file", b.file as unknown as Blob);
      return form;
    },
  };
}

export function errorMessage(error: unknown): string {
  if (error && typeof error === "object" && "detail" in error) {
    const detail = (error as { detail: unknown }).detail;
    return typeof detail === "string" ? detail : JSON.stringify(detail);
  }
  return "erreur inattendue";
}
