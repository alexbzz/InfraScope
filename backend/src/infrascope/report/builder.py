"""Rapport d'un projet : synthèse, inventaire, résultats d'analyse, scénarios hypothétiques.

Données issues du projet uniquement. Les configurations ne sont pas reproduites (seules les
lignes citées en preuve, secrets déjà masqués). Tout texte venant du projet est échappé.
"""

from __future__ import annotations

import html
from collections import Counter
from datetime import datetime, timezone

from infrascope import __version__
from infrascope.analysis import analyze
from infrascope.analysis.models import KIND_ORDER, SEVERITY_ORDER, AnalysisReport
from infrascope.model import NetworkProject
from infrascope.simulation.attack import AttackPathReport, AttackQuery, explore_attack_paths

SEVERITY_FR = {"critical": "Critique", "high": "Élevée", "medium": "Moyenne", "low": "Faible", "info": "Information"}
KIND_FR = {"confirmed": "Constat confirmé", "suspicious_config": "Configuration suspecte",
           "potential_risk": "Risque potentiel", "missing_data": "Données manquantes"}
TYPE_FR = {"router": "Routeur", "switch": "Switch", "firewall": "Firewall", "server": "Serveur",
           "workstation": "Poste de travail", "database": "Base de données", "wifi_ap": "Point d'accès Wi-Fi",
           "cloud": "Équipement cloud", "internet": "Internet", "zone": "Zone réseau / DMZ", "other": "Autre"}
CONF_FR = {"declared": "déclarée", "extracted": "extraite", "inferred": "déduite", "unknown": "inconnue"}
ORIGIN_FR = {"manual": "saisie manuelle", "import": "import", "simulation": "simulation"}
CRIT_FR = {"low": "faible", "medium": "moyenne", "high": "élevée", "critical": "critique"}

INTRO = ("Ce rapport décrit le modèle d'infrastructure tel qu'il a été saisi ou importé dans "
         "InfraScope, et les résultats d'une analyse déterministe de ce modèle. Il ne résulte "
         "d'aucun test, scan ou accès au réseau réel. Les constats « suspects » ou « potentiels » "
         "sont des points à vérifier, pas des vulnérabilités démontrées.")


class ReportData:
    def __init__(self, project: NetworkProject, now: datetime | None = None) -> None:
        self.project = project
        self.generated_at = now or datetime.now(timezone.utc)
        self.analysis: AnalysisReport = analyze(project, now=self.generated_at)
        self.attack: AttackPathReport = explore_attack_paths(project, AttackQuery(max_paths=3))
        self.types = Counter(n.device_type.value for n in project.nodes)
        imp = project.metadata.get("import") if isinstance(project.metadata, dict) else None
        self.import_meta = imp if isinstance(imp, dict) else None


def build_report(project: NetworkProject, now: datetime | None = None) -> ReportData:
    return ReportData(project, now)


def _ips(node) -> str:
    return ", ".join(str(a) for i in node.interfaces for a in i.ip_addresses) or "—"


def _prov(node) -> str:
    s = ORIGIN_FR.get(node.source.origin, node.source.origin)
    if node.source.file_name:
        s += f" ({node.source.file_name})"
    return f"{s}, confiance {CONF_FR.get(node.confidence.value, node.confidence.value)}"


# --------------------------------------------------------------------------- HTML
CSS = """
body{font:15px/1.5 system-ui,sans-serif;color:#1f2933;max-width:60rem;margin:2rem auto;padding:0 1rem}
h1{font-size:1.6rem;margin-bottom:.2rem}h2{border-bottom:2px solid #dde1e6;padding-bottom:.2rem;margin-top:2rem}
h3{font-size:1.05rem;margin:.2rem 0}table{border-collapse:collapse;width:100%;font-size:.85rem}
th,td{border:1px solid #dde1e6;padding:.3rem .4rem;text-align:left;vertical-align:top}th{background:#f4f6fa}
.note{background:#fff6e0;border-left:4px solid #e0a800;padding:.5rem .75rem}
.finding{border:1px solid #dde1e6;border-radius:4px;padding:.5rem .75rem;margin:.6rem 0;break-inside:avoid}
.sev{display:inline-block;color:#fff;font-size:.75rem;font-weight:600;padding:0 .4rem;border-radius:3px;margin-right:.4rem}
.sev-critical{background:#7a1020}.sev-high{background:#b42318}.sev-medium{background:#b54708}
.sev-low{background:#4a6a8a}.sev-info{background:#6b7280}.meta{color:#5b6573;font-size:.85rem}
code{font-size:.8rem;background:#f4f6fa;padding:0 .2rem;word-break:break-word}dt{font-weight:600}
@media print{body{margin:0;max-width:none}a{color:inherit}}
"""


def render_html(r: ReportData) -> str:
    e = lambda v: html.escape(str(v), quote=True)  # noqa: E731
    p, a = r.project, r.analysis
    out = [f"<!DOCTYPE html><html lang=\"fr\"><head><meta charset=\"utf-8\"><title>Rapport InfraScope : {e(p.name)}</title>",
           f"<style>{CSS}</style></head><body>",
           f"<h1>Rapport InfraScope : {e(p.name)}</h1>",
           f"<p class=\"meta\">Généré le {e(r.generated_at.strftime('%d/%m/%Y à %H:%M UTC'))} · InfraScope {e(__version__)} · "
           f"moteur d'analyse {e(a.engine_version)} · projet modifié le {e(p.updated_at.strftime('%d/%m/%Y'))}</p>",
           f"<p class=\"note\">{e(INTRO)}</p>"]
    if p.description:
        out.append(f"<p>{e(p.description)}</p>")

    out.append("<h2>1. Synthèse</h2><table><tr><th>Gravité</th><th>Résultats</th></tr>")
    for s in reversed(SEVERITY_ORDER):
        out.append(f"<tr><td><span class=\"sev sev-{s}\">{e(SEVERITY_FR[s])}</span></td><td>{a.counts_by_severity.get(s, 0)}</td></tr>")
    out.append("</table><p>" + " · ".join(f"{e(KIND_FR[k])} : {a.counts_by_kind.get(k, 0)}" for k in KIND_ORDER) + "</p>")
    out.append(f"<p>{len(p.nodes)} équipement(s), {len(p.edges)} lien(s). "
               + e(", ".join(f"{TYPE_FR.get(t, t)} : {n}" for t, n in sorted(r.types.items()))) + "</p>")
    if r.import_meta:
        im = r.import_meta
        out.append("<h3>Origine des données</h3><dl>")
        for k, label in (("format", "Format"), ("file_name", "Fichier"), ("pt_version", "Version Packet Tracer"),
                         ("importer_version", "Version de l'importeur"), ("validated_at", "Import validé le")):
            if im.get(k):
                out.append(f"<dt>{e(label)}</dt><dd>{e(im[k])}</dd>")
        counts = im.get("issue_counts")
        if isinstance(counts, dict) and counts:
            out.append("<dt>Signalements à l'import</dt><dd>" + e(", ".join(f"{k} : {v}" for k, v in sorted(counts.items()))) + "</dd>")
        out.append("</dl>")
    if a.errors:
        out.append("<p class=\"note\">Règles non exécutées : " + e(", ".join(x.rule_id for x in a.errors)) + "</p>")

    out.append("<h2>2. Inventaire</h2><table><tr><th>Nom</th><th>Type</th><th>Modèle</th><th>Adresses</th>"
               "<th>Criticité</th><th>Provenance</th></tr>")
    for n in sorted(p.nodes, key=lambda n: n.name.lower()):
        out.append(f"<tr><td>{e(n.name)}</td><td>{e(TYPE_FR.get(n.device_type.value, n.device_type.value))}</td>"
                   f"<td>{e(n.model or '—')}</td><td>{e(_ips(n))}</td><td>{e(CRIT_FR.get(n.criticality or '', '—'))}</td>"
                   f"<td>{e(_prov(n))}</td></tr>")
    out.append("</table>")

    out.append("<h2>3. Résultats de l'analyse</h2>")
    if not a.findings:
        out.append("<p>Aucun résultat.</p>")
    for i, f in enumerate(a.findings, 1):
        out.append(f"<div class=\"finding\"><h3><span class=\"sev sev-{f.severity}\">{e(SEVERITY_FR[f.severity])}</span>"
                   f"{i}. {e(f.title)}</h3><p class=\"meta\">{e(f.rule_id)} · {e(KIND_FR[f.kind])} · concerne : "
                   f"{e(', '.join(x.label for x in f.affected[:10]))}{' …' if len(f.affected) > 10 else ''}</p>"
                   f"<p>{e(f.description)}</p><dl><dt>Données utilisées</dt><dd><ul>")
        for ev in f.evidence[:20]:
            who = f"{ev.element.label} · " if ev.element else ""
            out.append(f"<li>{e(who)}<code>{e(ev.value)}</code></li>")
        out.append(f"</ul></dd><dt>Raisonnement</dt><dd>{e(f.reasoning)}</dd>"
                   f"<dt>Recommandation</dt><dd>{e(f.recommendation)}</dd>"
                   f"<dt>Limites</dt><dd>{e(f.limitations)}</dd></dl></div>")

    at = r.attack
    out.append("<h2>4. Scénarios d'attaque hypothétiques</h2>")
    out.append(f"<p class=\"note\">{e(at.disclaimer)}</p><p>{e(at.message)}</p>")
    for ap in at.paths:
        out.append(f"<div class=\"finding\"><h3>Scénario {ap.rank} : {e(ap.entry.label)} → {e(ap.target.label)}</h3><ol>")
        for s in ap.steps:
            out.append(f"<li><strong>{e(s.source.label)} → {e(s.target.label)}</strong> · {e(s.service.name)} "
                       f"({e(s.service.protocol.upper())} {s.service.port}), flux "
                       f"{'autorisé' if s.flow_verdict == 'allowed' else 'indéterminé'}<br>{e(s.hypothesis)}<br>"
                       f"<span class=\"meta\">Par : {e(' → '.join(x.label for x in s.network_path))}</span><br>"
                       f"<em>Pour couper cette étape :</em> {e(s.mitigation)}</li>")
        out.append("</ol></div>")

    out.append("<h2>5. Méthode et limites</h2><ul>")
    out.append(f"<li>{e(a.disclaimer)}</li>")
    for lim in at.limitations:
        out.append(f"<li>{e(lim)}</li>")
    out.append("<li>Les secrets des configurations importées sont masqués ; les configurations ne sont "
               "pas reproduites dans ce rapport.</li></ul>")
    out.append("<h3>Règles appliquées</h3><table><tr><th>Règle</th><th>Titre</th><th>Contrôle</th></tr>")
    for rule in a.rules:
        out.append(f"<tr><td>{e(rule.id)}</td><td>{e(rule.title)}</td><td>{e(rule.summary)}</td></tr>")
    out.append("</table></body></html>")
    return "".join(out)


# ----------------------------------------------------------------------- Markdown
def _md(v) -> str:
    s = str(v).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")
    s = s.replace("<", "&lt;").replace(">", "&gt;")
    for ch in "*_`[]#":
        s = s.replace(ch, "\\" + ch)
    return s


def render_markdown(r: ReportData) -> str:
    p, a, at = r.project, r.analysis, r.attack
    L = [f"# Rapport InfraScope : {_md(p.name)}", "",
         f"Généré le {r.generated_at.strftime('%d/%m/%Y à %H:%M UTC')} · InfraScope {__version__} · moteur d'analyse {a.engine_version}",
         "", f"> {_md(INTRO)}", "", "## 1. Synthèse", "", "| Gravité | Résultats |", "|---|---|"]
    L += [f"| {SEVERITY_FR[s]} | {a.counts_by_severity.get(s, 0)} |" for s in reversed(SEVERITY_ORDER)]
    L += ["", " · ".join(f"{KIND_FR[k]} : {a.counts_by_kind.get(k, 0)}" for k in KIND_ORDER), "",
          f"{len(p.nodes)} équipement(s), {len(p.edges)} lien(s).", ""]
    if r.import_meta and r.import_meta.get("file_name"):
        L += [f"Origine : import de {_md(r.import_meta.get('file_name'))}"
              + (f" (Packet Tracer {_md(r.import_meta['pt_version'])})" if r.import_meta.get("pt_version") else ""), ""]
    L += ["## 2. Inventaire", "", "| Nom | Type | Modèle | Adresses | Criticité | Provenance |", "|---|---|---|---|---|---|"]
    for n in sorted(p.nodes, key=lambda n: n.name.lower()):
        L.append(f"| {_md(n.name)} | {TYPE_FR.get(n.device_type.value, n.device_type.value)} | {_md(n.model or '—')} | "
                 f"{_md(_ips(n))} | {CRIT_FR.get(n.criticality or '', '—')} | {_md(_prov(n))} |")
    L += ["", "## 3. Résultats de l'analyse", ""]
    if not a.findings:
        L.append("Aucun résultat.")
    for i, f in enumerate(a.findings, 1):
        L += [f"### {i}. [{SEVERITY_FR[f.severity]}] {_md(f.title)}", "",
              f"{f.rule_id} · {KIND_FR[f.kind]} · concerne : {_md(', '.join(x.label for x in f.affected[:10]))}", "",
              _md(f.description), "", "**Données utilisées**", ""]
        L += [f"- {_md(ev.element.label) + ' · ' if ev.element else ''}{_md(ev.value)}" for ev in f.evidence[:20]]
        L += ["", f"**Raisonnement** : {_md(f.reasoning)}", "", f"**Recommandation** : {_md(f.recommendation)}", "",
              f"**Limites** : {_md(f.limitations)}", ""]
    L += ["## 4. Scénarios d'attaque hypothétiques", "", f"> {_md(at.disclaimer)}", "", _md(at.message), ""]
    for ap in at.paths:
        L += [f"### Scénario {ap.rank} : {_md(ap.entry.label)} → {_md(ap.target.label)}", ""]
        for j, s in enumerate(ap.steps, 1):
            L += [f"{j}. **{_md(s.source.label)} → {_md(s.target.label)}** · {_md(s.service.name)} "
                  f"({s.service.protocol.upper()} {s.service.port}). {_md(s.hypothesis)} "
                  f"Pour couper cette étape : {_md(s.mitigation)}"]
        L.append("")
    L += ["## 5. Méthode et limites", "", f"- {_md(a.disclaimer)}"] + [f"- {_md(x)}" for x in at.limitations]
    L += ["- Les secrets des configurations importées sont masqués ; les configurations ne sont pas reproduites.", "",
          "| Règle | Titre |", "|---|---|"] + [f"| {x.id} | {_md(x.title)} |" for x in a.rules]
    return "\n".join(L) + "\n"
