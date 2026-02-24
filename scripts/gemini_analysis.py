#!/usr/bin/env python3
"""
gemini_analysis.py
Analiza el reporte JSON de OWASP ZAP con Gemini AI (capa gratuita).

Genera:
  reports/analisis-gemini.txt   — texto plano del análisis
  reports/analisis-gemini.html  — reporte visual (abrir en navegador)
  reports/gemini_summary.txt    — resumen para comentarios de PR en GitHub Actions

Uso:
  Windows:   set GEMINI_API_KEY=tu-clave && python scripts/gemini_analysis.py
  Mac/Linux: export GEMINI_API_KEY='tu-clave' && python3 scripts/gemini_analysis.py
"""

import json
import os
import re
import sys
import subprocess
from datetime import datetime
from pathlib import Path

BASE_DIR    = Path(__file__).parent.parent
REPORTS_DIR = BASE_DIR / "reports"

RISK_COLORS = {"critical": "#dc2626", "high": "#ea580c",
               "medium":   "#ca8a04", "low":  "#2563eb"}
RISK_LABELS = {"critical": "🔴 Crítica", "high": "🟠 Alta",
               "medium":   "🟡 Media",   "low":  "🔵 Baja"}


# ── Markdown → HTML ───────────────────────────────────────────────────────────

def _inline(texto: str) -> str:
    texto = re.sub(r'\*\*(.+?)\*\*', r'<strong>\1</strong>', texto)
    texto = re.sub(r'(?<!\*)\*(?!\*)(.+?)(?<!\*)\*(?!\*)', r'<em>\1</em>', texto)
    return texto


def markdown_to_html(texto: str) -> str:
    """Convierte el Markdown que devuelve Gemini a HTML limpio."""
    texto = texto.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    lineas = texto.split("\n")
    resultado = []
    i = 0
    while i < len(lineas):
        linea = lineas[i]

        # Separadores sueltos
        if linea.strip() in ("###", "---", "***"):
            i += 1
            continue

        # Línea vacía
        if linea.strip() == "":
            resultado.append("<br>")
            i += 1
            continue

        # Encabezados Markdown: ### Título
        match_h = re.match(r'^(#{1,3})\s+(.+)', linea)
        if match_h:
            nivel = len(match_h.group(1))
            tag = "h2" if nivel <= 2 else "h3"
            resultado.append(f'<{tag}>{_inline(match_h.group(2))}</{tag}>')
            i += 1
            continue

        # Encabezados numerados: "1. RESUMEN EJECUTIVO"
        match_num = re.match(r'^(\d+)\.\s+\*?\*?([A-ZÁÉÍÓÚÑ][A-ZÁÉÍÓÚÑa-záéíóúñ\s]{2,})\*?\*?\s*$', linea)
        if match_num:
            resultado.append(f'<h3>{_inline(linea)}</h3>')
            i += 1
            continue

        # Listas con * o -
        if re.match(r'^[\*\-]\s+', linea):
            items = []
            while i < len(lineas) and re.match(r'^[\*\-]\s+', lineas[i]):
                item_texto = re.sub(r'^[\*\-]\s+', '', lineas[i])
                items.append(f'<li>{_inline(item_texto)}</li>')
                i += 1
            resultado.append('<ul>' + ''.join(items) + '</ul>')
            continue

        # Línea normal → párrafo
        resultado.append(f'<p>{_inline(linea)}</p>')
        i += 1

    return '\n'.join(resultado)


# ── Carga de datos ────────────────────────────────────────────────────────────

def load_stats() -> dict:
    report_path = REPORTS_DIR / "reporte-sum-datos.json"
    if not report_path.exists():
        print("⚠️  Reporte JSON no encontrado — saltando análisis Gemini")
        sys.exit(0)

    with open(report_path, encoding="utf-8") as f:
        data = json.load(f)

    stats    = {"critical": 0, "high": 0, "medium": 0, "low": 0, "alerts": []}
    risk_map = {"3": "critical", "2": "high", "1": "medium", "0": "low"}

    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            cat   = risk_map.get(str(alert.get("riskcode", -1)), "low")
            count = int(alert.get("count", 1))
            stats[cat] += count
            stats["alerts"].append({
                "name":     alert.get("name", ""),
                "risk":     alert.get("riskdesc", ""),
                "riskcode": alert.get("riskcode", 0),
                "solution": alert.get("solution", ""),
                "count":    count,
            })
    return stats


def build_prompt(stats: dict) -> str:
    alertas = ""
    for a in sorted(stats["alerts"], key=lambda x: x["count"], reverse=True):
        alertas += f"\n- [{a['risk']}] {a['name']} (x{a['count']})"
        if a.get("solution"):
            alertas += f"\n  Solución original (en inglés): {a['solution'][:200]}"

    return f"""Eres un experto en ciberseguridad. Analiza estas vulnerabilidades encontradas por OWASP ZAP
en los portales web de la Universidad Nacional Mayor de San Marcos (UNMSM) durante una auditoría académica.

RESUMEN NUMÉRICO:
- Críticas: {stats['critical']}
- Altas:    {stats['high']}
- Medias:   {stats['medium']}
- Bajas:    {stats['low']}

VULNERABILIDADES DETECTADAS (con soluciones en inglés que debes traducir):
{alertas}

Genera TODO en español, con este formato exacto:

1. RESUMEN EJECUTIVO
(Escribe 2-3 oraciones describiendo el estado general de seguridad)

2. TOP 3 RIESGOS MÁS URGENTES
- **Riesgo 1:** Explicación en lenguaje simple
- **Riesgo 2:** Explicación en lenguaje simple
- **Riesgo 3:** Explicación en lenguaje simple

3. RECOMENDACIONES CONCRETAS
- **Para [nombre vulnerabilidad]:** Pasos concretos para corregirlo (traducido al español)
- **Para [nombre vulnerabilidad]:** Pasos concretos para corregirlo (traducido al español)
- **Para [nombre vulnerabilidad]:** Pasos concretos para corregirlo (traducido al español)

4. CONCLUSIÓN
(Una oración final resumiendo la urgencia)

IMPORTANTE: Todas las soluciones deben estar en español, incluyendo la SOLUCION RECOMENDADA en el DETALLE DE ALERTAS. Máximo 450 palabras."""


# ── Guardar archivos ──────────────────────────────────────────────────────────

def save_txt(texto: str, now: str):
    path = REPORTS_DIR / "analisis-gemini.txt"
    with open(path, "w", encoding="utf-8") as f:
        f.write("=" * 60 + "\n")
        f.write("ANÁLISIS DE VULNERABILIDADES — GEMINI AI\n")
        f.write(f"Generado: {now}\n")
        f.write("=" * 60 + "\n\n")
        f.write(texto)
    print(f"✅ TXT guardado: {path.name}")

    summary_path = REPORTS_DIR / "gemini_summary.txt"
    with open(summary_path, "w", encoding="utf-8") as f:
        f.write(texto)
    print(f"✅ Summary guardado: {summary_path.name}")


def save_html(stats: dict, texto: str, now: str):
    cards_html = ""
    for key in ["critical", "high", "medium", "low"]:
        count = stats.get(key, 0)
        color = RISK_COLORS[key]
        label = RISK_LABELS[key]
        cards_html += f"""
        <div class="card" style="border-left:5px solid {color};">
          <div class="card-count" style="color:{color};">{count}</div>
          <div class="card-label">{label}</div>
        </div>"""

    rows_html = ""
    for a in sorted(stats.get("alerts", []), key=lambda x: int(x.get("riskcode", 0)), reverse=True):
        rc    = int(a.get("riskcode", 0))
        cat   = {3: "critical", 2: "high", 1: "medium", 0: "low"}.get(rc, "low")
        color = RISK_COLORS[cat]
        sol   = a.get("solution", "N/A")[:260]
        rows_html += f"""
        <tr>
          <td><span class="badge" style="background:{color};">{a.get('risk','')}</span></td>
          <td><strong>{a.get('name','')}</strong></td>
          <td style="text-align:center;">{a.get('count','')}</td>
          <td class="sol-cell">{sol}</td>
        </tr>"""

    # ✅ Markdown de Gemini convertido a HTML limpio
    gemini_html = markdown_to_html(texto)

    html = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Auditoría UNMSM — Análisis Gemini AI</title>
  <style>
    *{{box-sizing:border-box;margin:0;padding:0}}
    body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#f1f5f9;color:#1e293b;line-height:1.7}}
    header{{background:linear-gradient(135deg,#1e1b4b,#4c1d95);color:#fff;padding:2.5rem 2rem;text-align:center}}
    header h1{{font-size:1.75rem;margin-bottom:.3rem}}
    header p{{opacity:.8;font-size:.93rem}}
    .badge-gen{{display:inline-block;margin-top:.7rem;background:rgba(255,255,255,.15);border-radius:999px;padding:.25rem .9rem;font-size:.82rem}}
    .container{{max-width:1100px;margin:2rem auto;padding:0 1.5rem}}
    h2{{font-size:1.1rem;color:#4c1d95;margin:2rem 0 .8rem;border-bottom:2px solid #e2e8f0;padding-bottom:.35rem}}
    .cards{{display:grid;grid-template-columns:repeat(4,1fr);gap:1rem}}
    @media(max-width:600px){{.cards{{grid-template-columns:repeat(2,1fr)}}}}
    .card{{background:#fff;border-radius:10px;padding:1.2rem;text-align:center;box-shadow:0 1px 4px rgba(0,0,0,.08)}}
    .card-count{{font-size:2.2rem;font-weight:700}}
    .card-label{{font-size:.82rem;color:#64748b;margin-top:.15rem}}
    .gemini-box{{background:#fff;border-radius:10px;padding:1.8rem 2rem;
                 box-shadow:0 1px 4px rgba(0,0,0,.08);border-top:4px solid #7c3aed}}
    .gemini-box h2{{color:#4c1d95;font-size:1rem;margin:1.4rem 0 .5rem;
                    border-bottom:1px solid #e2e8f0;padding-bottom:.3rem}}
    .gemini-box h3{{color:#7c3aed;font-size:.97rem;margin:1.2rem 0 .4rem}}
    .gemini-box p{{margin:.45rem 0;color:#334155;font-size:.93rem}}
    .gemini-box ul{{margin:.4rem 0 .4rem 1.4rem;color:#334155;font-size:.93rem}}
    .gemini-box li{{margin:.3rem 0}}
    .gemini-box strong{{color:#1e293b}}
    .table-wrap{{background:#fff;border-radius:10px;overflow:hidden;box-shadow:0 1px 4px rgba(0,0,0,.08)}}
    table{{width:100%;border-collapse:collapse;font-size:.88rem}}
    th{{background:#1e1b4b;color:#fff;padding:.75rem 1rem;text-align:left;font-weight:600}}
    td{{padding:.65rem 1rem;border-bottom:1px solid #f1f5f9;vertical-align:top}}
    tr:hover td{{background:#f8fafc}}
    .badge{{color:#fff;padding:.18rem .65rem;border-radius:999px;font-size:.76rem;font-weight:600;white-space:nowrap}}
    .sol-cell{{color:#475569;font-size:.80rem;max-width:360px}}
    footer{{text-align:center;padding:2rem;color:#94a3b8;font-size:.8rem}}
  </style>
</head>
<body>
<header>
  <h1>🔒 Auditoría UNMSM — Pipeline de Seguridad</h1>
  <p>Proyecto Final · Grupo 01 · Auditoría y Seguridad de Sistemas de Información</p>
  <span class="badge-gen">🤖 Análisis por Gemini AI · {now}</span>
</header>
<div class="container">
  <h2>📊 Resumen de Vulnerabilidades</h2>
  <div class="cards">{cards_html}</div>

  <h2>🤖 Análisis de Gemini AI</h2>
  <div class="gemini-box">{gemini_html}</div>

  <h2>📋 Detalle de Alertas — OWASP ZAP</h2>
  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Severidad</th><th>Vulnerabilidad</th>
          <th style="text-align:center">Ocurrencias</th><th>Solución Recomendada</th>
        </tr>
      </thead>
      <tbody>{rows_html}</tbody>
    </table>
  </div>
</div>
<footer>Universidad Nacional Mayor de San Marcos · OWASP ZAP + Gemini AI · {now}</footer>
</body>
</html>"""

    path = REPORTS_DIR / "analisis-gemini.html"
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"✅ HTML guardado: {path.name}")


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        print("⚠️  GEMINI_API_KEY no configurada — saltando análisis Gemini")
        print("   Windows:   set GEMINI_API_KEY=tu-clave")
        print("   Mac/Linux: export GEMINI_API_KEY='tu-clave'")
        sys.exit(0)

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    stats = load_stats()

    print(f"📊 Críticas={stats['critical']} | Altas={stats['high']} | "
          f"Medias={stats['medium']} | Bajas={stats['low']}")
    print("🤖 Llamando a Gemini AI (capa gratuita)...")

    try:
        from google import genai
    except ImportError:
        subprocess.run([sys.executable, "-m", "pip", "install", "google-genai", "-q"], check=True)
        from google import genai

    # ✅ Modelo gratuito y disponible
    client   = genai.Client(api_key=api_key)
    response = client.models.generate_content(
        model="gemini-3-flash-preview",
        contents=build_prompt(stats),
    )
    texto = response.text
    now   = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    save_txt(texto, now)
    save_html(stats, texto, now)

    print("\n" + "=" * 55)
    print("   ANÁLISIS DE GEMINI AI")
    print("=" * 55)
    print(texto)
    print("=" * 55 + "\n")


if __name__ == "__main__":
    main()