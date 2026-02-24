#!/usr/bin/env python3
"""
Pipeline de Seguridad UNMSM - OWASP ZAP + Gemini AI
Proyecto Final — Auditoría y Seguridad de Sistemas de Información
"""

import subprocess
import sys
import json
import time
import re
import os
from pathlib import Path
from datetime import datetime

RED     = "\033[91m"
GREEN   = "\033[92m"
YELLOW  = "\033[93m"
BLUE    = "\033[94m"
MAGENTA = "\033[95m"
CYAN    = "\033[96m"
BOLD    = "\033[1m"
RESET   = "\033[0m"

BASE_DIR     = Path(__file__).parent.parent
REPORTS_DIR  = BASE_DIR / "reports"
COMPOSE_FILE = BASE_DIR / "docker-compose.yml"

MAX_CRITICAL = 0
MAX_HIGH     = 0


# ── Markdown → HTML ───────────────────────────────────────────────────────────

def _inline(texto: str) -> str:
    """Convierte **negrita** y *cursiva* a HTML."""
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

        # Separadores sueltos (###, ---, ***)
        if linea.strip() in ("###", "---", "***", ""):
            resultado.append("<br>") if linea.strip() == "" else None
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

        # Encabezados numerados: "1. RESUMEN EJECUTIVO" o "1. **Título**"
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


# ── Utilidades ────────────────────────────────────────────────────────────────

def log(msg, level="INFO"):
    colors = {"INFO": CYAN, "OK": GREEN, "WARN": YELLOW,
              "ERROR": RED, "SECTION": BOLD + MAGENTA, "STEP": BOLD + BLUE}
    prefix = {"INFO": "ℹ", "OK": "✅", "WARN": "⚠",
              "ERROR": "❌", "SECTION": "═", "STEP": "▶"}.get(level, "•")
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"{colors.get(level, RESET)}[{ts}] {prefix}  {msg}{RESET}")


def run_cmd(cmd, capture=False):
    log(f"CMD: {' '.join(cmd)}", "INFO")
    return subprocess.run(cmd, capture_output=capture, text=True, cwd=str(BASE_DIR))


def check_dependencies():
    log("Verificando dependencias...", "STEP")
    for tool in [["docker", "--version"], ["docker", "compose", "version"]]:
        r = run_cmd(tool, capture=True)
        if r.returncode != 0:
            log(f"'{tool[0]}' no encontrado.", "ERROR")
            sys.exit(1)
    log("Docker OK", "OK")


def create_reports_dir():
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def build_and_start():
    log("Construyendo imagen de la app...", "STEP")
    run_cmd(["docker", "compose", "-f", str(COMPOSE_FILE), "build", "vulnerable-app"])
    log("Iniciando contenedores...", "STEP")
    run_cmd(["docker", "compose", "-f", str(COMPOSE_FILE), "up", "-d", "vulnerable-app"])
    log("Contenedores iniciados.", "OK")


def wait_for_target(url="http://localhost:5000/health", timeout=60):
    log("Esperando que la app este lista...", "STEP")
    import urllib.request
    start = time.time()
    while time.time() - start < timeout:
        try:
            with urllib.request.urlopen(url, timeout=3) as r:
                if r.status == 200:
                    log("App lista!", "OK")
                    return True
        except Exception:
            pass
        print(".", end="", flush=True)
        time.sleep(2)
    print()
    log("Timeout: la app no respondio.", "ERROR")
    return False


def run_zap():
    log("Lanzando OWASP ZAP Scanner...", "SECTION")
    run_cmd(["docker", "compose", "-f", str(COMPOSE_FILE), "run", "--rm", "zap-scanner"])
    log("ZAP finalizado.", "OK")


def parse_report():
    report_path = REPORTS_DIR / "reporte-sum-datos.json"
    if not report_path.exists():
        log("Reporte JSON no encontrado.", "WARN")
        return {}

    with open(report_path) as f:
        data = json.load(f)

    stats = {"critical": 0, "high": 0, "medium": 0, "low": 0, "alerts": []}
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


def _ensure_genai():
    try:
        from google import genai
        return genai
    except ImportError:
        log("Instalando libreria google-genai...", "INFO")
        subprocess.run([sys.executable, "-m", "pip", "install", "google-genai", "-q"], check=True)
        from google import genai
        return genai


def analizar_con_gemini(stats: dict):
    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        log("GEMINI_API_KEY no encontrada — saltando analisis IA.", "WARN")
        log("Windows CMD:   set GEMINI_API_KEY=tu-clave", "WARN")
        log("Mac/Linux:     export GEMINI_API_KEY='tu-clave'", "WARN")
        return None

    if not stats:
        log("Sin datos de vulnerabilidades para analizar.", "WARN")
        return None

    log("Analizando con Gemini (capa gratuita)...", "SECTION")
    genai = _ensure_genai()

    # Construir lista de alertas con soluciones — pedimos a Gemini que traduzca todo
    alertas_texto = ""
    for a in sorted(stats.get("alerts", []), key=lambda x: x["count"], reverse=True):
        alertas_texto += f"\n- [{a['risk']}] {a['name']} (x{a['count']})"
        if a.get("solution"):
            alertas_texto += f"\n  Solución original (en inglés): {a['solution'][:200]}"

    prompt = f"""Eres un experto en ciberseguridad. Analiza estas vulnerabilidades encontradas por OWASP ZAP
en los portales web de la Universidad Nacional Mayor de San Marcos (UNMSM) durante una auditoría académica.

RESUMEN NUMÉRICO:
- Críticas: {stats.get('critical', 0)}
- Altas:    {stats.get('high', 0)}
- Medias:   {stats.get('medium', 0)}
- Bajas:    {stats.get('low', 0)}

VULNERABILIDADES DETECTADAS (con soluciones en inglés que debes traducir):
{alertas_texto}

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

    try:
        client   = _ensure_genai().Client(api_key=api_key)
        response = client.models.generate_content(
            model="gemini-3-flash-preview",   # gratuito y disponible
            contents=prompt,
        )
        texto = response.text
        now   = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # TXT
        txt_path = REPORTS_DIR / "analisis-gemini.txt"
        with open(txt_path, "w", encoding="utf-8") as f:
            f.write("=" * 60 + "\n")
            f.write("ANÁLISIS DE VULNERABILIDADES — GEMINI AI\n")
            f.write(f"Generado: {now}\n")
            f.write("=" * 60 + "\n\n")
            f.write(texto)
        log(f"TXT guardado: {txt_path.name}", "OK")

        # HTML
        html_path = REPORTS_DIR / "analisis-gemini.html"
        _generar_html(stats, texto, now, html_path)
        log(f"HTML guardado: {html_path.name}", "OK")

        # Consola
        print(f"\n{BOLD}{CYAN}{'='*60}")
        print("   ANÁLISIS DE GEMINI AI")
        print(f"{'='*60}{RESET}")
        print(texto)
        print(f"{BOLD}{CYAN}{'='*60}{RESET}\n")

        return texto

    except Exception as e:
        log(f"Error al llamar a Gemini: {e}", "ERROR")
        return None


def _generar_html(stats: dict, texto: str, now: str, output_path: Path):
    RISK_COLORS = {"critical": "#dc2626", "high": "#ea580c",
                   "medium":   "#ca8a04", "low":  "#2563eb"}
    RISK_LABELS = {"critical": "🔴 Crítica", "high": "🟠 Alta",
                   "medium":   "🟡 Media",   "low":  "🔵 Baja"}

    # Tarjetas de resumen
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

    # Tabla de alertas — solución en español pedida a Gemini en el prompt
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

    # ✅ Convertir Markdown de Gemini a HTML limpio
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

    /* Gemini box — estilos para el HTML generado */
    .gemini-box{{background:#fff;border-radius:10px;padding:1.8rem 2rem;
                 box-shadow:0 1px 4px rgba(0,0,0,.08);border-top:4px solid #7c3aed}}
    .gemini-box h2{{color:#4c1d95;font-size:1rem;margin:1.4rem 0 .5rem;
                    border-bottom:1px solid #e2e8f0;padding-bottom:.3rem}}
    .gemini-box h3{{color:#7c3aed;font-size:.97rem;margin:1.2rem 0 .4rem}}
    .gemini-box p{{margin:.45rem 0;color:#334155;font-size:.93rem}}
    .gemini-box ul{{margin:.4rem 0 .4rem 1.4rem;color:#334155;font-size:.93rem}}
    .gemini-box li{{margin:.3rem 0}}
    .gemini-box strong{{color:#1e293b}}

    /* Tabla */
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

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)


def print_summary(stats):
    if not stats:
        return
    print(f"\n{BOLD}{'='*50}{RESET}")
    print(f"{BOLD}   VULNERABILIDADES DETECTADAS POR ZAP{RESET}")
    print(f"{BOLD}{'='*50}{RESET}")
    print(f"  {RED}{BOLD}Criticas: {stats.get('critical', 0)}{RESET}")
    print(f"  {RED}Altas:     {stats.get('high', 0)}{RESET}")
    print(f"  {YELLOW}Medias:    {stats.get('medium', 0)}{RESET}")
    print(f"  {CYAN}Bajas:     {stats.get('low', 0)}{RESET}")
    print(f"{BOLD}{'='*50}{RESET}\n")


def quality_gate(stats):
    log("Aplicando Quality Gate...", "SECTION")
    c = stats.get("critical", 0)
    h = stats.get("high", 0)
    if c > MAX_CRITICAL or h > MAX_HIGH:
        log(f"QUALITY GATE FALLIDO — Criticas: {c}, Altas: {h}", "ERROR")
        return False
    log("Quality Gate PASADO", "OK")
    return True


def cleanup():
    log("Limpiando entorno Docker...", "STEP")
    run_cmd(["docker", "compose", "-f", str(COMPOSE_FILE), "down", "--remove-orphans"])
    log("Entorno limpio.", "OK")


def main():
    print(f"\n{BOLD}{MAGENTA}")
    print("╔══════════════════════════════════════════════════════╗")
    print("║   UNMSM Security Pipeline — ZAP + Gemini AI         ║")
    print("║   Proyecto Final · Auditoría y Seguridad de SI       ║")
    print("╚══════════════════════════════════════════════════════╝")
    print(f"{RESET}")

    start  = time.time()
    passed = False

    try:
        check_dependencies()
        create_reports_dir()
        build_and_start()

        if not wait_for_target():
            sys.exit(1)

        run_zap()

        stats = parse_report()
        print_summary(stats)

        analizar_con_gemini(stats)

        passed = quality_gate(stats)

        log("Reportes generados:", "OK")
        for f in sorted(REPORTS_DIR.glob("*")):
            log(f"  {f.name}", "INFO")

    except KeyboardInterrupt:
        log("Interrumpido por el usuario.", "WARN")
    finally:
        elapsed = time.time() - start
        log(f"Tiempo total: {elapsed:.1f}s ({elapsed/60:.1f} min)", "INFO")
        cleanup()

    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()