# 🔒 UNMSM Security Pipeline — OWASP ZAP + Docker

> **Proyecto Final — Auditoría y Seguridad de Sistemas de Información**  
> Grupo 01 | Universidad Nacional Mayor de San Marcos

Pipeline automatizado de seguridad DAST usando OWASP ZAP y Docker, alineado con los vectores de ataque identificados en el reporte de Google Threat Intelligence (CVE-2023-34362 y CVE-2024-55956).

---

## 🗂️ Estructura del Proyecto

```
unmsm-security-pipeline/
│
├── .github/
│   └── workflows/
│       └── security-scan.yml       ← Pipeline GitHub Actions (CI/CD)
│
├── vulnerable-app/                 ← App vulnerable de demostración
│   ├── app.py                      ← Flask con SQLi, XSS, Upload sin validación
│   ├── requirements.txt
│   └── Dockerfile
│
├── zap/
│   └── zap-config.yaml             ← Configuración OWASP ZAP Automation
│
├── scripts/
│   └── run_pipeline.py             ← Script Python de automatización local
│
├── reports/                        ← Reportes generados (creado automáticamente)
│
├── docker-compose.yml              ← Orquestación de contenedores
├── .gitignore
└── README.md
```

---

## ⚡ Inicio Rápido

### Requisitos
- Docker Desktop instalado y corriendo
- Python 3.11+
- Git

### Opción A — Script automático (recomendado)
```bash
git clone https://github.com/TU-USUARIO/unmsm-security-pipeline
cd unmsm-security-pipeline

python3 scripts/run_pipeline.py
```

El script hace todo: construye imágenes, espera health check, lanza ZAP, analiza reportes y aplica Quality Gate.

### Opción B — Docker Compose manual
```bash
# Levantar solo la app objetivo
docker compose up -d vulnerable-app

# Ejecutar ZAP manualmente
docker compose run --rm zap-scanner

# Ver reportes generados
ls reports/
```

### Opción C — Ver app en el navegador (desarrollo)
```bash
docker compose up -d vulnerable-app
# Abrir http://localhost:5000
# Usuario: admin | Contraseña: admin123
```

---

## 🔗 Integración con los sistemas de tus compañeros

Cuando tus compañeros tengan sus sistemas listos, **solo hay que editar `docker-compose.yml`**:

```yaml
# Descomentar y ajustar este bloque en docker-compose.yml:
sistema-compas:
  image: nombre-de-su-imagen   # o build: ./ruta-a-su-app
  container_name: sistema-compas
  networks:
    security-net:
      ipv4_address: 172.20.0.11
  ports:
    - "8080:8080"
  healthcheck:
    test: ["CMD", "curl", "-f", "http://localhost:8080/"]
    interval: 5s
    retries: 10
```

Luego agregar el nuevo target en `zap/zap-config.yaml`:
```yaml
contexts:
  - name: "Sistema-Compas"
    urls:
      - "http://sistema-compas:8080"
```

---

## 🔍 Vulnerabilidades Simuladas

La app vulnerable incluye intencionalmente:

| Vulnerabilidad | Ruta | CVE Referenciada |
|---|---|---|
| SQL Injection en login | `POST /login` | CVE-2023-34362 |
| SQL Injection en búsqueda | `GET /buscar?q=` | CVE-2023-34362 |
| SQL Injection en API | `GET /api/tramite?id=` | CVE-2023-34362 |
| XSS Reflejado | `GET /notificacion?msg=` | OWASP A03 |
| File Upload sin validación | `POST /upload` | CVE-2024-55956 |
| Secret key débil | app.py línea 16 | OWASP A02 |
| Sin Rate Limiting | `/login` | OWASP A07 |

> ⚠️ **Esta app es SOLO para laboratorio educativo. Nunca desplegar en producción.**

---

## 📊 Quality Gate (Sección 2.3 del Proyecto)

El pipeline falla automáticamente si detecta:

| Severidad | Máximo Permitido |
|---|---|
| 🔴 Crítica | **0** |
| 🟠 Alta | **0** |
| 🟡 Media | Sin límite (solo reportar) |
| 🔵 Baja | Sin límite (solo reportar) |

En GitHub Actions, un build fallido bloquea el merge del Pull Request.

---

## 📈 GitHub Actions

El workflow `.github/workflows/security-scan.yml` se ejecuta:
- En cada **push** a `main` o `develop`
- En cada **Pull Request** hacia `main`
- **Manualmente** desde GitHub → Actions → "Run workflow"

Los reportes se guardan como **Artifacts** por 30 días en cada run.

---

## 🎓 Alineación con el Proyecto Académico

| Fase del Proyecto | Implementación en este Pipeline |
|---|---|
| Fase 1: Preparación | `docker-compose.yml` + health checks |
| Fase 2: Criterios y umbrales | Quality Gate en `run_pipeline.py` |
| Fase 3: Ejecución automatizada | `zap-config.yaml` (Spider + Active Scan) |
| Fase 4: Validación | Análisis JSON + filtros de alertas |
| Fase 5: Reporte | HTML + JSON + SARIF generados por ZAP |
| Sección 2.3 Controles | GitHub Actions workflow completo |

---

## 👥 Grupo 01

- Cartagena Valera Brush, Davis Leonardo (22200193)
- Marcos Juarez, Sergio André (22200176)  
- Suarez Bautista, Pablo Israel (22200132)
- Alarcon Palomino, Bryan Alexis (22200189)
- Asencios Ocaña, Jefferson Anthony (22200167)
