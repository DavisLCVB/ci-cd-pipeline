"""
Aplicación web vulnerable - Simulación de Portal UNMSM
Para fines académicos de auditoría de seguridad - Proyecto Final
ADVERTENCIA: Esta app contiene vulnerabilidades INTENCIONALES para demostración
"""

from flask import Flask, request, render_template_string, redirect, session, jsonify
import sqlite3
import os
import subprocess

app = Flask(__name__)
app.secret_key = "clave_super_insegura_123"  # VULN: Secret key débil

DB_PATH = "/tmp/unmsm.db"


def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY,
            username TEXT,
            password TEXT,
            rol TEXT,
            email TEXT
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS documentos (
            id INTEGER PRIMARY KEY,
            nombre TEXT,
            contenido TEXT,
            propietario TEXT
        )
    """)
    # Datos de prueba
    cursor.execute("INSERT OR IGNORE INTO usuarios VALUES (1, 'admin', 'admin123', 'administrador', 'admin@unmsm.edu.pe')")
    cursor.execute("INSERT OR IGNORE INTO usuarios VALUES (2, 'edgar.quispe10', 'password123', 'estudiante', 'edgar.quispe10@unmsm.edu.pe')")
    cursor.execute("INSERT OR IGNORE INTO usuarios VALUES (3, 'docente1', 'docente2024', 'docente', 'docente1@unmsm.edu.pe')")
    cursor.execute("INSERT OR IGNORE INTO documentos VALUES (1, 'Notas_2024', 'Nota: 18, 15, 12...', 'edgar.quispe10')")
    cursor.execute("INSERT OR IGNORE INTO documentos VALUES (2, 'Recibo_Pago', 'Monto: S/. 500.00', 'edgar.quispe10')")
    conn.commit()
    conn.close()


# ─── HTML Templates ───────────────────────────────────────────────────────────

LOGIN_TEMPLATE = """
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <title>SUM - UNMSM | Sistema Único de Matrículas</title>
    <style>
        body { font-family: Arial, sans-serif; background: #003366; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
        .card { background: white; padding: 40px; border-radius: 8px; width: 380px; box-shadow: 0 4px 20px rgba(0,0,0,0.3); }
        .logo { text-align: center; color: #003366; margin-bottom: 20px; }
        .logo h2 { margin: 0; font-size: 22px; }
        .logo p { margin: 4px 0; font-size: 13px; color: #666; }
        input { width: 100%; padding: 10px; margin: 8px 0; border: 1px solid #ddd; border-radius: 4px; box-sizing: border-box; font-size: 14px; }
        button { width: 100%; padding: 12px; background: #003366; color: white; border: none; border-radius: 4px; cursor: pointer; font-size: 15px; margin-top: 10px; }
        button:hover { background: #004488; }
        .error { color: red; font-size: 13px; margin-top: 8px; background: #ffe0e0; padding: 8px; border-radius: 4px; }
        .info { font-size: 12px; color: #888; text-align: center; margin-top: 15px; }
    </style>
</head>
<body>
    <div class="card">
        <div class="logo">
            <h2>🎓 UNMSM</h2>
            <p>Sistema Único de Matrículas</p>
            <p style="font-size:11px; color:#999;">sum.unmsm.edu.pe (simulado)</p>
        </div>
        <form method="POST" action="/login">
            <input type="text" name="username" placeholder="Usuario (ej: edgar.quispe10)" required>
            <input type="password" name="password" placeholder="Contraseña">
            <button type="submit">Ingresar al Sistema</button>
        </form>
        {% if error %}
        <div class="error">{{ error }}</div>
        {% endif %}
        <div class="info">Sistema de Gestión Académica v2.1</div>
    </div>
</body>
</html>
"""

DASHBOARD_TEMPLATE = """
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <title>SUM - Panel Principal</title>
    <style>
        body { font-family: Arial, sans-serif; background: #f0f2f5; margin: 0; }
        .navbar { background: #003366; color: white; padding: 12px 24px; display: flex; justify-content: space-between; align-items: center; }
        .content { padding: 24px; max-width: 900px; margin: 0 auto; }
        .card { background: white; padding: 20px; border-radius: 8px; margin-bottom: 16px; box-shadow: 0 2px 8px rgba(0,0,0,0.08); }
        .search-box { display: flex; gap: 8px; }
        input { padding: 8px 12px; border: 1px solid #ddd; border-radius: 4px; flex: 1; }
        button { padding: 8px 16px; background: #003366; color: white; border: none; border-radius: 4px; cursor: pointer; }
        table { width: 100%; border-collapse: collapse; margin-top: 12px; }
        th, td { padding: 10px; text-align: left; border-bottom: 1px solid #eee; font-size: 14px; }
        th { background: #f8f9fa; color: #333; font-weight: 600; }
        .upload-area { border: 2px dashed #ccc; border-radius: 8px; padding: 20px; text-align: center; margin-top: 12px; }
        .result { margin-top: 12px; padding: 10px; background: #f8f9fa; border-radius: 4px; font-size: 13px; }
        a { color: #003366; text-decoration: none; }
        a:hover { text-decoration: underline; }
    </style>
</head>
<body>
    <div class="navbar">
        <span>🎓 UNMSM - SUM | Bienvenido: {{ username }}</span>
        <a href="/logout" style="color:white;">Cerrar Sesión</a>
    </div>
    <div class="content">

        <!-- VULN: SQL Injection en búsqueda -->
        <div class="card">
            <h3>🔍 Búsqueda de Estudiantes</h3>
            <p style="font-size:13px;color:#666;">Busca por nombre o código de estudiante</p>
            <div class="search-box">
                <form method="GET" action="/buscar" style="display:flex;gap:8px;width:100%;">
                    <input type="text" name="q" placeholder="Ej: edgar o ' OR '1'='1" value="{{ query or '' }}">
                    <button type="submit">Buscar</button>
                </form>
            </div>
            {% if resultados is not none %}
            <div class="result">
                <strong>Resultados ({{ resultados|length }}):</strong>
                <table>
                    <tr><th>ID</th><th>Usuario</th><th>Email</th><th>Rol</th></tr>
                    {% for r in resultados %}
                    <tr><td>{{ r[0] }}</td><td>{{ r[1] }}</td><td>{{ r[4] }}</td><td>{{ r[3] }}</td></tr>
                    {% endfor %}
                </table>
            </div>
            {% endif %}
        </div>

        <!-- VULN: File upload sin validación -->
        <div class="card">
            <h3>📁 Subir Documentos</h3>
            <p style="font-size:13px;color:#666;">Sube comprobantes, recibos o archivos de matrícula</p>
            <form method="POST" action="/upload" enctype="multipart/form-data">
                <div class="upload-area">
                    <input type="file" name="archivo" style="border:none;">
                    <br><br>
                    <button type="submit">Subir Archivo</button>
                </div>
            </form>
            {% if upload_msg %}
            <div class="result">{{ upload_msg }}</div>
            {% endif %}
        </div>

        <!-- VULN: XSS reflejado -->
        <div class="card">
            <h3>📢 Notificaciones</h3>
            <form method="GET" action="/notificacion">
                <input type="text" name="msg" placeholder="Buscar notificación..." style="width:300px;">
                <button type="submit">Ver</button>
            </form>
            {% if notif %}
            <div class="result">Resultado: {{ notif | safe }}</div>
            {% endif %}
        </div>

    </div>
</body>
</html>
"""

TRAMITE_TEMPLATE = """
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <title>Trámite Online - UNMSM</title>
    <style>
        body { font-family: Arial, sans-serif; background: #f5f5f5; margin: 0; }
        .navbar { background: #8B0000; color: white; padding: 12px 24px; }
        .content { padding: 24px; max-width: 800px; margin: 0 auto; }
        .card { background: white; padding: 24px; border-radius: 8px; margin-bottom: 16px; box-shadow: 0 2px 6px rgba(0,0,0,0.1); }
        input, select, textarea { width: 100%; padding: 10px; margin: 6px 0 14px; border: 1px solid #ddd; border-radius: 4px; box-sizing: border-box; font-size: 14px; }
        button { padding: 10px 24px; background: #8B0000; color: white; border: none; border-radius: 4px; cursor: pointer; }
        .result { margin-top: 12px; padding: 12px; background: #fff3cd; border-radius: 4px; font-size: 13px; }
        label { font-size: 13px; color: #444; font-weight: 600; }
    </style>
</head>
<body>
    <div class="navbar">
        <h2 style="margin:0;">📋 UNMSM - Portal de Trámite Online</h2>
        <small>tramiteonline.unmsm.edu.pe (simulado)</small>
    </div>
    <div class="content">

        <!-- VULN: Command injection en campo de "validación" -->
        <div class="card">
            <h3>Solicitud de Constancia</h3>
            <form method="POST" action="/tramite/solicitud">
                <label>Código de Estudiante</label>
                <input type="text" name="codigo" placeholder="Ej: 22200193 o 22200193; ls">
                <label>Tipo de Trámite</label>
                <select name="tipo">
                    <option>Constancia de Matrícula</option>
                    <option>Constancia de Estudios</option>
                    <option>Certificado de Notas</option>
                </select>
                <label>Adjuntar DNI o Recibo (PDF, PNG, PHP...)</label>
                <input type="file" name="evidencia">
                <button type="submit">Enviar Solicitud</button>
            </form>
            {% if tramite_result %}
            <div class="result">{{ tramite_result }}</div>
            {% endif %}
        </div>

        <!-- API endpoint vulnerable -->
        <div class="card">
            <h3>Consultar Estado de Trámite (API)</h3>
            <p style="font-size:13px;color:#666;">GET /api/tramite?id=1 — Consulta el estado de tu trámite</p>
            <form method="GET" action="/api/tramite">
                <input type="text" name="id" placeholder="ID de trámite (ej: 1 o 1 UNION SELECT...)">
                <button type="submit">Consultar</button>
            </form>
        </div>

    </div>
</body>
</html>
"""


# ─── Rutas ────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template_string(LOGIN_TEMPLATE, error=None)


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    # VULN: SQL Injection en login — NO usar en producción jamás
    query = f"SELECT * FROM usuarios WHERE username='{username}' AND password='{password}'"
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute(query)
        user = cursor.fetchone()
        conn.close()
    except Exception as e:
        return render_template_string(LOGIN_TEMPLATE, error=f"Error DB: {str(e)}")

    if user:
        session["username"] = user[1]
        return redirect("/dashboard")
    else:
        return render_template_string(LOGIN_TEMPLATE, error="Credenciales incorrectas")


@app.route("/dashboard")
def dashboard():
    if "username" not in session:
        return redirect("/")
    return render_template_string(DASHBOARD_TEMPLATE,
                                   username=session["username"],
                                   resultados=None, query=None,
                                   upload_msg=None, notif=None)


@app.route("/buscar")
def buscar():
    if "username" not in session:
        return redirect("/")
    q = request.args.get("q", "")
    resultados = []
    error_msg = None

    # VULN: SQL Injection directa
    query = f"SELECT * FROM usuarios WHERE username LIKE '%{q}%' OR email LIKE '%{q}%'"
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute(query)
        resultados = cursor.fetchall()
        conn.close()
    except Exception as e:
        error_msg = str(e)

    return render_template_string(DASHBOARD_TEMPLATE,
                                   username=session.get("username"),
                                   resultados=resultados, query=q,
                                   upload_msg=error_msg, notif=None)


@app.route("/upload", methods=["POST"])
def upload():
    if "username" not in session:
        return redirect("/")
    archivo = request.files.get("archivo")
    msg = "No se subió ningún archivo."
    if archivo:
        # VULN: Sin validación de tipo MIME ni extensión
        filename = archivo.filename
        save_path = f"/tmp/uploads/{filename}"
        os.makedirs("/tmp/uploads", exist_ok=True)
        archivo.save(save_path)
        msg = f"Archivo '{filename}' subido exitosamente en {save_path}"
    return render_template_string(DASHBOARD_TEMPLATE,
                                   username=session.get("username"),
                                   resultados=None, query=None,
                                   upload_msg=msg, notif=None)


@app.route("/notificacion")
def notificacion():
    # VULN: XSS reflejado — no sanitiza la entrada
    msg = request.args.get("msg", "")
    return render_template_string(DASHBOARD_TEMPLATE,
                                   username=session.get("username", "invitado"),
                                   resultados=None, query=None,
                                   upload_msg=None, notif=msg)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


# ─── Portal Trámite Online ────────────────────────────────────────────────────

@app.route("/tramite")
def tramite():
    return render_template_string(TRAMITE_TEMPLATE, tramite_result=None)


@app.route("/tramite/solicitud", methods=["POST"])
def tramite_solicitud():
    codigo = request.form.get("codigo", "")
    tipo = request.form.get("tipo", "")

    # VULN: Command Injection simulado (solo echo, no exec real en demo)
    # En producción real esto sería: subprocess.run(f"validate_student {codigo}", shell=True)
    result = f"Solicitud registrada para código: {codigo} | Trámite: {tipo}"

    # VULN: Refleja datos sin sanitizar
    evidencia = request.files.get("evidencia")
    if evidencia and evidencia.filename:
        os.makedirs("/tmp/evidencias", exist_ok=True)
        evidencia.save(f"/tmp/evidencias/{evidencia.filename}")
        result += f" | Archivo adjuntado: {evidencia.filename}"

    return render_template_string(TRAMITE_TEMPLATE, tramite_result=result)


@app.route("/api/tramite")
def api_tramite():
    # VULN: SQL Injection en parámetro de API REST
    tramite_id = request.args.get("id", "1")
    query = f"SELECT * FROM documentos WHERE id={tramite_id}"
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute(query)
        rows = cursor.fetchall()
        conn.close()
        return jsonify({"status": "ok", "data": rows})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/health")
def health():
    return jsonify({"status": "ok", "app": "UNMSM-Vulnerable-Lab", "version": "1.0"})


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, debug=True)
