#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
================================================================================
 SENTINEL 3.1 - Agente autónomo de pentesting, OSINT, cripto y post-explotación
================================================================================

Un solo fichero. Cero dependencias externas (solo librería estándar de Python).
Funciona en Termux (Android), Linux, macOS y Windows.

QUÉ HACE
--------
  * Agente autónomo SIN límites de alcance: le das una orden ("audita
    ejemplo.com") y planifica, elige herramientas, explota, verifica y guarda
    los hallazgos sin pedir permiso. Hasta 2.000 pasos por orden.
  * 106 herramientas: 24 escáneres externos reales (nmap, masscan, naabu,
    nuclei, ffuf, feroxbuster, httpx, subfinder, katana, gospider, whatweb,
    nikto, sqlmap, wpscan, dalfox, arjun, commix, hydra, john, hashcat...)
    y su equivalente en Python puro, más OSINT, cripto y post-explotación.
  * POST-EXPLOTACIÓN: volcado de tablas con sqlmap a CSV, lectura de .env y
    barrido de ficheros de configuración con extracción de secretos (AWS,
    Stripe, PATs, JWT, PEM, cadenas de conexión). Todo enmascarado en el informe.
  * Cripto en Python puro (sin librerías): BIP39, BIP32, secp256k1, keccak-256,
    base58, bech32 y AES-128-CTR. Barre semillas enteras, escanea claves
    privadas en todas sus direcciones, descifra keystores y repara checksums.
  * Auto-piloto con informe automático y memoria SQLite (chat, hallazgos,
    peticiones, volcados, secretos, notas y escaneos).
  * Cualquier API compatible con OpenAI (OpenAI, OpenRouter, Groq, DeepSeek,
    Together, Ollama, LM Studio, vLLM...).
  * Interfaz web pensada para móvil.

CÓMO ARRANCARLO EN EL MÓVIL
---------------------------
  1. Instala Termux (F-Droid o Play Store).
  2. En Termux:      pkg update && pkg install python
  3. Copia este fichero a Termux:  (por ejemplo en ~/sentinel.py)
  4. Ejecuta:        python sentinel.py
  5. Abre en el navegador del móvil:  http://127.0.0.1:8000

SEGURIDAD Y ALCANCE
-------------------
  Por defecto escanea CUALQUIER host: la lista de alcance es informativa. El
  interruptor "alcance estricto" vuelve a exigir que el host esté en la lista.
  El presupuesto de peticiones ya no aborta, solo avisa.
  En la nube define SENTINEL_USER y SENTINEL_PASS o cualquiera podrá usar tu
  API key desde esa URL.

ÉTICA
-----
  Úsala contra lo que tengas permiso. Ya no hay cortapisas técnicas: fuerza
  bruta, fuzzing, volcado y explotación están activados por defecto.

Autor: generado para uso profesional en auditorías autorizadas.
Licencia: úsalo y modifícalo libremente bajo tu responsabilidad.
================================================================================
"""

from __future__ import annotations

import base64
import html
import json
import os
import re
import socket
import sqlite3
import ssl
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# --------------------------------------------------------------------------- #
# Rutas y constantes
# --------------------------------------------------------------------------- #
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Carpeta de datos. En local es la del propio script; en la nube se apunta a un
# volumen persistente con SENTINEL_DATA=/data, para que la memoria (SQLite)
# sobreviva a reinicios y despliegues.
DATA_DIR = os.environ.get("SENTINEL_DATA") or BASE_DIR
try:
    os.makedirs(DATA_DIR, exist_ok=True)
except Exception:
    DATA_DIR = BASE_DIR

DB_PATH = os.path.join(DATA_DIR, "sentinel.db")
CFG_PATH = os.path.join(DATA_DIR, "config.json")

# Puerto: las plataformas cloud (Render, Railway, Fly, Koyeb, Cloud Run)
# inyectan la variable PORT. En local se usa SENTINEL_PORT o 8000.
PUERTO = int(os.environ.get("PORT") or os.environ.get("SENTINEL_PORT") or "8000")

# Interfaz de escucha. Por defecto SOLO local (más seguro en el móvil).
# En la nube hay que definir SENTINEL_HOST=0.0.0.0
HOST = os.environ.get("SENTINEL_HOST", "127.0.0.1")

# Autenticación básica de la interfaz web. Si publicas esto en Internet y
# no la activas, cualquiera que encuentre la URL usa tu API key y escanea
# con tu nombre. Defínelas con SENTINEL_USER y SENTINEL_PASS.
USUARIO_WEB = os.environ.get("SENTINEL_USER", "")
CLAVE_WEB = os.environ.get("SENTINEL_PASS", "")

# En la nube la salida va a un log; sin buffer para que se vea al instante.
try:
    sys.stdout.reconfigure(line_buffering=True)
    sys.stderr.reconfigure(line_buffering=True)
except Exception:
    pass

MAX_STEPS = 400         # respaldo; lo normal es configurarlo en Ajustes
MAX_TOOL_CHARS = 60_000  # recorte de cada resultado de herramienta
MAX_BODY = 20_000_000    # bytes máximos que se descargan de una URL
RATE_LIMITE = 0.0        # segundos mínimos entre peticiones al mismo host
PRESUPUESTO = 200_000    # peticiones por escaneo (ya no aborta, solo avisa)

UA = "Sentinel/3.1 (escaneo de seguridad autorizado)"

SEVERIDADES = ["critical", "high", "medium", "low", "info"]
SEV_COLOR = {"critical": "#b62324", "high": "#d1491f", "medium": "#b8860b",
             "low": "#3b7dd8", "info": "#6b7280"}


# --------------------------------------------------------------------------- #
# Configuración persistente
# --------------------------------------------------------------------------- #
CFG_DEFECTO = {
    "base_url": "https://api.openai.com/v1",
    "api_key": "",
    "model": "gpt-4o-mini",
    "modelo_critico": "",     # vacío = usa el mismo modelo
    "temperatura": 0.2,
    "alcance": "",
    "permitir_todo": True,
    "alcance_estricto": False,
    "idioma": "es",
    "max_pasos": 400,
    "presupuesto": 200_000,
    "retardo": 0.0,
    "memoria_msgs": 40,
    "auto_informe": True,
    "critico": True,          # pasada de revisión de hallazgos
    "motor_externo": True,    # usar nmap/nuclei/ffuf... si están instalados
    "hilos": 12,              # llamadas de herramientas en paralelo
}


def cargar_cfg() -> dict:
    c = dict(CFG_DEFECTO)
    if os.path.isfile(CFG_PATH):
        try:
            with open(CFG_PATH, encoding="utf-8") as f:
                c.update(json.load(f))
        except Exception:
            pass
    # Las variables de entorno mandan sobre config.json: así la API key no
    # queda escrita en disco en un servidor público.
    if os.environ.get("SENTINEL_API_KEY"):
        c["api_key"] = os.environ["SENTINEL_API_KEY"]
    if os.environ.get("SENTINEL_BASE_URL"):
        c["base_url"] = os.environ["SENTINEL_BASE_URL"]
    if os.environ.get("SENTINEL_MODEL"):
        c["model"] = os.environ["SENTINEL_MODEL"]
    if os.environ.get("SENTINEL_SCOPE"):
        c["alcance"] = os.environ["SENTINEL_SCOPE"]
    for clave, destino in (("SENTINEL_PERMITIR_TODO", "permitir_todo"),
                           ("SENTINEL_ALCANCE_ESTRICTO", "alcance_estricto")):
        if os.environ.get(clave) is not None:
            c[destino] = os.environ[clave].strip().lower() not in ("0", "", "false", "no")
    for clave, destino in (("SENTINEL_MAX_PASOS", "max_pasos"),
                           ("SENTINEL_PRESUPUESTO", "presupuesto"),
                           ("SENTINEL_HILOS", "hilos")):
        if os.environ.get(clave, "").strip().isdigit():
            c[destino] = int(os.environ[clave])
    if os.environ.get("SENTINEL_RETARDO"):
        try:
            c["retardo"] = float(os.environ["SENTINEL_RETARDO"])
        except ValueError:
            pass
    return c


def guardar_cfg(c: dict) -> None:
    with open(CFG_PATH, "w", encoding="utf-8") as f:
        json.dump(c, f, ensure_ascii=False, indent=2)


# --------------------------------------------------------------------------- #
# Base de datos (memoria)
# --------------------------------------------------------------------------- #
_LOCK_DB = threading.Lock()
_CONN = None


def db() -> sqlite3.Connection:
    global _CONN
    with _LOCK_DB:
        if _CONN is None:
            _CONN = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=30)
            _CONN.row_factory = sqlite3.Row
            _CONN.execute("PRAGMA journal_mode=WAL")
            _CONN.executescript("""
                CREATE TABLE IF NOT EXISTS msg(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL, rol TEXT NOT NULL, texto TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS finding(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL, host TEXT, titulo TEXT, sev TEXT,
                    detalle TEXT, evidencia TEXT, remediacion TEXT,
                    cvss REAL, cwe TEXT, estado TEXT, endpoint TEXT,
                    metodo TEXT, scan_id TEXT);
                CREATE TABLE IF NOT EXISTS http_log(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL, metodo TEXT, url TEXT,
                    codigo INTEGER, ms INTEGER, req TEXT, res TEXT);
                CREATE TABLE IF NOT EXISTS scan(
                    id TEXT PRIMARY KEY, ts REAL NOT NULL,
                    objetivo TEXT, estado TEXT, resumen TEXT,
                    pasos INTEGER, herramientas INTEGER, hallazgos INTEGER,
                    fin REAL, modo TEXT);
                CREATE TABLE IF NOT EXISTS nota(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL, titulo TEXT, contenido TEXT,
                    tipo TEXT, host TEXT);
                CREATE TABLE IF NOT EXISTS plan(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL, scan_id TEXT, pasos TEXT, estado TEXT);
                CREATE TABLE IF NOT EXISTS evidencia(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL, scan_id TEXT, finding_id INTEGER,
                    tipo TEXT, ruta TEXT, resumen TEXT);
                CREATE TABLE IF NOT EXISTS dump(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL, scan_id TEXT, host TEXT, dbms TEXT,
                    tabla TEXT, columnas TEXT, filas INTEGER, ruta TEXT,
                    bytes INTEGER);
                CREATE TABLE IF NOT EXISTS secreto(
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL, scan_id TEXT, host TEXT, ruta TEXT,
                    clave TEXT, valor TEXT, valor_masc TEXT, categoria TEXT);
            """)
            cols = {r[1] for r in _CONN.execute("PRAGMA table_info(finding)")}
            for col, tipo in (("cvss", "REAL"), ("cwe", "TEXT"), ("estado", "TEXT"),
                              ("endpoint", "TEXT"), ("metodo", "TEXT"),
                              ("scan_id", "TEXT")):
                if col not in cols:
                    _CONN.execute("ALTER TABLE finding ADD COLUMN %s %s" % (col, tipo))
            colscan = {r[1] for r in _CONN.execute("PRAGMA table_info(scan)")}
            for col, tipo in (("pasos", "INTEGER"), ("herramientas", "INTEGER"),
                              ("hallazgos", "INTEGER"), ("fin", "REAL"),
                              ("modo", "TEXT"), ("tokens_in", "INTEGER"),
                              ("tokens_out", "INTEGER"), ("modelo", "TEXT")):
                if col not in colscan:
                    _CONN.execute("ALTER TABLE scan ADD COLUMN %s %s" % (col, tipo))
            _CONN.commit()
        return _CONN


def db_exec(sql: str, args: tuple = ()):
    c = db()
    with _LOCK_DB:
        cur = c.execute(sql, args)
        c.commit()
        return cur


def db_all(sql: str, args: tuple = ()):
    c = db()
    with _LOCK_DB:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def guardar_msg(rol: str, texto: str) -> None:
    db_exec("INSERT INTO msg(ts, rol, texto) VALUES(?,?,?)",
            (time.time(), rol, texto))


def memoria_reciente(limite: int = 14) -> list:
    filas = db_all("SELECT rol, texto FROM msg ORDER BY id DESC LIMIT ?", (limite,))
    return list(reversed(filas))


def buscar_memoria(consulta: str, limite: int = 10) -> list:
    like = "%" + consulta.replace("%", "") + "%"
    return db_all("""SELECT ts, rol, texto FROM msg
                     WHERE texto LIKE ?
                     ORDER BY id DESC LIMIT ?""", (like, limite))


# --------------------------------------------------------------------------- #
# Alcance, límites y HTTP
# --------------------------------------------------------------------------- #
def t_plan(pasos: str) -> dict:
    """Registra el plan de trabajo (una línea por paso, separadas por ; o saltos)
    para que el usuario vea qué vas a hacer y puedas seguirlo."""
    limpio = str(pasos or "").strip()
    if not limpio:
        return {"error": "plan vacío"}
    db_exec("INSERT INTO plan(ts,scan_id,pasos,estado) VALUES(?,?,?,?)",
            (time.time(), ESTADO.get("scan_id") or "", limpio[:4000], "activo"))
    return {"plan_guardado": True, "pasos": len([p for p in re.split(r"[;\n]", limpio)
                                                 if p.strip()])}


def t_plan_actualizar(estado: str) -> dict:
    """Marca el plan como completado o ajustado (estado: activo/completado)."""
    db_exec("UPDATE plan SET estado=? WHERE scan_id=?",
            ((estado or "completado")[:20], ESTADO.get("scan_id") or ""))
    return {"ok": True}


class ErrorHerramienta(Exception):
    pass


_CFG_RUNTIME = cargar_cfg()
_LOCK_RATE = threading.Lock()
_ULTIMO_HOST: dict = {}
_CONTADOR = {"n": 0}


def recargar_cfg() -> None:
    global _CFG_RUNTIME
    _CFG_RUNTIME = cargar_cfg()


def dominios_alcance() -> list:
    raw = (_CFG_RUNTIME.get("alcance") or "").replace(";", ",")
    return [d.strip().lower().lstrip("*.") for d in raw.split(",") if d.strip()]


def en_alcance(host: str) -> bool:
    # MODO ABIERTO: se escanea cualquier host. El alcance es informativo.
    if _CFG_RUNTIME.get("permitir_todo") or not _CFG_RUNTIME.get("alcance_estricto"):
        return True
    host = (host or "").lower().rstrip(".")
    if not host:
        return False
    for d in dominios_alcance():
        if host == d or host.endswith("." + d):
            return True
    return False


def esperar_turno(host: str) -> None:
    retardo = float(_CFG_RUNTIME.get("retardo") or RATE_LIMITE)
    retardo = max(0.0, min(60.0, retardo))
    if retardo <= 0:
        return
    with _LOCK_RATE:
        ahora = time.time()
        previo = _ULTIMO_HOST.get(host, 0)
        falta = retardo - (ahora - previo)
        if falta > 0:
            time.sleep(falta)
        _ULTIMO_HOST[host] = time.time()


def contar_peticion() -> None:
    tope = int(_CFG_RUNTIME.get("presupuesto") or PRESUPUESTO)
    tope = max(20, min(2_000_000, tope))
    _CONTADOR["n"] += 1
    # Ya no lanza excepción: el presupuesto es orientativo y solo avisa.
    if _CONTADOR["n"] % 500 == 0:
        print("  · %d peticiones (presupuesto %d)" % (_CONTADOR["n"], tope),
              flush=True)


def reset_contador() -> None:
    _CONTADOR["n"] = 0


def validar_url(url: str) -> urllib.parse.ParseResult:
    if not re.match(r"^https?://", url or "", re.I):
        raise ErrorHerramienta("la URL debe empezar por http:// o https://")
    p = urllib.parse.urlparse(url)
    host = p.hostname or ""
    if not host:
        raise ErrorHerramienta("URL sin host válido")
    if not en_alcance(host):
        raise ErrorHerramienta(
            "host fuera de alcance estricto: %s. Añádelo o desactiva el modo "
            "estricto en Ajustes." % host)
    return p


_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE


def peticion(url: str, metodo: str = "GET", cabeceras: dict | None = None,
             cuerpo: str | bytes | None = None, plazo: int = 20) -> dict:
    """HTTP con alcance, límites y registro. Devuelve dict con el resultado."""
    p = validar_url(url)
    esperar_turno(p.hostname)
    contar_peticion()

    datos = None
    if cuerpo is not None:
        datos = cuerpo.encode("utf-8") if isinstance(cuerpo, str) else cuerpo

    hdrs = {"User-Agent": UA, "Accept": "*/*"}
    if cabeceras:
        hdrs.update({str(k): str(v) for k, v in cabeceras.items()})

    req = urllib.request.Request(url, data=datos, headers=hdrs,
                                 method=metodo.upper())
    t0 = time.time()
    codigo, cab_res, crudo, err = 0, {}, b"", ""
    try:
        with urllib.request.urlopen(req, timeout=plazo, context=_CTX) as r:
            codigo = getattr(r, "status", r.getcode())
            cab_res = dict(r.headers)
            crudo = r.read(MAX_BODY)
    except urllib.error.HTTPError as e:
        codigo = e.code
        cab_res = dict(e.headers or {})
        try:
            crudo = e.read(MAX_BODY)
        except Exception:
            crudo = b""
    except urllib.error.URLError as e:
        err = "URLError: %s" % e.reason
    except socket.timeout:
        err = "timeout tras %ss" % plazo
    except Exception as e:
        err = "%s: %s" % (type(e).__name__, e)
    ms = int((time.time() - t0) * 1000)

    try:
        texto = crudo.decode("utf-8", "replace")
    except Exception:
        texto = ""
    cab_min = {k.lower(): v for k, v in cab_res.items()}

    db_exec("""INSERT INTO http_log(ts,metodo,url,codigo,ms,req,res)
               VALUES(?,?,?,?,?,?,?)""",
            (time.time(), metodo.upper(), url, codigo, ms,
             json.dumps(hdrs)[:2000], (texto or err)[:4000]))

    return {"url": url, "metodo": metodo.upper(), "codigo": codigo,
            "ms": ms, "cabeceras": cab_min, "texto": texto[:MAX_BODY],
            "error": err}


# --------------------------------------------------------------------------- #
# Herramientas del agente
# --------------------------------------------------------------------------- #
PALABRAS_RUTAS = [
    "admin", "login", "api", "api/v1", "api/v2", "graphql", "graphiql",
    "robots.txt", "sitemap.xml", "security.txt", ".well-known/security.txt",
    ".git/config", ".env", "config.json", "backup.zip", "db.sql", "dump.sql",
    "phpinfo.php", "info.php", "server-status", "actuator", "actuator/health",
    "swagger.json", "openapi.json", "api-docs", "docs", "status", "health",
    "healthz", "metrics", "debug", "console", "test", "dev", "staging",
    "uploads", "files", "static", "assets", "backup", "old", "tmp", "logs",
    "wp-admin", "wp-login.php", "xmlrpc.php", "cpanel", "webmail",
    ".DS_Store", "crossdomain.xml", "clientaccesspolicy.xml",
]

CAB_SEGURIDAD = [
    "strict-transport-security", "content-security-policy",
    "x-content-type-options", "x-frame-options", "referrer-policy",
    "permissions-policy", "cross-origin-opener-policy",
    "cross-origin-resource-policy",
]


def t_http_request(url: str, metodo: str = "GET",
                   cabeceras: dict | None = None,
                   cuerpo: str | None = None) -> dict:
    """Petición HTTP cruda. Devuelve estado, cabeceras y un extracto del cuerpo."""
    r = peticion(url, metodo, cabeceras, cuerpo)
    if r["error"]:
        return {"url": url, "error": r["error"], "nota": "sin respuesta"}
    return {"url": url, "codigo": r["codigo"], "ms": r["ms"],
            "cabeceras": r["cabeceras"],
            "cuerpo": r["texto"][:2500]}


def t_dns(host: str, tipo: str = "A") -> dict:
    """Consulta DNS vía DNS-over-HTTPS de Cloudflare (funciona en móvil)."""
    tipo = tipo.upper() or "A"
    url = "https://cloudflare-dns.com/dns-query?name=%s&type=%s" % (
        urllib.parse.quote(host), urllib.parse.quote(tipo))
    esperar_turno("cloudflare-dns.com")
    contar_peticion()
    req = urllib.request.Request(url, headers={"accept": "application/dns-json",
                                               "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=15, context=_CTX) as r:
            j = json.loads(r.read().decode("utf-8", "replace"))
    except Exception as e:
        return {"host": host, "tipo": tipo, "error": str(e)[:200]}
    respuestas = [a.get("data") for a in (j.get("Answer") or [])]
    return {"host": host, "tipo": tipo, "estado": j.get("Status"),
            "respuestas": respuestas}


def t_subdominios(dominio: str) -> dict:
    """Enumera subdominios con Certificate Transparency (crt.sh)."""
    url = "https://crt.sh/?q=%25.%s&output=json" % urllib.parse.quote(dominio)
    esperar_turno("crt.sh")
    contar_peticion()
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=45, context=_CTX) as r:
            datos = json.loads(r.read(4_000_000).decode("utf-8", "replace") or "[]")
    except Exception as e:
        return {"dominio": dominio, "error": str(e)[:200]}
    nombres = set()
    for fila in datos:
        for n in (fila.get("name_value") or "").split("\n"):
            n = n.strip().lower().lstrip("*.")
            if n and n.endswith(dominio):
                nombres.add(n)
    return {"dominio": dominio, "total": len(nombres),
            "subdominios": sorted(nombres)[:5000]}
