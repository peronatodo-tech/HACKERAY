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
def t_puertos(host: str, puertos: str = "21,22,25,53,80,443,3306,5432,6379,8080,8443,9200,27017") -> dict:
    """Escaneo TCP connect. Acepta listas y rangos completos (1-65535)."""
    lista = []
    for trozo in str(puertos).replace(" ", ",").split(","):
        if "-" in trozo:
            a, _, b = trozo.partition("-")
            try:
                lista.extend(range(int(a), min(int(b), int(a) + 65535) + 1))
            except ValueError:
                pass
        elif trozo.strip().isdigit():
            lista.append(int(trozo))
    lista = sorted(set(lista))[:65535]
    if not en_alcance(host):
        return {"host": host, "error": "host fuera de alcance estricto"}
    abiertos, cerrados = [], 0
    for p in lista:
        try:
            with socket.create_connection((host, p), timeout=2):
                abiertos.append(p)
        except Exception:
            cerrados += 1
    return {"host": host, "probados": len(lista), "abiertos": abiertos,
            "cerrados": cerrados,
            "nota": "puerto abierto = hay algo escuchando; falta identificar servicio"}


def t_tls(host: str, puerto: int = 443) -> dict:
    """Certificado, cifrado y versiones de TLS aceptadas."""
    if not en_alcance(host):
        return {"host": host, "error": "host fuera de alcance"}
    salida = {"host": host, "puerto": puerto, "versiones": {}}
    # OJO: se usan las constantes de ssl.TLSVersion (no ssl.TLSv1, que es un
    # metodo de protocolo). Para negociar TLS 1.0/1.1 con OpenSSL 3 hay que
    # bajar el nivel de seguridad a 0, o el handshake se rechaza en local.
    versiones = [("TLS1.0", getattr(ssl.TLSVersion, "TLSv1", None), True),
                 ("TLS1.1", getattr(ssl.TLSVersion, "TLSv1_1", None), True),
                 ("TLS1.2", getattr(ssl.TLSVersion, "TLSv1_2", None), False),
                 ("TLS1.3", getattr(ssl.TLSVersion, "TLSv1_3", None), False)]
    for nombre, ver, antiguo in versiones:
        if ver is None:
            salida["versiones"][nombre] = "no soportado por este Python"
            continue
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = ver
            ctx.maximum_version = ver
            if antiguo:
                try:
                    ctx.set_ciphers("ALL:@SECLEVEL=0")
                except Exception:
                    pass
            with socket.create_connection((host, puerto), timeout=8) as s:
                with ctx.wrap_socket(s, server_hostname=host) as ss:
                    salida["versiones"][nombre] = "ACEPTA (%s)" % ss.version()
        except ssl.SSLError as e:
            motivo = "rechazado por el servidor" if "SSL" not in str(e)[:20] else "rechaza"
            salida["versiones"][nombre] = "rechaza (%s)" % (str(e)[:70] or motivo)
        except Exception as e:
            salida["versiones"][nombre] = "rechaza (%s)" % type(e).__name__

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, puerto), timeout=8) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                cert = ss.getpeercert() or {}
                salida["certificado_valido"] = True
                salida["cifrado"] = ss.cipher()[0] if ss.cipher() else ""
                salida["emisor"] = str(cert.get("issuer"))
                salida["sujeto"] = str(cert.get("subject"))
                salida["hasta"] = cert.get("notAfter")
    except ssl.SSLCertVerificationError as e:
        salida["certificado_valido"] = False
        salida["error_certificado"] = str(e)[:200]
    except Exception as e:
        salida["certificado_valido"] = "desconocido"
        salida["error"] = str(e)[:200]
    if any("ACEPTA" in str(v) for k, v in salida["versiones"].items()
           if k in ("TLS1.0", "TLS1.1")):
        salida["advertencia_proxy"] = (
            "TLS 1.0/1.1 aceptado puede ser FALSO POSITIVO si estas detras de "
            "un proxy que inspecciona TLS (red corporativa, antivirus, sandbox). "
            "Repite la prueba desde otra red antes de reportarlo.")
    salida["nota"] = ("si el certificado lo emite un proxy local, las versiones "
                      "antiguas las acepta el proxy y no el servidor")
    return salida


def t_cabeceras(url: str) -> dict:
    """Analiza cabeceras de seguridad de una página real (no de assets)."""
    r = peticion(url)
    if r["error"]:
        return {"url": url, "error": r["error"]}
    cab = r["cabeceras"]
    presentes, ausentes = {}, []
    for h in CAB_SEGURIDAD:
        if h in cab:
            presentes[h] = cab[h][:220]
        else:
            ausentes.append(h)
    hallazgos = []
    if "x-frame-options" not in cab and "frame-ancestors" not in cab.get("content-security-policy", ""):
        hallazgos.append("Posible clickjacking: sin X-Frame-Options ni frame-ancestors")
    csp = cab.get("content-security-policy", "")
    if not csp:
        hallazgos.append("Sin Content-Security-Policy")
    if "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
        hallazgos.append("CSP permite unsafe-inline/unsafe-eval")
    for c in (cab.get("set-cookie", "") or "").split(","):
        cl = c.lower()
        if cl and "secure" not in cl:
            hallazgos.append("Cookie sin Secure: " + c[:80])
        if cl and "httponly" not in cl:
            hallazgos.append("Cookie sin HttpOnly: " + c[:80])
        break
    return {"url": url, "codigo": r["codigo"], "presentes": presentes,
            "ausentes": ausentes, "observaciones": hallazgos,
            "nota": "prueba siempre la PÁGINA, no un .js ni un .css estático"}


def t_rutas(url_base: str, extra: str = "") -> dict:
    """Prueba rutas sensibles comunes. Bounded y con pausa."""
    palabras = list(PALABRAS_RUTAS)
    if extra:
        palabras += [p.strip() for p in extra.split(",") if p.strip()]
    base = url_base.rstrip("/")
    encontradas, probadas = [], 0
    for p in palabras[:3000]:
        u = "%s/%s" % (base, p)
        try:
            r = peticion(u, plazo=12)
        except ErrorHerramienta as e:
            return {"base": base, "error": str(e), "encontradas": encontradas}
        probadas += 1
        if r["error"]:
            continue
        if r["codigo"] in (200, 204, 301, 302, 401, 403) and r["codigo"] != 404:
            encontradas.append({"ruta": p, "codigo": r["codigo"],
                                "bytes": len(r["texto"]),
                                "tipo": r["cabeceras"].get("content-type", "")[:60]})
    return {"base": base, "probadas": probadas, "encontradas": encontradas,
            "nota": "revisa manualmente: un 200 puede ser una página de error suave"}


def t_graphql(url: str) -> dict:
    """Comprueba introspección y fuga de esquema por mensajes de error."""
    salida = {"url": url}
    q1 = {"query": "query Probe { __schema { queryType { name } types { name } } }"}
    r = peticion(url, "POST", {"Content-Type": "application/json"}, json.dumps(q1))
    if r["error"]:
        return {"url": url, "error": r["error"]}
    salida["introspeccion"] = ("HABILITADA" if '"__schema"' in r["texto"]
                               and '"errors"' not in r["texto"] else "bloqueada o con errores")
    salida["respuesta_introspeccion"] = r["texto"][:600]
    q2 = {"query": "{ campoInexistenteXYZ }"}
    r2 = peticion(url, "POST", {"Content-Type": "application/json"}, json.dumps(q2))
    salida["fuga_por_errores"] = r2["texto"][:900]
    if "stacktrace" in r2["texto"].lower():
        salida["alerta"] = ("FILTRA STACK TRACES: expone rutas internas y versiones")
    return salida


def t_cors(url: str) -> dict:
    """Prueba si el CORS refleja orígenes arbitrarios con credenciales."""
    p = urllib.parse.urlparse(url)
    host = p.hostname or ""
    raiz = ".".join(host.split(".")[-2:]) if host.count(".") >= 1 else host
    origenes = ["https://centinela-inventado-9182." + raiz,
                "https://evil.example", "null"]
    salida = {"url": url, "pruebas": []}
    for o in origenes:
        try:
            esperar_turno(host)
            contar_peticion()
            req = urllib.request.Request(url, method="OPTIONS", headers={
                "Origin": o, "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type",
                "User-Agent": UA})
            with urllib.request.urlopen(req, timeout=15, context=_CTX) as r:
                cab = {k.lower(): v for k, v in r.headers.items()}
                cod = getattr(r, "status", 0)
        except urllib.error.HTTPError as e:
            cab = {k.lower(): v for k, v in (e.headers or {}).items()}
            cod = e.code
        except Exception as e:
            salida["pruebas"].append({"origen": o, "error": str(e)[:120]})
            continue
        acao = cab.get("access-control-allow-origin", "")
        acac = cab.get("access-control-allow-credentials", "")
        salida["pruebas"].append({
            "origen": o, "estado": cod, "allow_origin": acao,
            "allow_credentials": acac,
            "refleja": bool(acao and (acao == o or acao == "*")),
            "critico": bool(acao == o and acac.lower() == "true")})
    salida["resumen"] = ("CORS refleja orígenes con credenciales: explotable si un "
                         "subdominio puede ser controlado por un atacante"
                         if any(x.get("critico") for x in salida["pruebas"])
                         else "CORS no refleja orígenes arbitrarios con credenciales")
    return salida


def t_js(url: str) -> dict:
    """Analiza un JS en busca de endpoints y secretos embebidos."""
    r = peticion(url)
    if r["error"]:
        return {"url": url, "error": r["error"]}
    t = r["texto"]
    urls = sorted(set(re.findall(r"https?://[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,120}", t)))[:60]
    patrones = {
        "posibles_api_keys": r"(?:api[_-]?key|apikey|secret|token)['\"]?\s*[:=]\s*['\"]([A-Za-z0-9_\-]{16,80})",
        "aws": r"AKIA[0-9A-Z]{16}",
        "google": r"AIza[0-9A-Za-z_\-]{35}",
        "stripe": r"(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{16,}",
        "bearer": r"Bearer\s+[A-Za-z0-9._\-]{20,}",
    }
    secretos = {}
    for nombre, rx in patrones.items():
        m = re.findall(rx, t)
        if m:
            secretos[nombre] = [str(x)[:60] for x in m[:5]]
    return {"url": url, "bytes": len(t), "urls": urls, "posibles_secretos": secretos,
            "nota": "los 'secretos' requieren validación manual: pueden ser falsos positivos"}


def t_whois(dominio: str) -> dict:
    """WHOIS básico por socket (puerto 43)."""
    servidor = "whois.iana.org"
    try:
        with socket.create_connection((servidor, 43), timeout=10) as s:
            s.sendall((dominio + "\r\n").encode())
            datos = b""
            while len(datos) < 20000:
                trozo = s.recv(4096)
                if not trozo:
                    break
                datos += trozo
    except Exception as e:
        return {"dominio": dominio, "error": str(e)[:160]}
    texto = datos.decode("utf-8", "replace")
    campos = {}
    for linea in texto.splitlines():
        if ":" in linea:
            k, _, v = linea.partition(":")
            k = k.strip().lower()
            if k in ("domain", "organisation", "org", "country", "created",
                     "changed", "registrar", "refer"):
                campos.setdefault(k, v.strip()[:200])
    return {"dominio": dominio, "campos": campos}


def t_guardar_hallazgo(titulo: str, severidad: str, host: str = "",
                       detalle: str = "", evidencia: str = "",
                       remediacion: str = "", cvss: float = 0,
                       cwe: str = "", estado: str = "confirmado",
                       endpoint: str = "", metodo: str = "") -> dict:
    """Guarda un hallazgo CONFIRMADO (o hipótesis marcada como tal). Cuanto más
    completa sea la evidencia, más útil es el informe final."""
    sev = (severidad or "info").lower().strip()
    if sev not in SEVERIDADES:
        sev = "info"
    est = (estado or "confirmado").lower().strip()
    if est not in ("confirmado", "hipotesis", "descartado"):
        est = "hipotesis"
    try:
        nota = float(cvss or 0)
    except Exception:
        nota = 0.0
    if nota < 0 or nota > 10:
        nota = 0.0
    db_exec("""INSERT INTO finding(ts,host,titulo,sev,detalle,evidencia,remediacion,
                                  cvss,cwe,estado,endpoint,metodo,scan_id)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (time.time(), host[:300], titulo[:300], sev, detalle[:6000],
             evidencia[:6000], remediacion[:4000], nota, (cwe or "")[:40],
             est, (endpoint or "")[:500], (metodo or "")[:20],
             ESTADO.get("scan_id") or ""))
    return {"guardado": True, "titulo": titulo, "severidad": sev, "estado": est,
            "total": db_all("SELECT COUNT(*) c FROM finding")[0]["c"]}


def t_borrar_hallazgo(id: int) -> dict:
    """Borra un hallazgo por su id (para falsos positivos)."""
    try:
        db_exec("DELETE FROM finding WHERE id=?", (int(id),))
        return {"borrado": True, "id": id}
    except Exception as e:
        return {"error": str(e)[:150]}


def t_estadisticas() -> dict:
    """Resumen numérico del proyecto: hallazgos por severidad, peticiones,
    secretos, volcados y conversaciones guardadas."""
    porsev = {r["sev"]: r["c"] for r in db_all(
        "SELECT sev, COUNT(*) c FROM finding GROUP BY sev")}
    return {"hallazgos_por_severidad": porsev,
            "hallazgos_total": sum(porsev.values()),
            "hosts": [r["host"] for r in db_all(
                "SELECT host, COUNT(*) c FROM finding WHERE host<>'' "
                "GROUP BY host ORDER BY c DESC LIMIT 15")],
            "peticiones_registradas": db_all("SELECT COUNT(*) c FROM http_log")[0]["c"],
            "escaneos": db_all("SELECT id,objetivo,estado,hallazgos FROM scan "
                               "ORDER BY ts DESC LIMIT 10"),
            "notas": db_all("SELECT COUNT(*) c FROM nota")[0]["c"],
            "secretos": db_all("SELECT COUNT(*) c FROM secreto")[0]["c"],
            "volcados": db_all("SELECT COUNT(*) c FROM dump")[0]["c"],
            "filas_volcadas": db_all("SELECT COALESCE(SUM(filas),0) c FROM dump")[0]["c"]}


def t_buscar_memoria(consulta: str) -> dict:
    """Busca en conversaciones y hallazgos anteriores."""
    msgs = buscar_memoria(consulta, 8)
    fils = db_all("""SELECT titulo, sev, host FROM finding
                     WHERE titulo LIKE ? OR detalle LIKE ? LIMIT 10""",
                  ("%" + consulta + "%", "%" + consulta + "%"))
    return {"conversaciones": msgs, "hallazgos": fils}


def t_listar_hallazgos() -> dict:
    """Lista todos los hallazgos guardados en este proyecto."""
    return {"hallazgos": db_all(
        "SELECT id,titulo,sev,host,detalle FROM finding ORDER BY ts DESC LIMIT 100")}


# --------------------------------------------------------------------------- #
# MÓDULO CRIPTO - primitivas en Python puro (cero dependencias)
# --------------------------------------------------------------------------- #
# Sirve para auditar cualquier material: semillas, claves, keystores, direcciones.
# --------------------------------------------------------------------------- #

import unicodedata  # noqa: E402

_ALF58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _sha256(b: bytes) -> bytes:
    import hashlib
    return hashlib.sha256(b).digest()


def _hash160(b: bytes) -> bytes:
    import hashlib
    return hashlib.new("ripemd160", hashlib.sha256(b).digest()).digest()


# ------------------------------- Keccak-256 -------------------------------- #
_RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
       0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
       0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
       0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
       0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
       0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
       0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
       0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
        [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_M64 = (1 << 64) - 1


def _rol(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _M64 if n else x


def _keccak_f(a: list) -> list:
    for rnd in range(24):
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(a[x + 5 * y], _ROT[x][y])
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] = b[x + 5 * y] ^ \
                    ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
        a[0] ^= _RC[rnd]
    return a


def keccak256(datos: bytes) -> bytes:
    """Keccak-256 original (el de Ethereum, no SHA3-256)."""
    tasa = 136
    p = bytearray(datos)
    p.append(0x01)
    while len(p) % tasa:
        p.append(0)
    p[-1] |= 0x80
    est = [0] * 25
    for i in range(0, len(p), tasa):
        bloque = p[i:i + tasa]
        for j in range(tasa // 8):
            est[j] ^= int.from_bytes(bloque[j * 8:j * 8 + 8], "little")
        _keccak_f(est)
    return b"".join(x.to_bytes(8, "little") for x in est)[:32]


# ------------------------------- secp256k1 -------------------------------- #
_P = 2 ** 256 - 2 ** 32 - 977
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _inv(a: int, m: int) -> int:
    return pow(a, m - 2, m)


def _suma_punto(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0]:
        if (p[1] + q[1]) % _P == 0:
            return None
        lam = (3 * p[0] * p[0]) % _P * _inv(2 * p[1] % _P, _P) % _P
    else:
        lam = (q[1] - p[1]) % _P * _inv((q[0] - p[0]) % _P, _P) % _P
    x = (lam * lam - p[0] - q[0]) % _P
    return (x, (lam * (p[0] - x) - p[1]) % _P)


def _mul_punto(k: int, p=_G):
    r = None
    while k:
        if k & 1:
            r = _suma_punto(r, p)
        p = _suma_punto(p, p)
        k >>= 1
    return r


def _pub(k: int, comprimida: bool = True) -> bytes:
    x, y = _mul_punto(k)
    if comprimida:
        return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")
    return x.to_bytes(32, "big") + y.to_bytes(32, "big")


# ------------------------------ Base58 / Bech32 ---------------------------- #
def b58encode(b: bytes) -> str:
    n = int.from_bytes(b, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = _ALF58[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\x00"))) + s


def b58decode(s: str) -> bytes:
    n = 0
    for c in s:
        n = n * 58 + _ALF58.index(c)
    cuerpo = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\x00" * (len(s) - len(s.lstrip("1"))) + cuerpo


def b58check(payload: bytes) -> str:
    return b58encode(payload + _sha256(_sha256(payload))[:4])


_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polimod(v):
    gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for x in v:
        b = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ x
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp: str):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _bech32_checksum(hrp: str, datos, const=1):
    v = _bech32_hrp_expand(hrp) + list(datos) + [0] * 6
    mod = _bech32_polimod(v) ^ const
    return [(mod >> 5 * (5 - i)) & 31 for i in range(6)]


def _convertbits(datos, desde: int, hacia: int, pad: bool = True):
    acc, bits, ret = 0, 0, []
    maxv = (1 << hacia) - 1
    for valor in datos:
        acc = (acc << desde) | valor
        bits += desde
        while bits >= hacia:
            bits -= hacia
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (hacia - bits)) & maxv)
    return ret


def bech32_encode(hrp: str, witver: int, programa: bytes) -> str:
    datos = [witver] + _convertbits(programa, 8, 5)
    return hrp + "1" + "".join(_CHARSET[d] for d in datos + _bech32_checksum(hrp, datos))


def bech32_valido(hrp: str, texto: str) -> bool:
    try:
        t = texto.lower()
        if not t.startswith(hrp + "1"):
            return False
        datos = [_CHARSET.index(c) for c in t.split("1", 1)[1]]
        return _bech32_polimod(_bech32_hrp_expand(hrp) + datos) == 1
    except Exception:
        return False


# ---------------------------------- BIP32 --------------------------------- #
def _bip32_maestro(seed: bytes):
    import hashlib
    import hmac as _hmac
    i = _hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    return int.from_bytes(i[:32], "big"), i[32:]


def _ckd_priv(k: int, c: bytes, indice: int):
    import hashlib
    import hmac as _hmac
    if indice >= 0x80000000:
        datos = b"\x00" + k.to_bytes(32, "big") + indice.to_bytes(4, "big")
    else:
        datos = _pub(k) + indice.to_bytes(4, "big")
    i = _hmac.new(c, datos, hashlib.sha512).digest()
    return (int.from_bytes(i[:32], "big") + k) % _N, i[32:]


def _derivar_ruta(seed: bytes, ruta: str) -> int:
    k, c = _bip32_maestro(seed)
    for parte in ruta.split("/")[1:]:
        dura = parte.endswith("'") or parte.endswith("h")
        i = int(parte.rstrip("'h")) + (0x80000000 if dura else 0)
        k, c = _ckd_priv(k, c, i)
    return k


def semilla_bip39(frase: str, passphrase: str = "") -> bytes:
    import hashlib
    f = unicodedata.normalize("NFKD", " ".join(frase.split()))
    sal = unicodedata.normalize("NFKD", "mnemonic" + (passphrase or ""))
    return hashlib.pbkdf2_hmac("sha512", f.encode(), sal.encode(), 2048)


# ------------------------------- Direcciones ------------------------------- #
def _eip55(hex40: str) -> str:
    a = hex40.lower().replace("0x", "")
    h = keccak256(a.encode()).hex()
    return "0x" + "".join(c.upper() if (c.isalpha() and int(h[i], 16) >= 8) else c
                          for i, c in enumerate(a))


def dir_eth(priv: int) -> str:
    return _eip55(keccak256(_pub(priv, False))[-20:].hex())


def dir_btc(priv: int, tipo: str = "legacy") -> str:
    pub = _pub(priv)
    if tipo == "legacy":
        return b58check(b"\x00" + _hash160(pub))
    if tipo == "segwit":
        return b58check(b"\x05" + _hash160(pub))
    return bech32_encode("bc", 0, _hash160(pub))


def dir_ltc(priv: int, tipo: str = "legacy") -> str:
    pub = _pub(priv)
    if tipo == "legacy":
        return b58check(b"\x30" + _hash160(pub))
    return bech32_encode("ltc", 0, _hash160(pub))


def dir_trx(priv: int) -> str:
    return b58check(b"\x41" + keccak256(_pub(priv, False))[-20:])
