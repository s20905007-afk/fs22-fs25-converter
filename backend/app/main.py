from __future__ import annotations

import hashlib
import html
import io
import json
import os
import re
import shutil
import tempfile
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import Any

from fastapi import BackgroundTasks, FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from lxml import etree

APP_VERSION = "0.1.0"
MAX_UPLOAD = 500 * 1024 * 1024
MAX_EXPANDED = 1_500 * 1024 * 1024
MAX_FILES = 20_000
MAX_RATIO = 1000
FS25_DESC_VERSION = os.getenv("FS25_DESC_VERSION", "").strip()

app = FastAPI(title="FS22 → FS25 Mod Converter", version=APP_VERSION)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:5173", "http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# MVP-only in-memory jobs. Replace with Redis + RQ/Celery for deployment.
JOBS: dict[str, dict[str, Any]] = {}
ARTIFACTS: dict[str, dict[str, bytes]] = {}

LUA_RULES = [
    ("getfenv", re.compile(r"\bgetfenv\s*\("), "Review legacy environment access; verify FS25 Lua compatibility."),
    ("setfenv", re.compile(r"\bsetfenv\s*\("), "Review legacy environment mutation; verify FS25 Lua compatibility."),
    ("loadstring", re.compile(r"\bloadstring\s*\("), "Dynamic Lua compilation needs manual security and compatibility review."),
    ("unpack", re.compile(r"\bunpack\s*\("), "Check whether table.unpack is required by the target Lua runtime."),
    ("old_specialization_api", re.compile(r"\bSpecializationUtil\.registerFunction\b"), "Review specialization registration and callback signatures against FS25."),
]

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def safe_member(info: zipfile.ZipInfo) -> bool:
    name = info.filename.replace("\\", "/")
    path = PurePosixPath(name)
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        return False
    if any(part == ".." for part in path.parts):
        return False
    # Unix symlink file mode
    mode = (info.external_attr >> 16) & 0xFFFF
    if (mode & 0o170000) == 0o120000:
        return False
    return True

def read_zip(data: bytes):
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise HTTPException(400, "Nieprawidłowe archiwum ZIP.")
    infos = zf.infolist()
    if len(infos) > MAX_FILES:
        raise HTTPException(413, f"Za dużo wpisów w ZIP (limit {MAX_FILES}).")
    total = 0
    for info in infos:
        if not safe_member(info):
            raise HTTPException(400, f"Niebezpieczna ścieżka lub symlink: {info.filename}")
        total += info.file_size
        if total > MAX_EXPANDED:
            raise HTTPException(413, "Rozmiar po rozpakowaniu przekracza limit 1.5 GB.")
        if info.file_size and info.compress_size == 0:
            raise HTTPException(400, f"Podejrzany wpis ZIP: {info.filename}")
        if info.compress_size and info.file_size / info.compress_size > MAX_RATIO:
            raise HTTPException(413, f"Podejrzany współczynnik kompresji: {info.filename}")
    return zf, infos, total

def decode_xml(raw: bytes):
    # No network, DTD, or external entity resolution.
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, recover=False, huge_tree=False)
    return etree.fromstring(raw, parser=parser)

def analyze(data: bytes, filename: str, has_rights: bool) -> dict[str, Any]:
    zf, infos, expanded = read_zip(data)
    files = [i.filename for i in infos if not i.is_dir()]
    lower = [x.lower() for x in files]
    findings: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    for name in files:
        ext = PurePosixPath(name).suffix.lower() or "[bez rozszerzenia]"
        counts[ext] = counts.get(ext, 0) + 1

    if "moddesc.xml" not in lower:
        raise HTTPException(400, "W archiwum nie znaleziono modDesc.xml.")

    moddesc_name = files[lower.index("moddesc.xml")]
    moddesc_raw = zf.read(moddesc_name)
    desc_version = None
    try:
        moddesc = decode_xml(moddesc_raw)
        desc_version = moddesc.get("descVersion")
        if desc_version is None:
            findings.append(finding("blocker", "MODDESC_NO_DESC_VERSION", moddesc_name, "Brak atrybutu descVersion w elemencie głównym."))
        else:
            findings.append(finding("info", "MODDESC_VERSION_FOUND", moddesc_name, f"Wykryto descVersion={desc_version}."))
    except Exception as exc:
        findings.append(finding("blocker", "MODDESC_XML_INVALID", moddesc_name, f"Nie można sparsować modDesc.xml: {str(exc)[:240]}"))

    xml_files = [n for n in files if n.lower().endswith(".xml")]
    lua_files = [n for n in files if n.lower().endswith(".lua")]
    i3d_files = [n for n in files if n.lower().endswith(".i3d")]
    shader_refs: set[str] = set()
    mask_refs: set[str] = set()
    xml_errors = []

    for name in xml_files + i3d_files:
        raw = zf.read(name)
        try:
            root = decode_xml(raw)
            for elem in root.iter():
                for key, value in elem.attrib.items():
                    val = value.strip()
                    if "shader" in key.lower() or "shader" in val.lower():
                        if val.lower().endswith(".xml"):
                            shader_refs.add(val)
                    if "mask" in key.lower() or "colormask" in val.lower() or "vmask" in val.lower():
                        if re.search(r"(mask|vmask)", val, re.I):
                            mask_refs.add(val)
        except Exception as exc:
            xml_errors.append((name, str(exc)[:220]))
            findings.append(finding("warning", "XML_PARSE_ERROR", name, f"XML wymaga ręcznej kontroli: {str(exc)[:220]}"))

    for ref in sorted(shader_refs):
        findings.append(finding("review", "SHADER_REFERENCE", "-", f"Odwołanie do shadera: {ref}. Sprawdź parametry i zgodność z FS25; brak automatycznej podmiany."))
    for ref in sorted(mask_refs):
        findings.append(finding("review", "MASK_REFERENCE", "-", f"Odwołanie do maski: {ref}. Samo wystąpienie nie potwierdza mapowania kanałów RGBA; wymagana kontrola w GIANTS Editor/Blenderze."))

    lua_findings = []
    for name in lua_files:
        text = zf.read(name).decode("utf-8", errors="replace")
        for rule_id, pattern, message in LUA_RULES:
            for match in pattern.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                item = finding("review", "LUA_DEPRECATED_CANDIDATE", name, f"{rule_id}: {message}", line=line)
                findings.append(item)
                lua_findings.append(item)

    # inventory-based mask check: names containing mask / vmask
    mask_files = [n for n in files if re.search(r"(colormask|_vmask|mask)", n, re.I)]
    if not mask_files and not mask_refs:
        findings.append(finding("info", "NO_MASK_NAME_MATCH", "-", "Nie znaleziono nazw plików ani referencji pasujących do colorMask/_vmask. To nie dowodzi braku masek zapisanych pod innymi nazwami."))

    findings.insert(0, finding("info", "ARCHIVE_VALIDATED", "-", f"ZIP poprawny strukturalnie: {len(files)} plików, {expanded} bajtów po rozpakowaniu."))
    findings.append(finding("review", "I3D_MANUAL_REVIEW", "-", f"Wykryto {len(i3d_files)} plików I3D. Geometria, UV/UDIM i materiały pozostają nietknięte; wymagają kontroli w GIANTS Editor 10."))

    return {
        "id": str(uuid.uuid4()),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "source_filename": filename,
        "source_sha256": sha256(data),
        "rights_confirmed": has_rights,
        "archive": {"file_count": len(files), "expanded_bytes": expanded, "extension_counts": dict(sorted(counts.items()))},
        "moddesc": {"path": moddesc_name, "desc_version": desc_version, "target_desc_version_configured": bool(FS25_DESC_VERSION)},
        "inventory": {"xml": xml_files, "lua": lua_files, "i3d": i3d_files, "shader_references": sorted(shader_refs), "mask_references": sorted(mask_refs), "mask_files": mask_files},
        "findings": findings,
        "patches": [],
        "limitations": [
            "FS25 descVersion nie jest zgadywany. Ustaw FS25_DESC_VERSION dopiero po weryfikacji docelowej wartości.",
            "Brak automatycznej modyfikacji I3D, SHAPES, siatek, UV/UDIM, tekstur i Lua.",
            "Wykrycie nazwy shadera lub maski nie jest samo w sobie dowodem niezgodności z FS25.",
        ],
    }

def finding(severity: str, code: str, path: str, message: str, line: int | None = None):
    item = {"severity": severity, "code": code, "path": path, "message": message}
    if line is not None:
        item["line"] = line
    return item

def patch_zip(data: bytes, report: dict[str, Any]) -> tuple[bytes, list[dict[str, Any]]]:
    if not FS25_DESC_VERSION:
        return data, []
    zf, infos, _ = read_zip(data)
    out = io.BytesIO()
    patches = []
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as target:
        for info in infos:
            raw = zf.read(info.filename) if not info.is_dir() else b""
            if info.filename.lower() == "moddesc.xml":
                try:
                    root = decode_xml(raw)
                    before = root.get("descVersion")
                    if before is not None and before != FS25_DESC_VERSION:
                        root.set("descVersion", FS25_DESC_VERSION)
                        raw = etree.tostring(root, encoding="UTF-8", xml_declaration=True, pretty_print=True)
                        patches.append({
                            "path": info.filename,
                            "before": f'descVersion="{before}"',
                            "after": f'descVersion="{FS25_DESC_VERSION}"',
                            "rule": "configured_moddesc_descversion",
                        })
                except Exception:
                    # Do not silently rewrite an invalid file.
                    pass
            target.writestr(info, raw)
    return out.getvalue(), patches

def render_html(report: dict[str, Any]) -> str:
    rows = []
    for f in report["findings"]:
        rows.append(
            "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>".format(
                html.escape(f["severity"]), html.escape(f["code"]), html.escape(f["path"]),
                html.escape((f.get("line") and f'linia {f["line"]}: ' or "") + f["message"])
            )
        )
    return """<!doctype html><html lang="pl"><meta charset="utf-8"><title>Raport FS22 → FS25</title>
<style>body{{font:15px system-ui;background:#10151d;color:#e5e7eb;margin:32px}}h1{{color:#93c5fd}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #334155;padding:9px;text-align:left}}
th{{background:#1e293b}}code{{color:#a7f3d0}}.muted{{color:#94a3b8}}</style>
<h1>Raport konwersji FS22 → FS25</h1><p class="muted">Plik: {filename} · SHA-256: {sha}</p>
<p>Pliki: {count} · Rozmiar po rozpakowaniu: {expanded} bajtów · modDesc descVersion: {desc}</p>
<h2>Ustalenia</h2><table><tr><th>Poziom</th><th>Kod</th><th>Plik</th><th>Opis</th></tr>{rows}</table>
<h2>Ograniczenia</h2><ul>{limits}</ul></html>""".format(
        filename=html.escape(report["source_filename"]), sha=report["source_sha256"],
        count=report["archive"]["file_count"], expanded=report["archive"]["expanded_bytes"],
        desc=html.escape(str(report["moddesc"]["desc_version"])),
        rows="".join(rows), limits="".join(f"<li>{html.escape(x)}</li>" for x in report["limitations"])
    )

@app.get("/api/health")
def health():
    return {"ok": True, "version": APP_VERSION, "fs25_desc_version_configured": bool(FS25_DESC_VERSION)}

@app.post("/api/analyze")
async def analyze_upload(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    rights_confirmed: bool = Form(...),
):
    if not rights_confirmed:
        raise HTTPException(403, "Potwierdź, że masz prawa lub zgodę autora na konwersję.")
    if not file.filename or not file.filename.lower().endswith(".zip"):
        raise HTTPException(400, "Prześlij archiwum .zip.")
    data = await file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, "Maksymalny rozmiar uploadu to 500 MB.")
    report = analyze(data, file.filename, rights_confirmed)
    patched, patches = patch_zip(data, report)
    report["patches"] = patches
    if patches:
        report["findings"].append(finding("auto_fixed", "MODDESC_PATCHED", "modDesc.xml", f"Zmieniono descVersion na skonfigurowaną wartość {FS25_DESC_VERSION}."))
    else:
        report["findings"].append(finding("info", "NO_AUTOMATIC_PATCH", "-", "Nie wykonano patcha. Ustaw zweryfikowaną FS25_DESC_VERSION, aby włączyć zmianę descVersion."))
    rid = report["id"]
    ARTIFACTS[rid] = {"zip": patched, "report_html": render_html(report), "report_json": json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8")}
    return JSONResponse(report)

@app.get("/api/conversions/{conversion_id}/report.html")
def get_html_report(conversion_id: str):
    item = ARTIFACTS.get(conversion_id)
    if not item:
        raise HTTPException(404, "Nie znaleziono raportu (MVP przechowuje wyniki tylko w pamięci procesu).")
    return HTMLResponse(item["report_html"])

@app.get("/api/conversions/{conversion_id}/report.json")
def get_json_report(conversion_id: str):
    item = ARTIFACTS.get(conversion_id)
    if not item:
        raise HTTPException(404, "Nie znaleziono raportu.")
    return StreamingResponse(io.BytesIO(item["report_json"]), media_type="application/json",
                             headers={"Content-Disposition": f'attachment; filename="{conversion_id}-report.json"'})

@app.get("/api/conversions/{conversion_id}/patched.zip")
def get_patched_zip(conversion_id: str):
    item = ARTIFACTS.get(conversion_id)
    if not item:
        raise HTTPException(404, "Nie znaleziono paczki.")
    return StreamingResponse(io.BytesIO(item["zip"]), media_type="application/zip",
                             headers={"Content-Disposition": f'attachment; filename="FS25-patched-{conversion_id[:8]}.zip"'})


# In hosted mode, serve the built React app from the same origin as the API.
STATIC_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "static"))
if os.path.isdir(STATIC_DIR):
    app.mount("/assets", StaticFiles(directory=os.path.join(STATIC_DIR, "assets")), name="assets")

    @app.get("/", include_in_schema=False)
    def frontend_index():
        return FileResponse(os.path.join(STATIC_DIR, "index.html"))
