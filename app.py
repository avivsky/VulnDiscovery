import os
import re
import csv
import io
import json
import uuid
import gzip
import shutil
import asyncio
from datetime import datetime
from typing import Any, Dict, Optional

from fastapi import FastAPI, File, Form, HTTPException, UploadFile, Body
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from core.database import (
    init_db,
    get_settings,
    update_settings,
    save_scan_record,
    list_scan_history,
    get_scan_record,
    set_cached_cves,
)
from core.pdf_scanner import StreamingPDFScanner, load_signatures, save_signatures
from core.cve_engine import evaluate_inventory, _extract_nvd_entries, SEVERITY_RANK
from core.sample_generator import generate_sample_av_pdf

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, "data", "uploads")
STATIC_DIR = os.path.join(BASE_DIR, "static")

os.makedirs(UPLOAD_DIR, exist_ok=True)
init_db()

app = FastAPI(title="VulnDiscovery - CVE Security Checker", version="1.0.0")
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

# Active background scan progress state
SCAN_JOBS: Dict[str, Dict[str, Any]] = {}


@app.get("/", response_class=HTMLResponse)
async def root():
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))


@app.post("/api/scan")
async def start_scan(
    file: UploadFile = File(...),
    min_severity: str = Form("MEDIUM")
):
    if not file.filename or not file.filename.lower().endswith(".pdf"):
        raise HTTPException(status_code=400, detail="Please upload a valid PDF file.")

    job_id = str(uuid.uuid4())
    safe_name = os.path.basename(file.filename)
    saved_path = os.path.join(UPLOAD_DIR, f"{job_id}_{safe_name}")

    with open(saved_path, "wb") as out_f:
        shutil.copyfileobj(file.file, out_f)

    SCAN_JOBS[job_id] = {
        "job_id": job_id,
        "status": "running",
        "stage": "initializing",
        "pages_processed": 0,
        "total_pages": 0,
        "percent": 0.0,
        "apps_found": 0,
        "files_scanned": 0,
        "result": None,
        "error": None
    }

    asyncio.create_task(_run_scan_pipeline(job_id, saved_path, safe_name, min_severity.upper(), cleanup=True))
    return {"job_id": job_id}


@app.post("/api/scan/demo")
async def start_demo_scan(min_severity: str = Form("MEDIUM")):
    job_id = str(uuid.uuid4())
    sample_path = os.path.join(UPLOAD_DIR, f"{job_id}_Sample_AV_FullDisk_Report.pdf")
    generate_sample_av_pdf(sample_path, noise_pages=30)

    SCAN_JOBS[job_id] = {
        "job_id": job_id,
        "status": "running",
        "stage": "initializing",
        "pages_processed": 0,
        "total_pages": 30,
        "percent": 0.0,
        "apps_found": 0,
        "files_scanned": 0,
        "result": None,
        "error": None
    }

    asyncio.create_task(
        _run_scan_pipeline(job_id, sample_path, "Sample_AV_FullDisk_Report.pdf", min_severity.upper(), cleanup=True)
    )
    return {"job_id": job_id}


async def _run_scan_pipeline(
    job_id: str,
    pdf_path: str,
    original_filename: str,
    min_severity: str,
    cleanup: bool = True
):
    loop = asyncio.get_running_loop()

    def on_progress(info: Dict[str, Any]):
        job = SCAN_JOBS.get(job_id)
        if job:
            job.update(info)

    try:
        scanner = StreamingPDFScanner()
        scan_output = await loop.run_in_executor(None, scanner.scan_pdf, pdf_path, on_progress)

        if job_id in SCAN_JOBS:
            SCAN_JOBS[job_id].update({
                "stage": "checking_cves",
                "percent": 82.0,
                "pages_processed": scan_output["total_pages"],
                "total_pages": scan_output["total_pages"],
                "apps_found": len(scan_output["inventory"])
            })

        cve_eval = await evaluate_inventory(scan_output["inventory"], min_severity=min_severity)

        completed_str = datetime.now().strftime("%d/%m/%Y, %H:%M")
        record = {
            "id": job_id,
            "filename": original_filename,
            "total_pages": scan_output["total_pages"],
            "files_scanned": scan_output["files_scanned"],
            "elapsed_seconds": scan_output["elapsed_seconds"],
            "min_severity": min_severity,
            "completed_at": completed_str,
            "summary": cve_eval["summary"],
            "results": cve_eval["findings"],
            "inventory": scan_output["inventory"]
        }

        save_scan_record(record)

        if job_id in SCAN_JOBS:
            SCAN_JOBS[job_id].update({
                "status": "completed",
                "stage": "done",
                "percent": 100.0,
                "result": record
            })
    except Exception as exc:
        if job_id in SCAN_JOBS:
            SCAN_JOBS[job_id].update({
                "status": "error",
                "error": str(exc)
            })
    finally:
        if cleanup and os.path.exists(pdf_path):
            try:
                os.remove(pdf_path)
            except Exception:
                pass


@app.post("/api/scan/{scan_id}/reevaluate")
async def reevaluate_scan(scan_id: str, payload: Dict[str, Any] = Body(...)):
    """
    Re-evaluates an already completed scan's detected software inventory
    against a newly selected minimum severity without re-scanning the PDF.
    """
    new_severity = str(payload.get("min_severity", "MEDIUM")).upper()
    if new_severity not in SEVERITY_RANK:
        raise HTTPException(status_code=400, detail=f"Invalid severity: {new_severity}")

    rec = None
    job = SCAN_JOBS.get(scan_id)
    if job and job.get("result"):
        rec = job["result"]
    else:
        rec = get_scan_record(scan_id)

    if not rec:
        raise HTTPException(status_code=404, detail="Scan record not found")

    inventory = rec.get("inventory", [])
    cve_eval = await evaluate_inventory(inventory, min_severity=new_severity)

    rec["min_severity"] = new_severity
    rec["summary"] = cve_eval["summary"]
    rec["results"] = cve_eval["findings"]

    save_scan_record(rec)
    if job and job.get("result"):
        job["result"] = rec

    return rec


@app.get("/api/scan/{job_id}/progress")
async def stream_progress(job_id: str):
    async def event_generator():
        while True:
            job = SCAN_JOBS.get(job_id)
            if not job:
                yield f"data: {json.dumps({'status': 'not_found'})}\n\n"
                break
            yield f"data: {json.dumps(job)}\n\n"
            if job["status"] in ("completed", "error"):
                break
            await asyncio.sleep(0.25)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@app.get("/api/scan/{job_id}")
async def get_job_status(job_id: str):
    job = SCAN_JOBS.get(job_id)
    if job:
        return job
    saved = get_scan_record(job_id)
    if saved:
        return {"status": "completed", "percent": 100.0, "result": saved}
    raise HTTPException(status_code=404, detail="Scan job not found")


@app.get("/api/history")
async def api_history():
    return {"history": list_scan_history()}


@app.get("/api/history/{scan_id}")
async def api_history_detail(scan_id: str):
    rec = get_scan_record(scan_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Scan record not found")

    # Backfill Safe entries if an older scan record has inventory but empty results
    if rec.get("inventory") and not rec.get("results"):
        cve_eval = await evaluate_inventory(
            rec["inventory"],
            min_severity=rec.get("min_severity", "MEDIUM")
        )
        rec["summary"] = cve_eval["summary"]
        rec["results"] = cve_eval["findings"]
        save_scan_record(rec)

    return rec


@app.get("/api/settings")
async def api_get_settings():
    return {"settings": get_settings()}


@app.post("/api/settings")
async def api_update_settings(payload: Dict[str, Any] = Body(...)):
    updated = update_settings(payload)
    return {"settings": updated}


@app.get("/api/signatures")
async def api_get_signatures():
    return {"signatures": load_signatures()}


@app.post("/api/signatures")
async def api_add_signature(sig: Dict[str, Any] = Body(...)):
    sigs = load_signatures()
    required = ("id", "name", "vendor", "product", "primary_patterns")
    for key in required:
        if not sig.get(key):
            raise HTTPException(status_code=400, detail=f"Missing required field: {key}")
    sigs = [s for s in sigs if s["id"] != sig["id"]]
    sigs.append(sig)
    save_signatures(sigs)
    return {"signatures": sigs}


@app.post("/api/nvd/import")
async def api_import_nvd_feed(file: UploadFile = File(...)):
    """
    Allows importing an offline NVD JSON 2.0 feed (.json or .json.gz)
    for air-gapped environments.
    """
    raw_bytes = await file.read()
    if file.filename and file.filename.endswith(".gz"):
        raw_bytes = gzip.decompress(raw_bytes)
    data = json.loads(raw_bytes.decode("utf-8"))

    sigs = load_signatures()
    imported_products = 0
    for sig in sigs:
        entries = _extract_nvd_entries(data, sig["vendor"], sig["product"])
        if entries:
            set_cached_cves(sig["vendor"], sig["product"], entries, source="nvd_offline_feed")
            imported_products += 1

    return {"status": "ok", "products_updated": imported_products}


@app.get("/api/export/{scan_id}")
async def api_export_report(scan_id: str, format: str = "csv"):
    rec = get_scan_record(scan_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Scan not found")

    fmt = format.lower()
    if fmt == "json":
        return JSONResponse(content=rec)

    if fmt == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow([
            "Application", "Installed Version", "CVE ID", "Severity",
            "CVSS Score", "Fixed Version", "Summary", "Evidence Path"
        ])
        for row in rec.get("results", []):
            writer.writerow([
                row.get("app_name", ""),
                row.get("installed_version", ""),
                row.get("cve_id", ""),
                row.get("severity", ""),
                row.get("cvss_score", ""),
                row.get("fixed_version", ""),
                row.get("short_title", ""),
                " | ".join(row.get("evidence_paths", []))
            ])
        output.seek(0)
        return StreamingResponse(
            iter([output.getvalue()]),
            media_type="text/csv",
            headers={"Content-Disposition": f"attachment; filename=VulnDiscovery_Report_{scan_id[:8]}.csv"}
        )

    raise HTTPException(status_code=400, detail="Unsupported export format")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="127.0.0.1", port=8050, reload=False)