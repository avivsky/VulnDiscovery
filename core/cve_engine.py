import re
import asyncio
import httpx
from typing import Any, Dict, List, Optional, Tuple
from core.database import get_cached_cves, set_cached_cves, get_settings

SEVERITY_RANK = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4
}

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Maps signature (vendor, product) pairs to all relevant NVD CPE product names
# (including legacy vs. modern product splits such as Edge -> Edge Chromium).
PRODUCT_CPE_ALIASES: Dict[Tuple[str, str], List[Tuple[str, str]]] = {
    ("microsoft", "edge"): [("microsoft", "edge_chromium"), ("microsoft", "edge")],
    ("microsoft", "edge_chromium"): [("microsoft", "edge_chromium"), ("microsoft", "edge")],
    ("adobe", "acrobat_reader"): [
        ("adobe", "acrobat_reader"),
        ("adobe", "acrobat_reader_dc"),
        ("adobe", "reader"),
    ],
    ("adobe", "acrobat_reader_dc"): [
        ("adobe", "acrobat_reader_dc"),
        ("adobe", "acrobat_reader"),
        ("adobe", "reader"),
    ],
    ("adobe", "acrobat"): [("adobe", "acrobat"), ("adobe", "acrobat_dc")],
    ("7-zip", "7-zip"): [("7-zip", "7-zip"), ("igor_pavlov", "7-zip")],
    ("igor_pavlov", "7-zip"): [("7-zip", "7-zip"), ("igor_pavlov", "7-zip")],
    ("git", "git"): [("git", "git"), ("git-scm", "git")],
    ("git-scm", "git"): [("git", "git"), ("git-scm", "git")],
    ("notepad++", "notepad++"): [("notepad-plus-plus", "notepad++"), ("notepad++", "notepad++")],
    ("notepad-plus-plus", "notepad++"): [("notepad-plus-plus", "notepad++"), ("notepad++", "notepad++")],
    ("zoom", "zoom"): [("zoom", "zoom"), ("zoom", "meetings"), ("zoom", "workplace_desktop")],
}


def _get_cpe_targets(vendor: str, product: str) -> List[Tuple[str, str]]:
    clean_vend = (vendor or "").replace("\\", "").strip().lower()
    clean_prod = (product or "").replace("\\", "").strip().lower()
    if not clean_vend or not clean_prod:
        return []
    return PRODUCT_CPE_ALIASES.get((clean_vend, clean_prod), [(clean_vend, clean_prod)])


def _parse_ver_tuple(ver_str: str) -> Tuple[int, ...]:
    """
    Converts arbitrary software version strings (e.g. '128.0.6613.84', '2025.001.20577', '7.01')
    into comparable integer tuples so '7.12' > '7.01' works accurately.
    """
    if not ver_str:
        return (0,)
    nums = re.findall(r"\d+", ver_str)
    if not nums:
        return (0,)
    return tuple(int(n) for n in nums)


def compare_versions(v1: str, v2: str) -> int:
    """Returns -1 if v1 < v2, 0 if v1 == v2, 1 if v1 > v2."""
    t1 = _parse_ver_tuple(v1)
    t2 = _parse_ver_tuple(v2)
    max_len = max(len(t1), len(t2))
    t1_padded = t1 + (0,) * (max_len - len(t1))
    t2_padded = t2 + (0,) * (max_len - len(t2))
    if t1_padded < t2_padded:
        return -1
    if t1_padded > t2_padded:
        return 1
    return 0


def _pick_highest_fixed_version(cve_list: List[Dict[str, Any]]) -> str:
    """
    Selects the highest patched version across all matched CVEs for an application
    so a single upgrade resolves both the most severe and the latest vulnerabilities.
    """
    best_label: Optional[str] = None
    best_clean_ver: Optional[str] = None
    best_is_strict_gt = False

    for item in cve_list:
        raw_fixed = (item.get("fixed_version") or "").strip()
        if not raw_fixed or raw_fixed == "Check Vendor":
            continue

        is_strict_gt = raw_fixed.startswith(">")
        clean_ver = raw_fixed.lstrip(">").strip()
        if not re.search(r"\d", clean_ver):
            continue

        if best_clean_ver is None:
            best_label = raw_fixed
            best_clean_ver = clean_ver
            best_is_strict_gt = is_strict_gt
            continue

        cmp = compare_versions(clean_ver, best_clean_ver)
        if cmp > 0 or (cmp == 0 and is_strict_gt and not best_is_strict_gt):
            best_label = raw_fixed
            best_clean_ver = clean_ver
            best_is_strict_gt = is_strict_gt

    return best_label or "Check Vendor"


def is_version_affected(installed: str, cve_entry: Dict[str, Any]) -> bool:
    if not installed or installed == "Unknown":
        return False

    exact_ver = cve_entry.get("exact_version")
    if exact_ver:
        return compare_versions(installed, exact_ver) == 0

    v_start_inc = cve_entry.get("version_start_including")
    v_start_exc = cve_entry.get("version_start_excluding")
    v_end_exc = cve_entry.get("version_end_excluding")
    v_end_inc = cve_entry.get("version_end_including")

    if v_start_inc and compare_versions(installed, v_start_inc) < 0:
        return False
    if v_start_exc and compare_versions(installed, v_start_exc) <= 0:
        return False
    if v_end_exc and compare_versions(installed, v_end_exc) >= 0:
        return False
    if v_end_inc and compare_versions(installed, v_end_inc) > 0:
        return False

    return bool(v_end_exc or v_end_inc or v_start_inc or v_start_exc)


def _extract_nvd_entries(nvd_json: Dict[str, Any], vendor: str, product: str) -> List[Dict[str, Any]]:
    """
    Parses NVD API 2.0 JSON payload into normalized CVE objects.
    Supports both version-range CPEs and legacy exact-version CPEs (common in 2010-2020 CVEs).
    """
    extracted: List[Dict[str, Any]] = []
    clean_prod = product.replace("\\", "").lower()
    clean_vend = vendor.replace("\\", "").lower()

    for item in nvd_json.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "")
        if not cve_id:
            continue

        descriptions = cve.get("descriptions", [])
        desc_en = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")
        short_title = desc_en.split(".")[0][:95] if desc_en else f"Vulnerability in {product}"

        metrics = cve.get("metrics", {})
        severity = "MEDIUM"
        cvss_score = 5.0
        cvss_vector = ""

        for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            m_list = metrics.get(metric_key)
            if m_list:
                cvss_data = m_list[0].get("cvssData", {})
                cvss_score = float(cvss_data.get("baseScore", 5.0))
                cvss_vector = cvss_data.get("vectorString", "")
                sev = (cvss_data.get("baseSeverity") or m_list[0].get("baseSeverity") or "MEDIUM").upper()
                if sev in SEVERITY_RANK:
                    severity = sev
                break

        for config in cve.get("configurations", []):
            for node in config.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    if not match.get("vulnerable", False):
                        continue

                    criteria = match.get("criteria", "").lower()
                    parts = criteria.split(":")
                    if len(parts) < 6:
                        continue

                    crit_vend = parts[3].replace("\\", "")
                    crit_prod = parts[4].replace("\\", "")
                    crit_ver = parts[5].replace("\\", "")

                    if crit_vend != clean_vend or crit_prod != clean_prod:
                        continue

                    v_start_inc = match.get("versionStartIncluding")
                    v_start_exc = match.get("versionStartExcluding")
                    v_end_exc = match.get("versionEndExcluding")
                    v_end_inc = match.get("versionEndIncluding")
                    exact_ver = crit_ver if crit_ver not in ("*", "-", "") else None

                    if v_end_exc:
                        fixed_ver = v_end_exc
                    elif v_end_inc:
                        fixed_ver = f"> {v_end_inc}"
                    elif exact_ver:
                        fixed_ver = f"> {exact_ver}"
                    elif v_start_inc or v_start_exc:
                        fixed_ver = "Check Vendor"
                    else:
                        continue

                    extracted.append({
                        "cve_id": cve_id,
                        "short_title": short_title,
                        "description": desc_en,
                        "severity": severity,
                        "cvss_score": cvss_score,
                        "cvss_vector": cvss_vector,
                        "exact_version": exact_ver,
                        "version_start_including": v_start_inc,
                        "version_start_excluding": v_start_exc,
                        "version_end_excluding": v_end_exc,
                        "version_end_including": v_end_inc,
                        "fixed_version": fixed_ver,
                        "reference_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}"
                    })

    return extracted


async def _fetch_all_pages_for_cpe(
    client: httpx.AsyncClient,
    vendor: str,
    product: str,
    headers: Dict[str, str],
    request_delay: float
) -> Tuple[List[Dict[str, Any]], bool]:
    """
    Fetches all paginated NVD 2.0 CVE pages (up to 2,000 per request) from startIndex=0
    through totalResults so historical CVEs from 2010, 2020, and today are all retrieved.
    """
    cpe_match = f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*"
    results_per_page = 2000
    start_index = 0
    all_parsed: List[Dict[str, Any]] = []

    while True:
        if start_index > 0:
            await asyncio.sleep(request_delay)

        resp: Optional[httpx.Response] = None
        for attempt in range(3):
            try:
                resp = await client.get(
                    NVD_API_URL,
                    params={
                        "virtualMatchString": cpe_match,
                        "resultsPerPage": results_per_page,
                        "startIndex": start_index,
                    },
                    headers=headers,
                )
                if resp.status_code == 200:
                    break
                if resp.status_code in (429, 503):
                    await asyncio.sleep(max(request_delay, 6.5) * (attempt + 1))
                    continue
                return all_parsed, False
            except Exception:
                if attempt == 2:
                    return all_parsed, False
                await asyncio.sleep(2.0 * (attempt + 1))

        if resp is None or resp.status_code != 200:
            return all_parsed, False

        payload = resp.json()
        page_entries = _extract_nvd_entries(payload, vendor, product)
        all_parsed.extend(page_entries)

        total_results = int(payload.get("totalResults", 0))
        returned_count = len(payload.get("vulnerabilities", []))
        start_index += results_per_page

        if returned_count == 0 or start_index >= total_results:
            break

    return all_parsed, True


async def fetch_cves_for_product(vendor: str, product: str) -> List[Dict[str, Any]]:
    targets = _get_cpe_targets(vendor, product)
    if not targets:
        return []

    settings = get_settings()
    ttl_days = int(settings.get("cache_ttl_days", "7"))
    offline_mode = settings.get("offline_mode", "false").lower() == "true"

    headers = {"User-Agent": "VulnDiscovery-SecurityChecker/1.0"}
    api_key = settings.get("nvd_api_key", "").strip()
    if api_key:
        headers["apiKey"] = api_key
        request_delay = 0.7  # NVD allows 50 requests / 30s with an API key
    else:
        request_delay = 6.2  # NVD allows 5 requests / 30s without an API key

    combined_cves: List[Dict[str, Any]] = []

    async with httpx.AsyncClient(timeout=30.0) as client:
        for idx, (target_vend, target_prod) in enumerate(targets):
            cached = get_cached_cves(target_vend, target_prod, ttl_days=ttl_days)

            if cached:
                combined_cves.extend(cached)
                continue

            if offline_mode:
                if cached is not None:
                    combined_cves.extend(cached)
                continue

            if idx > 0:
                await asyncio.sleep(request_delay)

            parsed, fetch_ok = await _fetch_all_pages_for_cpe(
                client, target_vend, target_prod, headers, request_delay
            )
            if fetch_ok:
                set_cached_cves(target_vend, target_prod, parsed, source="nvd_live")
                combined_cves.extend(parsed)

    return combined_cves


async def evaluate_inventory(
    inventory: List[Dict[str, Any]],
    min_severity: str = "MEDIUM"
) -> Dict[str, Any]:
    normalized_sev = (min_severity or "MEDIUM").upper()
    if normalized_sev not in SEVERITY_RANK:
        normalized_sev = "MEDIUM"

    min_rank = SEVERITY_RANK[normalized_sev]
    sev_label_title = normalized_sev.capitalize()

    vuln_findings: List[Dict[str, Any]] = []
    clean_entries: List[Dict[str, Any]] = []
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    total_vulns_counter = 0

    for app in inventory:
        app_name = app.get("name") or app.get("product") or "Unknown Application"
        app_id = app.get("id") or app_name.lower().replace(" ", "_")
        installed_ver = app.get("version") or "Unknown"
        vendor = app.get("vendor", "")
        product = app.get("product", "")
        matched_app_cves: List[Dict[str, Any]] = []

        if installed_ver != "Unknown" and vendor and product:
            product_cves = await fetch_cves_for_product(vendor, product)
            seen_cve_ids = set()

            for cve in product_cves:
                cve_id = cve.get("cve_id", "")
                if not cve_id or cve_id in seen_cve_ids:
                    continue

                sev = (cve.get("severity") or "MEDIUM").upper()
                if SEVERITY_RANK.get(sev, 0) < min_rank:
                    continue

                if is_version_affected(installed_ver, cve):
                    seen_cve_ids.add(cve_id)
                    total_vulns_counter += 1
                    if sev in severity_counts:
                        severity_counts[sev] += 1

                    matched_app_cves.append({
                        "cve_id": cve_id,
                        "short_title": cve.get("short_title", ""),
                        "description": cve.get("description", ""),
                        "severity": sev.capitalize(),
                        "severity_upper": sev,
                        "cvss_score": float(cve.get("cvss_score") or 0.0),
                        "cvss_vector": cve.get("cvss_vector", ""),
                        "fixed_version": cve.get("fixed_version", "Check Vendor"),
                        "reference_url": cve.get("reference_url", "")
                    })

        if matched_app_cves:
            # Sort matched CVEs by highest severity, highest CVSS score, then newest CVE ID
            matched_app_cves.sort(
                key=lambda x: (
                    -SEVERITY_RANK.get(x["severity_upper"], 0),
                    -float(x["cvss_score"] or 0.0),
                    x["cve_id"]
                )
            )
            top_cve = matched_app_cves[0]
            highest_sev = top_cve["severity_upper"]
            recommended_fixed = _pick_highest_fixed_version(matched_app_cves)
            cve_count = len(matched_app_cves)

            if cve_count == 1:
                cve_display = top_cve["cve_id"]
                summary_title = top_cve["short_title"]
            else:
                cve_display = f"{top_cve['cve_id']} (+{cve_count - 1} more)"
                summary_title = (
                    f"{cve_count} CVEs matched (Highest: {highest_sev.capitalize()} • "
                    f"Latest fix: {recommended_fixed})"
                )

            vuln_findings.append({
                "is_vulnerable": True,
                "app_id": app_id,
                "app_name": app_name,
                "icon": app.get("icon", "app"),
                "installed_version": installed_ver,
                "cve_id": cve_display,
                "cve_count": cve_count,
                "cves": matched_app_cves,
                "short_title": summary_title,
                "description": top_cve["description"],
                "severity": highest_sev.capitalize(),
                "severity_upper": highest_sev,
                "cvss_score": top_cve["cvss_score"],
                "cvss_vector": top_cve["cvss_vector"],
                "fixed_version": recommended_fixed,
                "reference_url": top_cve["reference_url"],
                "evidence_paths": app.get("evidence_paths", []),
                "first_seen_page": app.get("first_seen_page", 1)
            })
        else:
            # Always include detected software under SCAN RESULTS even when 0 CVEs match
            if installed_ver == "Unknown":
                clean_title = "Installed software detected (version string not present in file path)"
                clean_desc = (
                    f"{app_name} was detected in the Antivirus scan report, "
                    "but no explicit version number appeared in its scanned file paths."
                )
                fixed_label = "—"
            else:
                clean_title = f"No CVEs found (Severity: {sev_label_title} and above)"
                clean_desc = (
                    f"{app_name} version {installed_ver} was checked against the CVE database. "
                    f"No vulnerabilities matching severity {sev_label_title} or higher were found."
                )
                fixed_label = "Up to date"

            clean_entries.append({
                "is_vulnerable": False,
                "app_id": app_id,
                "app_name": app_name,
                "icon": app.get("icon", "app"),
                "installed_version": installed_ver,
                "cve_id": "None",
                "cve_count": 0,
                "cves": [],
                "short_title": clean_title,
                "description": clean_desc,
                "severity": "Safe",
                "severity_upper": "SAFE",
                "cvss_score": "-",
                "cvss_vector": "",
                "fixed_version": fixed_label,
                "reference_url": "",
                "evidence_paths": app.get("evidence_paths", []),
                "first_seen_page": app.get("first_seen_page", 1)
            })

    vuln_findings.sort(
        key=lambda x: (
            -SEVERITY_RANK.get(x["severity_upper"], 0),
            -float(x["cvss_score"] or 0.0),
            x["app_name"].lower()
        )
    )
    clean_entries.sort(key=lambda x: x["app_name"].lower())

    combined_results = vuln_findings + clean_entries

    return {
        "findings": combined_results,
        "summary": {
            "affected_apps_count": len(vuln_findings),
            "clean_apps_count": len(clean_entries),
            "total_vulnerabilities": total_vulns_counter,
            "critical": severity_counts["CRITICAL"],
            "high": severity_counts["HIGH"],
            "medium": severity_counts["MEDIUM"],
            "low": severity_counts["LOW"],
            "total_detected_apps": len(inventory)
        }
    }