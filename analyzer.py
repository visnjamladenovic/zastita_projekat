"""
PDF Malware Detection System
Kombinuje statičku analizu (struktura, metadata, objekti) i
simuliranu dinamičku analizu (behavior emulation, suspicious actions).
"""

import fitz
import pikepdf
import hashlib, json, re, os, time, math
from datetime import datetime
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import Optional

# ─────────────────────────────────────────────
#  KRITERIJUMI KLASIFIKACIJE
# ─────────────────────────────────────────────
STATIC_RISK_WEIGHTS = {
    "javascript_present":         30,
    "javascript_obfuscated":      20,
    "auto_action":                20,
    "embedded_file":              15,
    "launch_action":              25,
    "uri_action":                 10,
    "form_action":                10,
    "suspicious_metadata":        10,
    "high_object_entropy":        15,
    "encrypted_suspicious":       15,
    "acroform_with_script":       20,
    "xfa_form":                   20,
    "unusual_header":              5,
    "missing_eof":                 5,
    "multiple_eof":               10,
    "suspicious_stream_filters":  15,
    "large_js_block":             10,
    "goto_remote":                 8,
    "submit_form_action":         12,
    "importdata_action":          18,
}

DYNAMIC_RISK_WEIGHTS = {
    "network_request_attempt":    25,
    "file_system_access":         20,
    "process_spawn_attempt":      35,
    "registry_access":            20,
    "eval_usage":                 15,
    "document_write":             10,
    "clipboard_access":           10,
    "excessive_loops":            10,
    "app_exec_call":              30,
    "util_printf_overflow":       25,
    "collab_geticon":             25,
    "media_newplayer":            20,
}

THRESHOLDS = {
    "CLEAN":    (0,  20),
    "LOW":      (20, 40),
    "MEDIUM":   (40, 65),
    "HIGH":     (65, 85),
    "CRITICAL": (85, 101),
}

MALICIOUS_JS_PATTERNS = [
    (r"eval\s*\(",                                  "eval() poziv",                             15),
    (r"unescape\s*\(",                              "unescape() - deobfuskacija",               10),
    (r"String\.fromCharCode",                       "String.fromCharCode - char encoding",      10),
    (r"app\.exec\s*\(",                             "app.exec() - pokretanje procesa",          30),
    (r"util\.printf\s*\(.{80,}",                    "util.printf overflow - CVE-2008-2992",     25),
    (r"Collab\.getIcon\s*\(",                       "Collab.getIcon - CVE-2009-0927",           25),
    (r"media\.newPlayer\s*\(",                      "media.newPlayer - CVE-2009-4324",          20),
    (r"this\.exportDataObject",                     "exportDataObject - exfiltracija",          20),
    (r"this\.submitForm|\.submitForm\s*\(",         "submitForm - slanje podataka",             15),
    (r"app\.launchURL",                             "launchURL - otvaranje URL-a",              10),
    (r"Net\.HTTP|SOAP\.request",                    "HTTP/SOAP mrežni poziv",                   20),
    (r"[0-9a-fA-F]{200,}",                          "Dugačak hex string",                       15),
    (r"%u[0-9a-fA-F]{4}",                           "Unicode escape - shellcode indikator",     15),
    (r"(\\x[0-9a-fA-F]{2}){20,}",                  "Hex escaped sekvenca",                     20),
]

SUSPICIOUS_FILTERS = ["ASCIIHexDecode", "ASCII85Decode", "LZWDecode", "JBIG2Decode"]


@dataclass
class Finding:
    category: str
    severity: str
    indicator: str
    description: str
    detail: str = ""
    score_contribution: int = 0


@dataclass
class AnalysisResult:
    filename: str
    file_size: int
    sha256: str
    md5: str
    analysis_time: float
    pdf_version: str
    page_count: int
    is_encrypted: bool
    static_score: int = 0
    dynamic_score: int = 0
    total_score: int = 0
    risk_level: str = "CLEAN"
    findings: list = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    statistics: dict = field(default_factory=dict)
    dynamic_events: list = field(default_factory=list)

    def to_dict(self):
        d = asdict(self)
        d["findings"] = [asdict(f) for f in self.findings]
        return d


# ─────────────────────────────────────────────
#  STATIČKA ANALIZA
# ─────────────────────────────────────────────

class StaticAnalyzer:

    def __init__(self, pdf_path: str):
        self.path = pdf_path
        self.raw = Path(pdf_path).read_bytes()
        self.raw_text = self.raw.decode("latin-1", errors="replace")

    def analyze_header(self) -> list:
        findings = []
        header = self.raw_text[:1024]
        if not re.search(r"%PDF-\d\.\d", header):
            findings.append(Finding("static","medium","unusual_header",
                "Neispravan PDF header",
                "Fajl ne počinje standardnim '%PDF-' headerom",
                STATIC_RISK_WEIGHTS["unusual_header"]))
        eof_count = self.raw.count(b"%%EOF")
        if eof_count > 1:
            findings.append(Finding("static","medium","multiple_eof",
                f"Višestruki %%EOF markeri ({eof_count}x)",
                "Može ukazivati na PDF polimorfizam ili sakrivanje sadržaja",
                STATIC_RISK_WEIGHTS["multiple_eof"]))
        elif eof_count == 0:
            findings.append(Finding("static","low","missing_eof",
                "Nedostaje %%EOF marker","",
                STATIC_RISK_WEIGHTS["missing_eof"]))
        return findings

    def analyze_with_pikepdf(self):
        findings = []
        stats = {
            "total_objects": 0, "javascript_objects": 0,
            "stream_objects": 0, "embedded_files": 0,
            "actions": [], "filters_used": [],
        }
        meta = {}
        js_blocks = []

        try:
            with pikepdf.open(self.path, suppress_warnings=True) as pdf:
                stats["total_objects"] = len(list(pdf.objects))

                # Metadata
                if pdf.docinfo:
                    for k, v in pdf.docinfo.items():
                        try: meta[str(k)] = str(v)
                        except: pass
                suspicious_tools = ["msfvenom","metasploit","exploitkit","malkit"]
                creator_str = (meta.get("/Creator","") + meta.get("/Producer","")).lower()
                for tool in suspicious_tools:
                    if tool in creator_str:
                        findings.append(Finding("metadata","high","suspicious_metadata",
                            f"Sumnjiv alat za kreiranje: '{tool}'",
                            f"Creator/Producer: {creator_str}",
                            STATIC_RISK_WEIGHTS["suspicious_metadata"]))

                # Walk ALL objects
                for item in pdf.objects:
                    if not isinstance(item, pikepdf.Dictionary):
                        # Check streams
                        if isinstance(item, pikepdf.Stream):
                            stats["stream_objects"] += 1
                            self._check_stream(item, findings, stats)
                        continue

                    s_val = str(item.get('/S', ''))
                    t_val = str(item.get('/Type', ''))

                    # JavaScript
                    if s_val == '/JavaScript':
                        stats["javascript_objects"] += 1
                        js_ref = item.get('/JS')
                        if js_ref:
                            try:
                                if isinstance(js_ref, pikepdf.Stream):
                                    code = js_ref.read_bytes().decode("latin-1", errors="replace")
                                else:
                                    code = str(js_ref)
                                js_blocks.append(code)
                            except: pass

                    # OpenAction / AA via Root
                    if t_val == '/Action' and s_val in ('/JavaScript',):
                        # Will be caught as JS above
                        pass

                    # Launch
                    if s_val == '/Launch':
                        findings.append(Finding("static","critical","launch_action",
                            "/Launch akcija - pokretanje eksternog programa",
                            str(item.get('/Win', '')),
                            STATIC_RISK_WEIGHTS["launch_action"]))

                    # GoToR
                    if s_val == '/GoToR':
                        findings.append(Finding("static","medium","goto_remote",
                            "/GoToR - remote link na drugi dokument","",
                            STATIC_RISK_WEIGHTS["goto_remote"]))

                    # ImportData
                    if s_val == '/ImportData':
                        findings.append(Finding("static","high","importdata_action",
                            "/ImportData - uvoz eksternih podataka","",
                            STATIC_RISK_WEIGHTS["importdata_action"]))

                    # SubmitForm
                    if s_val == '/SubmitForm':
                        url = str(item.get('/F', item.get('/cURL', '')))
                        findings.append(Finding("static","medium","submit_form_action",
                            "/SubmitForm - slanje podataka na URL", url,
                            STATIC_RISK_WEIGHTS["submit_form_action"]))

                    # Embedded files
                    if t_val == '/Filespec' or '/EF' in item:
                        stats["embedded_files"] += 1
                        fname = str(item.get('/F', item.get('/UF', 'unknown')))
                        findings.append(Finding("static","high","embedded_file",
                            f"Ugrađen fajl: {fname}",
                            "Embedded fajlovi mogu biti executable payload",
                            STATIC_RISK_WEIGHTS["embedded_file"]))

                    # Stream check
                    if isinstance(item, pikepdf.Stream):
                        stats["stream_objects"] += 1
                        self._check_stream(item, findings, stats)

                # Root-level checks
                root = pdf.Root
                if '/OpenAction' in root or '/AA' in root:
                    aa = root.get('/OpenAction', root.get('/AA', {}))
                    action_s = str(aa.get('/S','')) if isinstance(aa, pikepdf.Dictionary) else ''
                    stats["actions"].append(action_s or 'OpenAction')
                    findings.append(Finding("static","high","auto_action",
                        "Auto-akcija pri otvaranju dokumenta",
                        f"Tip akcije: {action_s}",
                        STATIC_RISK_WEIGHTS["auto_action"]))

                if '/AcroForm' in root:
                    acro = root['/AcroForm']
                    if isinstance(acro, pikepdf.Dictionary) and '/XFA' in acro:
                        findings.append(Finding("static","high","xfa_form",
                            "XFA forma detektovana",
                            "XFA (XML Forms Architecture) čest vektor napada",
                            STATIC_RISK_WEIGHTS["xfa_form"]))

                if pdf.is_encrypted:
                    findings.append(Finding("static","medium","encrypted_suspicious",
                        "PDF je enkriptovan",
                        "Enkriptovani PDF-ovi mogu sakriti maliciozan sadržaj",
                        STATIC_RISK_WEIGHTS["encrypted_suspicious"]))

                # JavaScript summary + pattern analysis
                if stats["javascript_objects"] > 0:
                    findings.append(Finding("static","high","javascript_present",
                        f"JavaScript prisutan ({stats['javascript_objects']} objekat/a)",
                        "JavaScript u PDF-u je primarni vektor napada",
                        STATIC_RISK_WEIGHTS["javascript_present"]))

                for js_code in js_blocks:
                    _check_js_patterns(js_code, findings)
                    if _is_obfuscated(js_code):
                        findings.append(Finding("static","high","javascript_obfuscated",
                            "Obfuskovani JavaScript detektovan",
                            "Visok hex/unicode density, dugački stringovi",
                            STATIC_RISK_WEIGHTS["javascript_obfuscated"]))
                    if len(js_code) > 5000:
                        findings.append(Finding("static","medium","large_js_block",
                            f"Veliki JS blok ({len(js_code):,} karaktera)","",
                            STATIC_RISK_WEIGHTS["large_js_block"]))

        except Exception as e:
            meta["parse_error"] = str(e)

        return findings, stats, meta, js_blocks

    def _check_stream(self, stream_obj, findings, stats):
        flt = stream_obj.get('/Filter')
        if flt:
            flt_str = str(flt)
            stats["filters_used"].append(flt_str)
            for sf in SUSPICIOUS_FILTERS:
                if sf in flt_str:
                    findings.append(Finding("static","medium","suspicious_stream_filters",
                        f"Sumnjiv stream filter: {sf}",
                        "Retki filteri koriste se za obfuskaciju payloada",
                        STATIC_RISK_WEIGHTS["suspicious_stream_filters"]))
        try:
            raw_bytes = stream_obj.read_raw_bytes()
            if len(raw_bytes) > 100:
                entropy = _shannon_entropy(raw_bytes)
                if entropy > 7.2:
                    findings.append(Finding("static","medium","high_object_entropy",
                        f"Visoka entropija streama (H={entropy:.2f})",
                        "Enkriptovani/kompresovani payload indikator",
                        STATIC_RISK_WEIGHTS["high_object_entropy"]))
        except: pass

    def analyze_with_pymupdf(self):
        findings = []
        extra = {"urls_found": [], "page_text_summary": []}
        try:
            doc = fitz.open(self.path)
            for page_num, page in enumerate(doc):
                for link in page.get_links():
                    uri = link.get("uri", "")
                    if uri:
                        extra["urls_found"].append(uri)
                        if re.search(r"\.(exe|bat|ps1|vbs|js|jar|scr|cmd)(\?|$)", uri, re.I):
                            findings.append(Finding("static","high","uri_action",
                                f"Link na executable: {uri[:80]}","",
                                STATIC_RISK_WEIGHTS["uri_action"]))
                text = page.get_text()[:200]
                extra["page_text_summary"].append(f"Page {page_num+1}: {text[:100]}")
            doc.close()
        except Exception as e:
            extra["pymupdf_error"] = str(e)
        return findings, extra


# ─────────────────────────────────────────────
#  DINAMIČKA ANALIZA
# ─────────────────────────────────────────────

class DynamicAnalyzer:

    def __init__(self, js_blocks: list, static_findings: list):
        self.js_blocks = js_blocks
        self.static_findings = static_findings
        self.events = []

    def run(self):
        findings = []
        for i, js in enumerate(self.js_blocks):
            self.events.extend(self._emulate_js(js, i))
        findings.extend(self._infer_from_structure())
        seen = {}
        for event in self.events:
            key = event["type"]
            weight = DYNAMIC_RISK_WEIGHTS.get(key, 5)
            if key not in seen or weight > seen[key]:
                seen[key] = weight
        for key, weight in seen.items():
            ev = next(e for e in self.events if e["type"] == key)
            findings.append(Finding("dynamic", _score_to_severity(weight),
                key, ev["description"], ev.get("detail",""), weight))
        return findings, self.events

    def _emulate_js(self, js_code: str, idx: int) -> list:
        events = []
        patterns = [
            (r"app\.exec\s*\(",          "process_spawn_attempt",    "app.exec() - pokušaj pokretanja procesa"),
            (r"Net\.HTTP|SOAP\.request|app\.launchURL", "network_request_attempt", "Mrežni poziv detektovan"),
            (r"this\.exportDataObject|app\.openDoc", "file_system_access",  "Pristup fajl sistemu"),
            (r"eval\s*\(",               "eval_usage",               "eval() - dinamičko izvršavanje"),
            (r"submitForm",              "network_request_attempt",  "submitForm - HTTP POST zahtev"),
            (r"util\.printf\s*\(.{80,}", "util_printf_overflow",     "util.printf overflow pokušaj (CVE-2008-2992)"),
            (r"Collab\.getIcon",         "collab_geticon",            "Collab.getIcon exploit (CVE-2009-0927)"),
            (r"media\.newPlayer",        "media_newplayer",          "media.newPlayer exploit (CVE-2009-4324)"),
            (r"app\.execMenuItem|app\.execDialog", "app_exec_call",  "app.execMenuItem - UI hijack"),
        ]
        for pattern, event_type, desc in patterns:
            m = re.search(pattern, js_code, re.I | re.S)
            if m:
                events.append({
                    "type": event_type, "description": desc,
                    "detail": f"Blok {idx}, pozicija ~{m.start()}",
                    "timestamp": time.time(), "block": idx,
                })
        return events

    def _infer_from_structure(self) -> list:
        findings = []
        indicators = {f.indicator for f in self.static_findings}
        if "launch_action" in indicators:
            self.events.append({"type":"process_spawn_attempt",
                "description":"/Launch akcija bi pokrenula eksterni proces",
                "detail":"Strukturna dedukcija", "timestamp":time.time()})
        if "embedded_file" in indicators and "auto_action" in indicators:
            self.events.append({"type":"file_system_access",
                "description":"AutoAction + EmbeddedFile = potencijalni dropper pattern",
                "detail":"Kombinacija OpenAction + EmbeddedFile", "timestamp":time.time()})
        if "submit_form_action" in indicators:
            self.events.append({"type":"network_request_attempt",
                "description":"SubmitForm akcija - slanje podataka ka eksternom serveru",
                "detail":"Strukturna dedukcija iz /SubmitForm", "timestamp":time.time()})
        return findings


# ─────────────────────────────────────────────
#  POMOĆNE FUNKCIJE
# ─────────────────────────────────────────────

def _shannon_entropy(data: bytes) -> float:
    if not data: return 0.0
    freq = {}
    for byte in data:
        freq[byte] = freq.get(byte, 0) + 1
    n = len(data)
    return -sum((c/n)*math.log2(c/n) for c in freq.values() if c > 0)


def _check_js_patterns(js_code: str, findings: list):
    for pattern, description, score in MALICIOUS_JS_PATTERNS:
        if re.search(pattern, js_code, re.I | re.S):
            findings.append(Finding("static", _score_to_severity(score),
                "javascript_present", f"JS pattern: {description}",
                f"Regex: {pattern[:50]}", score))


def _is_obfuscated(js_code: str) -> bool:
    if len(js_code) < 50: return False
    long_strings = len(re.findall(r'["\'][^"\']{100,}["\']', js_code))
    hex_density  = len(re.findall(r'\\x[0-9a-fA-F]{2}', js_code))
    unicode_esc  = len(re.findall(r'%u[0-9a-fA-F]{4}', js_code))
    fromCharCode = js_code.count("fromCharCode") > 2
    eval_count   = js_code.count("eval(")
    score = (long_strings*3) + (hex_density//5) + (unicode_esc//3) + (10 if fromCharCode else 0) + (eval_count*5)
    return score > 15


def _score_to_severity(score: int) -> str:
    if score >= 25: return "critical"
    if score >= 18: return "high"
    if score >= 10: return "medium"
    if score >= 5:  return "low"
    return "info"


def _calculate_risk(total_score: int) -> str:
    for level, (lo, hi) in THRESHOLDS.items():
        if lo <= total_score < hi:
            return level
    return "CRITICAL"


# ─────────────────────────────────────────────
#  GLAVNI ENTRY POINT
# ─────────────────────────────────────────────

def analyze_pdf(pdf_path: str) -> AnalysisResult:
    start_time = time.time()
    path = Path(pdf_path)
    if not path.exists():
        raise FileNotFoundError(f"Fajl nije pronađen: {pdf_path}")

    raw = path.read_bytes()
    sha256 = hashlib.sha256(raw).hexdigest()
    md5    = hashlib.md5(raw).hexdigest()

    try:
        doc = fitz.open(pdf_path)
        pdf_version = doc.pdf_version()
        page_count  = doc.page_count
        is_encrypted = doc.is_encrypted
        doc.close()
    except:
        pdf_version, page_count, is_encrypted = "unknown", 0, False

    result = AnalysisResult(
        filename=path.name, file_size=len(raw),
        sha256=sha256, md5=md5, analysis_time=0,
        pdf_version=pdf_version, page_count=page_count, is_encrypted=is_encrypted,
    )

    all_findings = []
    static = StaticAnalyzer(pdf_path)
    all_findings.extend(static.analyze_header())
    pike_findings, stats, meta, js_blocks = static.analyze_with_pikepdf()
    all_findings.extend(pike_findings)
    mupdf_findings, extra = static.analyze_with_pymupdf()
    all_findings.extend(mupdf_findings)
    result.metadata  = meta
    result.statistics = {**stats, **extra}

    dyn = DynamicAnalyzer(js_blocks, all_findings)
    dyn_findings, dyn_events = dyn.run()
    all_findings.extend(dyn_findings)
    result.dynamic_events = dyn_events

    # Deduplikacija
    seen_keys = {}
    for f in all_findings:
        key = (f.indicator, f.category, f.description[:40])
        if key not in seen_keys or f.score_contribution > seen_keys[key].score_contribution:
            seen_keys[key] = f
    result.findings = list(seen_keys.values())

    # Scoring
    static_score  = sum(f.score_contribution for f in result.findings if f.category in ("static","metadata"))
    dynamic_score = sum(f.score_contribution for f in result.findings if f.category == "dynamic")

    # Chain bonus
    inds = {f.indicator for f in result.findings}
    if "javascript_present" in inds and "auto_action" in inds:
        static_score += 15
    if "embedded_file" in inds and "auto_action" in inds:
        static_score += 20

    result.static_score  = min(static_score,  100)
    result.dynamic_score = min(dynamic_score, 100)
    result.total_score   = min(static_score + dynamic_score, 100)
    result.risk_level    = _calculate_risk(result.total_score)
    result.analysis_time = round(time.time() - start_time, 3)
    result.findings.sort(key=lambda x: x.score_contribution, reverse=True)
    return result


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Upotreba: python analyzer.py <pdf_path>")
        sys.exit(1)
    r = analyze_pdf(sys.argv[1])
    print(json.dumps(r.to_dict(), indent=2, ensure_ascii=False))
