import os, re, json, time, uuid, threading, shutil, subprocess, sys
from pathlib import Path
from urllib.parse import urlparse
from flask import Flask, render_template, request, jsonify, send_file
import requests
from bs4 import BeautifulSoup

ROOT=Path(__file__).resolve().parent
RUNS=ROOT/"scan_runs"; RUNS.mkdir(exist_ok=True)
app=Flask(__name__)
JOBS={}
LOCK=threading.Lock()

def valid_url(url):
    p=urlparse(url)
    if p.scheme not in ("http","https") or not p.hostname:
        raise ValueError("Enter a complete http:// or https:// URL.")
    return url

def locate_sqlmap():
    candidates = [
        ROOT / "sqlmap" / "sqlmap-master" / "sqlmap-master" / "sqlmap.py",
        ROOT / "sqlmap" / "sqlmap-master" / "sqlmap.py",
        ROOT / "sqlmap" / "sqlmap.py",
    ]

    for path in candidates:
        if path.is_file():
            return [sys.executable, str(path)]

    return None

def emit(job, stage, msg, pct=None):
    job["stage"]=stage; job["message"]=msg
    if pct is not None: job["progress"]=pct
    job["logs"].append({"time":time.strftime("%H:%M:%S"),"stage":stage,"message":msg})
    if len(job["logs"])>1000: job["logs"]=job["logs"][-1000:]

def qcrbv_preflight(url, job):
    """Small independent QCR-BV signal check; only query-string parameters."""
    results=[]
    request_count=0
    try:
        sess=requests.Session()
        sess.headers["User-Agent"]="ScanIQ-QCRBV-Research/1.0"
        emit(job,"QCR-BV","Capturing normal baseline response",8)
        baseline=sess.get(url,timeout=12,allow_redirects=True); request_count += 1
        if baseline.status_code in (401,403,429):
            return {"status":"blocked","http_status":baseline.status_code,
                    "detail":"Server/access layer blocked preflight. Scanner will not bypass this response.","signals":[]}
        body_head=(baseline.text[:3000] or "").lower()
        block_terms=("access denied","request blocked","web application firewall","cloudflare",
                     "akamai","imperva","sucuri","mod_security","captcha","security challenge")
        if baseline.status_code==503 or any(t in body_head for t in block_terms):
            return {"status":"possible_block","http_status":baseline.status_code,
                    "detail":"Possible WAF/security challenge/server block detected in initial response. No bypass attempted.",
                    "signals":[]}
        from urllib.parse import parse_qsl,urlsplit,urlunsplit,urlencode
        parts=urlsplit(url); params=parse_qsl(parts.query,keep_blank_values=True)
        if not params:
            return {"status":"no_query_parameters","http_status":baseline.status_code,
                    "detail":"URL has no query parameters; SQLmap crawl/forms may discover more.","signals":[],"request_count":request_count,"baseline":{"status":baseline.status_code,"content_length":len(baseline.content),"response_time_ms":round(baseline.elapsed.total_seconds()*1000,2)}}
        def changed(name,value):
            arr=[(k,value if k==name else v) for k,v in params]
            return urlunsplit((parts.scheme,parts.netloc,parts.path,urlencode(arr),parts.fragment))
        def norm(resp):
            body=re.sub(r"\s+"," ",resp.text[:250000]).strip()
            body=re.sub(r"\b\d{10,13}\b","TIMESTAMP",body)
            return resp.status_code,len(body),body[:1200]
        b=norm(baseline)
        for name,value in params[:8]:
            emit(job,"QCR-BV",f"Testing parameter context: {name}",12)
            try:
                quote=sess.get(changed(name,value+"'"),timeout=12,allow_redirects=True); request_count += 1
                true=sess.get(changed(name,value+"' AND 1=1-- -"),timeout=12,allow_redirects=True); request_count += 1
                false=sess.get(changed(name,value+"' AND 1=2-- -"),timeout=12,allow_redirects=True); request_count += 1
                qt,tt,ft=norm(quote),norm(true),norm(false)
                if quote.status_code>=500 and quote.status_code not in (502,503,504):
                    results.append({"parameter":name,"signal":"Quote probe caused HTTP 5xx","status":"Potential","evidence":f"Quote probe HTTP {quote.status_code}"})
                if tt[:2]!=ft[:2] and (abs(tt[1]-ft[1])>40 or tt[0]!=ft[0]):
                    # Repeat paired comparison once for evidence confidence.
                    t2=sess.get(changed(name,value+"' AND 1=1-- -"),timeout=12); request_count += 1
                    f2=sess.get(changed(name,value+"' AND 1=2-- -"),timeout=12); request_count += 1
                    t2n,f2n=norm(t2),norm(f2)
                    repeat=t2n[:2]!=f2n[:2] and (abs(t2n[1]-f2n[1])>40 or t2n[0]!=f2n[0])
                    results.append({"parameter":name,"signal":"True/false response differential","status":"Potential" if repeat else "Inconclusive",
                        "evidence":f"Baseline status/length={b[:2]}; true={tt[:2]}; false={ft[:2]}; repeated={repeat}"})
            except requests.RequestException as e:
                results.append({"parameter":name,"signal":"Probe request error","status":"Error","evidence":type(e).__name__+": "+str(e)})
        return {"status":"completed","http_status":baseline.status_code,"detail":"QCR-BV differential signals are triage evidence only; sqlmap performs deeper verification.","signals":results,"request_count":request_count,"baseline":{"status":baseline.status_code,"content_length":len(baseline.content),"response_time_ms":round(baseline.elapsed.total_seconds()*1000,2)}}
    except requests.exceptions.Timeout:
        return {"status":"timeout","detail":"Target preflight timed out; no bypass attempted.","signals":[]}
    except requests.exceptions.ConnectionError as e:
        return {"status":"connection_error","detail":f"DNS/connection/TLS failure: {type(e).__name__}: {e}","signals":[]}
    except Exception as e:
        return {"status":"error","detail":f"{type(e).__name__}: {e}","signals":[]}

def classify_http_or_block(text, preflight=None):
    """Classify access barriers and transport/server errors without attempting bypass."""
    raw=(text or "").lower()
    status=(preflight or {}).get("http_status")
    block_terms=("access denied","request blocked","web application firewall","waf detected",
                 "cloudflare","akamai","imperva","sucuri","mod_security","captcha",
                 "rate limit","too many requests","security challenge")
    if status == 429 or "http error 429" in raw or "429 too many requests" in raw:
        return {"classification":"rate_limited","detail":"HTTP 429/rate-limit signal; scanner will not retry aggressively or bypass."}
    if status in (401,403) or "http error 403" in raw or "403 forbidden" in raw:
        return {"classification":"access_blocked","detail":"HTTP 401/403 access barrier; no authentication or access-control bypass attempted."}
    if any(term in raw for term in block_terms):
        return {"classification":"possible_waf_or_security_block","detail":"Response/log contains a WAF, challenge, or blocking indicator; not confirmed, no bypass attempted."}
    if re.search(r"timed out|timeout|connection refused|could not resolve|name resolution|ssl error|tls",raw):
        return {"classification":"connection_or_timeout_error","detail":"Network, DNS, TLS, or timeout signal found."}
    if re.search(r"http error 5\d\d|http/\d(?:\.\d)? 5\d\d|internal server error",raw):
        return {"classification":"server_error","detail":"HTTP 5xx/server error signal; not itself proof of SQL injection."}
    return None

def worker(sid,url,depth):
    j=JOBS[sid]; out=RUNS/sid; out.mkdir(exist_ok=True)
    try:
        emit(j,"Preflight","Checking target and HTTP status",3)
        qcr=qcrbv_preflight(url,j); j["qcrbv"]=qcr
        if qcr.get("status") in ("blocked","possible_block"):
            report={"target":url,"status":"blocked" if qcr.get("status")=="blocked" else "possible_waf_or_security_block",
                "preflight":qcr,"sqlmap":"not run because initial response indicates an access/security barrier",
                "findings":[],"limitations":["No access-control or WAF bypass attempted."]}
            (out/"report.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
            j.update(status="blocked",progress=100,stage="Blocked",report=report);return
        cmdbase=locate_sqlmap()
        if not cmdbase:
            report={"target":url,"status":"setup_error","preflight":qcr,"error":"SQLmap not found. Install it or set SQLMAP_PATH to sqlmap.py/sqlmap.exe.","findings":[],
              "qcrbv_signals":qcr.get("signals",[])}
            (out/"report.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
            j.update(status="setup_error",stage="SQLmap not installed",message=report["error"],progress=100,report=report);return
        emit(j,"SQLmap","Launching SQLmap detection engine with bounded, non-dumping options",20)
        outputdir=out/"sqlmap_output";outputdir.mkdir(exist_ok=True)
        # Detection only: no db/table/column/data extraction, no OS/file commands, no tamper/WAF bypass.
        args=cmdbase+["-u",url,"--batch","--flush-session","--level","2","--risk","1",
          "--technique","BEUSTQ","--crawl",str(max(0,min(int(depth),3))),
          "--threads","1","--timeout","12","--retries","1","--output-dir",str(outputdir),
          "--disable-coloring","--answers","follow=Y,continue=Y,quit=N"]
        j["command_display"]=" ".join(args)
        proc=subprocess.Popen(args,cwd=str(ROOT),stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
          text=True,encoding="utf-8",errors="replace",bufsize=1)
        j["proc"]=proc
        lines=[]
        for line in proc.stdout:
            line=line.rstrip()
            lines.append(line);emit(j,"SQLmap",line,30)
            if j["stop_event"].is_set():
                proc.terminate();emit(j,"Stopping","Stop requested; terminating SQLmap",90);break
        try: rc=proc.wait(timeout=15)
        except subprocess.TimeoutExpired: proc.kill();rc=proc.wait()
        raw="\n".join(lines)
        (out/"sqlmap_console.txt").write_text(raw,encoding="utf-8")
        findings=[]
        for line in lines:
            if re.search(r"parameter .* appears to be .*injectable|is vulnerable|injectable",line,re.I):
                # Keep SQLmap's exact console evidence; parsing is intentionally conservative.
                findings.append({"source":"SQLmap","vulnerability":"Potential SQL Injection",
                    "classification":"Potential SQL injection finding","endpoint":url,
                    "parameter":"See SQLmap evidence line (parameter name is included when SQLmap reports it)",
                    "detection_method":"SQLmap automated technique (exact technique may be stated in console output)",
                    "confidence":"Tool-reported / needs manual validation","verification":"SQLmap reported an injectable signal; independent confirmation is still required.","reason":"Detection phrase matched in SQLmap console output; not treated as independently confirmed by ScanIQ.","tested_parameter":"SQLmap console line may name the parameter; see exact evidence.","baseline_vs_test":{"baseline":"QCR-BV baseline status/content length/time recorded when available","test":"SQLmap technique-specific response evidence is in console log; exact response pair is not exposed by SQLmap parser."},"evidence":line})
        dbms=[]
        for line in lines:
            if re.search(r"back-end DBMS|the back-end DBMS",line,re.I): dbms.append(line)
        block_error=classify_http_or_block(raw,qcr)
        if re.search(r"all tested parameters do not appear to be injectable",raw,re.I):
            verdict="no_sqli_detected_in_tested_scope"
        elif findings: verdict="potential_sqli_detected"
        elif block_error: verdict=block_error["classification"]
        elif j["stop_event"].is_set(): verdict="stopped"
        elif rc != 0: verdict="scanner_or_sqlmap_error"
        else: verdict="scan_completed_no_confirmed_finding"
        report={"tool":"ScanIQ Hybrid QCR-BV + SQLmap detection backend","version":"1.1","target":url,
          "status":verdict,"status_detail":block_error,"sqlmap_exit_code":rc,"preflight":qcr,"qcrbv_signals":qcr.get("signals",[]),
          "findings":findings,"dbms_evidence":dbms,"sqlmap_console_log":"sqlmap_console.txt",
          "evidence_report":{"per_finding_fields":["reason","tested_parameter","baseline_vs_test","verification","confidence","exact_console_evidence"],"qcrbv_baseline":qcr.get("baseline"),"qcrbv_test_signals":qcr.get("signals",[]),"sqlmap_console_evidence_file":"sqlmap_console.txt","confidence_policy":"ScanIQ does not label a result confirmed solely from an anomaly or console phrase; manual/independent validation is recommended."},
          "scan_optimization":{"stages":["low-impact HTTP preflight and QCR-BV differential checks","SQLmap deeper detection after preflight"],"qcrbv_request_count":qcr.get("request_count"),"sqlmap_request_count":"Not reliably exposed by SQLmap console parser; see console log.","total_request_count":"QCR-BV exact count + SQLmap count unavailable; avoid presenting an invented total.","crawl_depth":depth,"threads":1,"duplicate_request_policy":"QCR-BV baseline and probe calls are distinct by design; SQLmap session flushed per scan. No global response cache is used to avoid stale/security-sensitive responses."},
          "scope":{"sqlmap_level":2,"risk":1,"techniques":"BEUSTQ","crawl_depth":depth,"threads":1,
            "timeout_seconds":12,"retries":1,"detection_only":True},
          "limitations":["SQLmap does not guarantee 100% detection or coverage.","Scan only targets you own or are explicitly authorized to test.",
            "No database dumping, OS shell, file write, tamper scripts, or WAF bypass enabled.",
            "403/429 and authentication barriers are reported, not bypassed.",
            "QCR-BV is an added differential triage method; research novelty requires evaluation against baseline tools.",
            "Dynamic responses and application behavior may cause false positives or false negatives. Manually validate findings."]}
        (out/"report.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
        j.update(status="stopped" if j["stop_event"].is_set() else "completed",progress=100,stage="Report ready",report=report)
        emit(j,"Finished",f"Scan ended: {verdict}",100)
    except Exception as e:
        report={"target":url,"status":"error","error":f"{type(e).__name__}: {e}","findings":[]}
        (out/"report.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
        j.update(status="error",stage="Scanner error",message=report["error"],progress=100,report=report)



def smart_discover(base_url, max_pages=40, max_depth=2):
    """Same-origin, bounded GET-only crawler for discovering links and HTML form fields.
    Does not submit forms or run vulnerability payloads. Use only on authorized targets.
    """
    from collections import deque
    from urllib.parse import urljoin, urlparse, urldefrag, parse_qsl

    base = urlparse(valid_url(base_url))
    origin = (base.scheme.lower(), base.hostname.lower(), base.port or (443 if base.scheme == 'https' else 80))
    session = requests.Session()
    session.headers.update({'User-Agent': 'ScanIQ-SmartDiscovery/1.0'})
    queue = deque([(base_url, 0)])
    seen = set()
    found = {}
    errors = []

    while queue and len(seen) < max_pages:
        current, depth = queue.popleft()
        current, _ = urldefrag(current)
        if current in seen:
            continue
        parsed = urlparse(current)
        if (parsed.scheme.lower(), (parsed.hostname or '').lower(), parsed.port or (443 if parsed.scheme == 'https' else 80)) != origin:
            continue
        seen.add(current)
        try:
            resp = session.get(current, timeout=8, allow_redirects=True, stream=False)
            final = urlparse(resp.url)
            final_origin = (final.scheme.lower(), (final.hostname or '').lower(), final.port or (443 if final.scheme == 'https' else 80))
            if final_origin != origin or resp.status_code in (401, 403, 429):
                errors.append({'url': current, 'status': resp.status_code, 'note': 'Restricted response; not crawled further'})
                continue
            if 'text/html' not in resp.headers.get('Content-Type', '').lower():
                continue
            soup = BeautifulSoup(resp.text[:1_500_000], 'html.parser')

            # Existing query-string parameters on discovered links
            for a in soup.find_all('a', href=True):
                link = urljoin(resp.url, a['href'])
                link, _ = urldefrag(link)
                lp = urlparse(link)
                lo = (lp.scheme.lower(), (lp.hostname or '').lower(), lp.port or (443 if lp.scheme == 'https' else 80))
                if lo != origin or lp.scheme not in ('http', 'https'):
                    continue
                params = sorted(set(k for k, _ in parse_qsl(lp.query, keep_blank_values=True)))
                if params:
                    key = (link, 'GET', tuple(params))
                    found[key] = {'url': link, 'method': 'GET', 'parameters': params, 'source': 'Internal link query'}
                if depth < max_depth and link not in seen and link not in [x[0] for x in queue]:
                    queue.append((link, depth + 1))

            # Forms are inventoried, never submitted during discovery
            for form in soup.find_all('form'):
                action = urljoin(resp.url, form.get('action') or resp.url)
                ap = urlparse(action)
                ao = (ap.scheme.lower(), (ap.hostname or '').lower(), ap.port or (443 if ap.scheme == 'https' else 80))
                if ao != origin or ap.scheme not in ('http', 'https'):
                    continue
                method = (form.get('method') or 'GET').upper()
                if method not in ('GET', 'POST'):
                    continue
                names = sorted(set(f.get('name') for f in form.find_all(['input','textarea','select']) if f.get('name')))
                if names:
                    key = (action, method, tuple(names))
                    found[key] = {'url': action, 'method': method, 'parameters': names, 'source': 'HTML form (not submitted)'}

            # Also inventory current page query parameters
            cp = urlparse(resp.url)
            cparams = sorted(set(k for k, _ in parse_qsl(cp.query, keep_blank_values=True)))
            if cparams:
                key = (resp.url, 'GET', tuple(cparams))
                found[key] = {'url': resp.url, 'method': 'GET', 'parameters': cparams, 'source': 'Crawled page query'}
        except requests.RequestException as exc:
            errors.append({'url': current, 'note': type(exc).__name__})

    return {'base_url': base_url, 'pages_visited': len(seen), 'targets': list(found.values()), 'errors': errors,
            'limits': {'max_pages': max_pages, 'max_depth': max_depth, 'same_origin_only': True, 'GET_only_crawl': True, 'forms_submitted': False}}



# Adaptive Behavior Analysis is an optional, standalone passive response-profile feature.
ADAPTIVE_PROFILES = {}
ADAPTIVE_LOCK = threading.Lock()

def _adaptive_normalize(body):
    body = re.sub(r"\s+", " ", body or "").strip()
    body = re.sub(r"\b\d{10,13}\b", "TIMESTAMP", body)
    body = re.sub(r"(?i)(csrf|nonce|token)[=:\'\"]+[^&\s\"]+", r"\1=TOKEN", body)
    return body[:50000]

def _adaptive_fetch(url):
    started = time.perf_counter()
    response = requests.get(url, timeout=12, allow_redirects=True, headers={"User-Agent":"ScanIQ-Adaptive-Analysis/1.0"})
    elapsed = (time.perf_counter() - started) * 1000
    body = _adaptive_normalize(response.text)
    return {"status_code": response.status_code, "content_length": len(response.content),
            "response_time_ms": round(elapsed, 2), "body_sample": body[:12000],
            "final_url": response.url}

def adaptive_score(profile, current):
    import difflib
    base = profile["baseline"]
    similarity = difflib.SequenceMatcher(None, base["body_sample"], current["body_sample"]).ratio()
    status_delta = current["status_code"] != base["status_code"]
    length_delta = abs(current["content_length"] - profile["median_length"]) / max(profile["median_length"], 1)
    time_ratio = current["response_time_ms"] / max(profile["median_time_ms"], 1.0)
    # Weighted, explainable heuristic score (0-100), not a vulnerability verdict.
    score = (35 * (1 - similarity) + 25 * int(status_delta) +
             20 * min(length_delta, 1.0) + 20 * min(max(time_ratio - 1.0, 0.0), 1.0))
    score = round(min(max(score, 0), 100), 1)
    signals = []
    if status_delta: signals.append(f"HTTP status changed {base['status_code']} → {current['status_code']}")
    if similarity < 0.90: signals.append(f"Body similarity low ({similarity:.1%})")
    if length_delta >= 0.20: signals.append(f"Content length changed {length_delta:.1%} from baseline median")
    if time_ratio >= 1.50: signals.append(f"Response time elevated ({time_ratio:.2f}× baseline median)")
    label = "High anomaly" if score >= 65 else "Moderate anomaly" if score >= 35 else "Low anomaly"
    return {"score": score, "label": label, "similarity": round(similarity, 4),
            "status_changed": status_delta, "content_length_delta_pct": round(length_delta*100, 1),
            "response_time_ratio": round(time_ratio, 2), "signals": signals,
            "note": "Anomaly score only; it does not confirm SQL injection or any vulnerability."}

@app.get("/")
def home():return render_template("index.html")
@app.post("/api/start")
def start():
    d=request.get_json(silent=True) or {};url=(d.get("url") or "").strip()
    if d.get("authorized") is not True:return jsonify(error="Confirm authorization before active testing."),400
    try:valid_url(url)
    except Exception as e:return jsonify(error=str(e)),400
    sid=uuid.uuid4().hex[:10]
    JOBS[sid]={"id":sid,"url":url,"status":"queued","stage":"Queued","message":"Starting","progress":0,
      "logs":[],"stop_event":threading.Event(),"qcrbv":None,"report":None,"proc":None}
    threading.Thread(target=worker,args=(sid,url,int(d.get("depth",2))),daemon=True).start()
    return jsonify(scan_id=sid)
@app.get("/api/status/<sid>")
def status(sid):
    if sid not in JOBS:return jsonify(error="Unknown scan"),404
    j=JOBS[sid].copy();j.pop("proc",None);j.pop("stop_event",None)
    return jsonify(j)
@app.post("/api/stop/<sid>")
def stop(sid):
    if sid not in JOBS:return jsonify(error="Unknown scan"),404
    j=JOBS[sid];j["stop_event"].set()
    p=j.get("proc")
    if p and p.poll() is None:
        try:p.terminate()
        except Exception:pass
    return jsonify(ok=True,message="Stop requested.")
@app.get("/api/report/<sid>")
def report(sid):
    p=RUNS/sid/"report.json"
    if not p.exists():return jsonify(error="Report not ready"),404
    return send_file(p,as_attachment=True,download_name=f"ScanIQ-{sid}-report.json")
@app.get("/api/log/<sid>")
def log(sid):
    p=RUNS/sid/"sqlmap_console.txt"
    if not p.exists():return jsonify(error="Console log not ready"),404
    return send_file(p,as_attachment=True,download_name=f"ScanIQ-{sid}-sqlmap-log.txt")
def run_cli(url, depth=2):
    valid_url(url)
    job={"status":"running","stage":"CLI","message":"","progress":0,"logs":[],"stop_event":threading.Event(),"qcrbv":None,"report":None,"proc":None}
    sid=uuid.uuid4().hex[:10];JOBS[sid]=job
    worker(sid,url,depth)
    print("\n".join(f"[{x['stage']}] {x['message']}" for x in job["logs"]))
    report=job.get("report",{})
    print(json.dumps(report,indent=2))
    print(f"Report saved: {RUNS/sid/'report.json'}")


@app.post("/api/discover")
def discover_api():
    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip()
    try:
        valid_url(url)
        result = smart_discover(url, max_pages=max(1, min(int(data.get("max_pages", 40)), 100)), max_depth=min(max(int(data.get("max_depth", 2)), 0), 3))
        return jsonify(result)
    except Exception as exc:
        return jsonify(error=str(exc)), 400


@app.post("/api/adaptive")
def adaptive_api():
    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip()
    action = (data.get("action") or "analyze").lower()
    try:
        valid_url(url)
        if action == "learn":
            samples = [_adaptive_fetch(url) for _ in range(3)]
            lengths = sorted(x["content_length"] for x in samples)
            times = sorted(x["response_time_ms"] for x in samples)
            median_length, median_time = lengths[1], times[1]
            # Choose the representative body/status sample closest to the observed medians,
            # rather than assuming the second request is the most typical response.
            representative = min(samples, key=lambda x:
                abs(x["content_length"] - median_length) / max(median_length, 1) +
                abs(x["response_time_ms"] - median_time) / max(median_time, 1.0))
            profile = {"baseline": representative, "median_length": median_length,
                       "median_time_ms": median_time, "samples": 3, "created": time.time()}
            with ADAPTIVE_LOCK: ADAPTIVE_PROFILES[url] = profile
            return jsonify(ok=True, action="learn", samples=3, baseline_status=profile["baseline"]["status_code"],
                           median_content_length=profile["median_length"], median_response_time_ms=profile["median_time_ms"],
                           message="Learned a 3-request normal response profile. No forms submitted or payloads sent.")
        with ADAPTIVE_LOCK: profile = ADAPTIVE_PROFILES.get(url)
        if not profile: return jsonify(error="No baseline learned for this exact URL. Click Learn Baseline first."), 400
        current = _adaptive_fetch(url)
        result = adaptive_score(profile, current)
        result.update(ok=True, action="analyze", current_status=current["status_code"],
                      current_content_length=current["content_length"], current_response_time_ms=current["response_time_ms"])
        return jsonify(result)
    except requests.RequestException as exc:
        return jsonify(error=f"HTTP request failed: {type(exc).__name__}: {exc}"), 502
    except Exception as exc:
        return jsonify(error=f"{type(exc).__name__}: {exc}"), 400


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
