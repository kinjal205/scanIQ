# ScanIQ Hybrid QCR-BV — SQL Injection Detection Research Scanner

**Main engine:** SQLmap (when installed).  
**Research contribution:** QCR-BV (Query Context Reconstruction & Behavioral Verification), an independent baseline/quote/paired true-false response differential triage step.

This is a research prototype, not a production security product. It does not guarantee complete coverage or 100% accuracy. Scan only systems you own or have explicit written authorization to test.

## Windows setup
1. Install Python 3.10+ and tick **Add Python to PATH**.
2. Extract this ZIP to a folder such as `C:\ScanIQ`.
3. Open CMD in that folder and run:
   `py -m pip install -r requirements.txt`
4. Install SQLmap from its official GitHub repository (download/clone the SQLmap project) and place `sqlmap.py` in `ScanIQ\sqlmap\sqlmap.py`.
   Alternative: set `SQLMAP_PATH` to the full path of `sqlmap.py`.
5. Start the web UI: `py app.py`
6. Open `http://127.0.0.1:5000` in your browser.
7. Enter an authorized target URL, confirm authorization, choose crawl depth, and start. Scan status/logs update in the UI; download JSON report and SQLmap console log when ready.

## Localhost demo target (recommended first test)
This ZIP includes `local_test_app.py`, a tiny intentionally vulnerable SQLite practice app and a parameterized secure comparison endpoint. It is strictly for local training.
1. Open a second CMD in the project folder.
2. Run `py local_test_app.py`. It listens only on `127.0.0.1:5001`.
3. Vulnerable demo URL: `http://127.0.0.1:5001/product?id=1`
4. Secure comparison URL: `http://127.0.0.1:5001/secure-product?id=1`
5. In ScanIQ UI, scan the vulnerable demo URL first. Set crawl depth 0 or 1. Then scan the secure comparison URL.
6. SQLmap must be installed/configured for the SQLmap main-engine result. Without SQLmap, the QCR-BV preflight may still show behavior signals, but the report will say setup_error rather than pretending the SQLmap scan ran.

## CLI
`py cli.py "http://127.0.0.1:5001/product?id=1" --depth 0`

## Methodology and result interpretation
- **SQLmap baseline/main method:** automated SQLi detection using bounded techniques `BEUSTQ`, level 2, risk 1, crawl depth 0–3, one thread, timeout 12 seconds, one retry.
- **QCR-BV contribution:** captures normal baseline, reconstructs query context, sends quote and paired true/false probes, compares response status/content length, repeats differential checks, and records evidence as triage signals.
- SQLmap findings are shown with endpoint, reported evidence line, detection source and manual-validation confidence. SQLmap may report technique/parameter more precisely in its console log; download that log to inspect exact evidence.
- Results: `potential_sqli_detected`, `no_sqli_detected_in_tested_scope`, `scan_completed_no_confirmed_finding`, `blocked`, `possible_waf_or_security_block`, `rate_limited`, `connection_or_timeout_error`, `server_error`, `scanner_or_sqlmap_error`, `setup_error`, or `stopped`.
- A negative result means **no SQLi detected in the tested scope**, not that the website is secure.
- 401/403/429, WAF/challenge signals, timeouts and 5xx are reported; no WAF evasion, authentication bypass, database dumping, OS shell, file write, or tamper scripts.
- QCR-BV is a proposed method; demonstrate contribution experimentally by comparing SQLmap alone vs SQLmap + QCR-BV on known vulnerable/secure local test cases and reporting Precision, Recall, F1, False Positive Rate and time.

## Troubleshooting
- `SQLmap not found`: install SQLmap and place `sqlmap.py` in the `sqlmap` folder or set `SQLMAP_PATH`.
- Python package issue: `py -m pip install -r requirements.txt`
- UI not loading: confirm CMD shows Flask listening at `127.0.0.1:5000`.
- Demo target not loading: run `py local_test_app.py` in a separate CMD; verify `127.0.0.1:5001`.
- If the target returns block/rate-limit signals, stop and ask its owner for a permitted test window; do not try to evade the block.


## Dataset-based 95% accuracy research target (not a guaranteed result)
This ZIP adds an offline payload-classification evaluation workflow. It does **not** turn payload classification accuracy into live vulnerability scanner accuracy.

### Data sources to download and cite
- Superviz25-SQL (SQLmap-generated attack samples plus benign SQL queries; train/test split and metadata): https://zenodo.org/records/17086037
- HttpParamsDataset (benign HTTP parameter values and SQLi/XSS/CMDi/path traversal samples; SQLmap used to generate SQLi samples): https://github.com/Morzeux/HttpParamsDataset
- Harvard Dataverse SQL Injection Attack Detection dataset (simulated attacks with Burp/SQLmap and real-world query logs): https://dataverse.harvard.edu/dataset.xhtml?persistentId=doi:10.7910/DVN/ABXAUK
- Normal & Malicious SQLi (64k+ HTTP/query records): https://data.mendeley.com/datasets/sx84kj3xfz/1
Review each dataset's license, column labels, distribution and data provenance before use in thesis. Large files may require substantial disk space.

### Run offline dataset evaluation
1. Put downloaded CSV files in `data/` (keep original files unchanged).
2. Install dependencies: `py -m pip install -r requirements.txt`
3. Quick smoke test: `py tools/train_eval.py data/seed_smoke_test.csv`
4. For real dataset: `py tools/train_eval.py data/your_dataset.csv --text-col payload_column --label-col label_column`
5. Combine multiple compatible CSVs: `py tools/train_eval.py data/your_dataset.csv data/another.csv --text-col payload --label-col label`
6. Check `dataset_evaluation.json` for Accuracy, Precision, Recall, F1 and confusion matrix.

### SQLmap role / methodology
SQLmap remains the scanner's live endpoint detection engine and is also a provenance source for attack samples in some public datasets. SQLmap itself is a tool, not a standalone labelled CSV dataset. The offline ML classifier is an additional payload-level experiment; QCR-BV remains the scanner's response-differential verification contribution.

**Do not claim 95% accuracy until an independent, held-out evaluation achieves it.** For a credible claim, split by application/source (not random near-duplicate payloads only), evaluate false positives on benign traffic, and separately test live vulnerable/secure local apps. Dataset accuracy, payload classifier accuracy and endpoint scanner accuracy are different metrics.


## Target-95%: training and honest evaluation (new `ml/` folder)

This package adds a reproducible offline ML payload-text classifier workflow:
1. Obtain a labelled CSV dataset and review its license/provenance.
2. Ensure it has a payload/text column and a label/class column (labels: 0=benign, 1=SQLi-like).
3. Install dependencies: `pip install -r requirements.txt` (the package requirements include scikit-learn, pandas; install `joblib` if not already included).
4. Train and evaluate: `python ml/train_sqli_model.py --csv path\to\dataset.csv`
5. It saves `models/sqli_payload_model.joblib` and `models/sqli_payload_model_evaluation.json`.
6. Test a sample: `python ml/predict_payload.py --text "1' OR '1'='1"`

Important research validity notes:
- This ML component is an **offline payload-text classifier**. It is not integrated into the live SQLmap/QCR-BV endpoint scanner and does not by itself determine whether a URL is vulnerable.
- A 95% score is a target, not guaranteed. Use a held-out test set, avoid duplicate/leaked payloads between train and test, and report precision, recall, F1, false-positive rate and confusion matrix.
- To evaluate the full scanner, run it against a labelled set of intentionally vulnerable and secure **authorized test applications**, then compare SQLmap-only vs SQLmap+QCR-BV. Payload classification accuracy cannot be reported as scanner accuracy.
- No external dataset was downloaded or model trained in this build. The evaluation script will calculate metrics only after you supply a labelled dataset.


## Smart Parameter Discovery (added)
Use the web UI button to crawl up to a configurable page count and depth on the same origin. It inventories existing GET query parameters and HTML GET/POST form field names. Discovery does not submit forms or run SQL injection payloads. Review discovered targets and only run active scans on systems you own or are authorized to test.
