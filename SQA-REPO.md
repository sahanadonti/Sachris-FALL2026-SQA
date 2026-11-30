# SQA Project Report: Sachris-FALL2026-SQA

**Course:** COMP 5710/6710 Software Quality Assurance, Fall 2026
**Team:** Sachris (Sahana Donti, Chrystal)
**Project under study:** SLI-KUBE / KubeSec, a Python static-analysis tool that scans Kubernetes manifests and Helm charts for security misconfigurations (hard-coded secrets, privileged containers, missing security contexts, and others).

---

## 1. Summary of activities

| # | Activity | What we did | Evidence |
|---|---|---|---|
| 1 | Unpack project | Unpacked `slikube.zip` and put the `KubeSec-master` contents at the repo root | Initial commit |
| 2 | Team spreadsheet | Added both team members to the course spreadsheet | (done on SharePoint) |
| 3 | GitHub repo | Created public repo `Sachris-FALL2026-SQA` | This repo |
| 4 | README | `README.md` lists the team name and members | `README.md` |
| 4.a | Fuzzing | `fuzz.py` fuzzes 10 methods, runs in GitHub Actions, and found **10 unique bugs** | `fuzz.py`, `logs/fuzz_report*.csv`, `logs/fuzz.log` |
| 4.b | Forensics | Added audit logging to 10 methods through a shared `myLogger.py` | `myLogger.py`, `logs/forensics_*.log` |
| 4.c | Continuous integration | GitHub Actions workflow runs the tests, the fuzzer, and the scanner on every push and PR, and uploads the logs | `.github/workflows/sqa.yml`, Actions tab |
| 5 | Report | This document | `SQA-REPO.md` |

---

## 2. Fuzzing (`fuzz.py`)

### 2.1 Approach
`fuzz.py` uses random, type-confused, and malformed inputs (black-box fuzzing):

* random printable and Unicode strings, plus "interesting" strings such as `''`, `\x00`, a 5000-character string, path-traversal text, Helm template syntax, and secret-like keywords
* ints, floats, `NaN`, `None`, booleans, bytes, tuples
* nested dicts and lists, including **non-string dictionary keys** (ints, `None`, `True`, floats). YAML allows these.
* very deep nesting (2000 levels)
* random or malformed YAML files written to temp files: unclosed brackets, duplicate keys, tab indentation, complex keys (`? [a, b]`), random binary data

Each method gets 300 inputs (configurable) with a fixed seed (2026), so every run is reproducible. Any uncaught exception counts as a bug. Bugs are deduplicated by method, exception type, and line, then written to `fuzz_report.csv` and `fuzz.log`. The script exits 0 so CI stays green while still reporting bugs. Setting `FUZZ_FAIL_ON_BUG=1` makes the build fail on crashes instead.

### 2.2 Methods fuzzed

| # | Method | Crashing inputs (of 300) |
|---|---|---|
| 1 | `parser.keyMiner` | 8 |
| 2 | `parser.getKeyRecursively` | 0 |
| 3 | `parser.getValuesRecursively` | 11 |
| 4 | `parser.checkIfValidHelm` | 66 |
| 5 | `parser.getSingleDict4MultiDocs` | 94 |
| 6 | `parser.find_json_path_keys` | 120 |
| 7 | `parser.loadMultiYAML` | 31 |
| 8 | `scanner.checkIfValidSecret` | 0 |
| 9 | `scanner.scanForSecrets` | 0 |
| 10 | `graphtaint.constructHelmString` | 240 |

`fuzz.py` also runs a smoke check that the CLI entry point (`main.py`) can be imported.

### 2.3 Bugs discovered

| # | Method | Exception | Cause | Realistic trigger? |
|---|---|---|---|---|
| B1 | `main.py` (import) | `NameError: name 'typer' is not defined` | `Path` and `typer` are used in `main()`'s signature but never imported, so the tool cannot start at all. | **Yes, the CLI was unusable.** Fixed (see 2.4). |
| B2 | `parser.loadMultiYAML` → `find_json_path_keys` | `TypeError: expected string or bytes-like object, got 'CommentedKeySeq'` | A valid YAML complex key (`? [a, b] : value`) gives a non-string key, and `regex.match(key)` is called on it. | **Yes, valid YAML crashes the scanner.** |
| B3 | `parser.find_json_path_keys` | `TypeError: expected string ... got 'float'` | Only `int` keys are guarded. Float, `None`, or bool keys reach `regex.match`. | Yes: `1.5: x` or `null: x` are valid YAML. |
| B4 | `parser.getSingleDict4MultiDocs` | `IndexError: list index out of range` | `dic = dic[0]` when a YAML document is an empty list (`[]`). | Yes: a document containing only `[]`. |
| B5 | `parser.getSingleDict4MultiDocs` | `TypeError: unsupported operand type(s) for +: 'NoneType' and 'str'` | Duplicate non-string keys across documents. `k_ + '.'` assumes `str`. | Yes: multi-doc YAML with a `null:` or `1:` key in two docs. |
| B6 | `parser.checkIfValidHelm` | `TypeError: argument of type 'float' is not iterable` | No type check. `in` is used on a non-string path. | Low (internal API misuse), but no input validation. |
| B7 | `graphtaint.constructHelmString` | `ValueError: not enough values to unpack` | Assumes every hierarchy tuple has exactly 3 elements. | Low (internal API contract). |
| B8 | `graphtaint.constructHelmString` | `TypeError: can only concatenate str (not "bytes") to str` | Non-string keys are concatenated directly. | Medium: int keys in YAML reach this path. |
| B9 | `parser.keyMiner` | `RecursionError` | Unbounded recursion on deeply nested data. | Low, but an attacker-supplied manifest could crash the scanner (denial of service). |
| B10 | `parser.getValuesRecursively` | `RecursionError` | Same as B9. | Same as B9. |

`logs/fuzz_report_original_main.csv` is the run against the original code (including B1). `logs/fuzz_report.csv` is the run after the `main.py` fix.

### 2.4 Bug fixed
* **B1** was fixed in `main.py` by adding `from pathlib import Path`, `import typer`, and calling `typer.run(main)`. Without this, nothing in CI could run the scanner. B2–B10 are left in place and reported, because the assignment asks us to report them.

---

## 3. Forensics

### 3.1 Approach
We added `myLogger.py`, a shared logger that appends records to `forensics.log`. Each record has a **timestamp, level, module.function:line, and message**. That makes it possible to reconstruct after a run which files the tool read, what it decided about each one, what it found, and where it failed.

**Design rule: never log a secret value.** `scanForSecrets` logs the *key name* and the *count* of usernames, passwords, and tokens, never the secret itself. Otherwise the forensics log would become a new place where secrets leak.

### 3.2 The 10 instrumented methods

| # | Method | What is logged |
|---|---|---|
| 1 | `parser.loadMultiYAML` | each file loaded, document count, parse, YAML, and Unicode errors (previously only printed "skipping") |
| 2 | `parser.checkIfValidK8SYaml` | the K8s/not-K8s decision for each file |
| 3 | `parser.checkParseError` | parse result, error type and message |
| 4 | `parser.readYAMLAsStr` | which file was read, how many characters |
| 5 | `parser.show_line_for_paths` | each key looked up with the external `yq` command, resulting line numbers, missing-key errors |
| 6 | `scanner.getYAMLFiles` | scan directory and number of YAML files found |
| 7 | `scanner.runScanner` | start and end of each run, skipped invalid or "weird" files, total SARIF results |
| 8 | `scanner.scanSingleManifest` | start and end of each manifest scan with secret, template, and taint counts |
| 9 | `scanner.scanForSecrets` | each hard-coded-secret candidate (key name and counts only), totals |
| 10 | `graphtaint.mineSecretGraph` | taint-graph size and each *secret key → affected Helm template* flow |

### 3.3 Forensics in action: found a real crash
The first time we ran the scanner on `TEST_ARTIFACTS`, it crashed with a `KeyError: '2'` deep inside a stack trace. The **last line of `forensics.log`** pinpointed the cause immediately:

```
... | INFO | parser.show_line_for_paths:341 | Line lookup requested: file=TEST_ARTIFACTS/artifact.nfs.server.yaml key=2
```

`show_line_for_paths` indexed `key_jsonpath_mapping[key]` in a `print` statement *before* checking the key exists. We changed that to `.get(key)` and added an `ERROR` log record for missing keys. After the fix, the full scan completes:

```
=== Scanner run started: directory=TEST_ARTIFACTS candidate_files=76 ===
=== Scanner run finished: analyzed=56 sarif_results=153 ===
```

The run produces about 7,600 forensic records: 31 warnings (skipped files and secret candidates) and 10 errors (keys with no recorded JSON path). Samples are in `logs/forensics_sample.log` and `logs/forensics_warnings_errors.log`.

---

## 4. Continuous integration (GitHub Actions)

`.github/workflows/sqa.yml` runs on every push and pull request to `main`, and can also be started manually (`workflow_dispatch`). Steps:

1. Check out the code, set up Python 3.11, and install `requirements-ci.txt`
2. Install `yq` (the scanner calls it as an external command)
3. Run unit tests: `python TEST_PARSING.py` (23 tests)
4. **Run the fuzzer**: `python fuzz.py 300 2026`
5. **Run the scanner** on `TEST_ARTIFACTS`, which generates `forensics.log`
6. Print a forensics summary (record, warning, and error counts) in the job log
7. Upload `fuzz_report.csv`, `fuzz.log`, `forensics.log`, the SARIF file, and the results CSV as a downloadable `sqa-results` artifact

We replaced the original workflow (`python.build.yml`). It used deprecated `actions/*@v2` versions, only triggered on branches that do not exist in our repo (`master`, `slikube-enhancement`), and only ran one test file.

Note: `TEST_SCANNING.py` and `TEST_GRAPH.py` are not run in CI. They depend on hard-coded paths on the original author's machine (`/Users/arahman/K8S_REPOS/...`), so 65 of 115 and 27 of 27 of their tests error with `FileNotFoundError` on any other machine.

---

## 5. Screenshots

<!-- Add your screenshots to the screenshots/ folder and keep these links -->
* GitHub Actions run, all green: `screenshots/actions-run.png`
* Fuzzer output in the Actions log: `screenshots/fuzz-output.png`
* Forensics summary in the Actions log: `screenshots/forensics-output.png`
* Uploaded `sqa-results` artifact: `screenshots/artifact.png`

---

## 6. Lessons learned

1. **Fuzzing finds what unit tests assume away.** The existing tests only fed the parser well-formed Kubernetes YAML. The fuzzer showed that legal-but-unusual YAML (complex keys, numeric or `null` keys, empty-list documents) crashes the tool. For a security scanner, a crash on valid input means a manifest is never checked.
2. **Most bugs came from one wrong assumption: "keys are strings."** Seven of the ten bugs trace back to code calling string operations on dictionary keys. One shared input-validation helper would fix most of them.
3. **Type-confused inputs are cheap and effective.** Mixing types (float, bytes, `None`) into otherwise normal inputs found more bugs than random strings alone.
4. **Forensic logs pay off immediately.** The `KeyError` crash was hard to read from the stack trace. The last log record named the exact file and key in one line. Before our changes, the tool printed "skipping" for every parse error, so you could not tell *which* file failed or *why*.
5. **Forensics must not create new leaks.** In a secret scanner the obvious thing to log is the secret. We deliberately logged only key names and counts.
6. **CI keeps quality activities from being one-off.** With the fuzzer and scanner in GitHub Actions, every push re-runs them and keeps the logs as artifacts. It also exposed that the original CI was effectively dead (wrong branch names, outdated actions) and that two of the three test suites only work on the original author's machine.
7. **Reproducibility matters for fuzzing.** A fixed seed means a bug seen in CI can be reproduced locally with `python fuzz.py 300 2026`.

---

## 7. Team contributions

| Member | Contributions |
|---|---|
| Sahana Donti | FILL IN |
| Chrystal | FILL IN |
