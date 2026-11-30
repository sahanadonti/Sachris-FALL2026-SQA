# SQA Project Report: Sachris-FALL2026-SQA

**Course:** COMP 5710/6710 Software Quality Assurance, Fall 2026

**Team:** Sachris
- Sahana Donti (szd0137@auburn.edu)
- Chrystal (cyl0002@auburn.edu)

**Project under study:** SLI-KUBE (KubeSec), the Python security scanner for Kubernetes files that was provided for this assignment.


## 1. Summary of Activities

**1. Unpack the project**
We unpacked `slikube.zip` and placed the project files at the top level of this repo.

**2. Team spreadsheet**
We added both team members to the course spreadsheet.

**3. GitHub repo**
We created this public repo, `Sachris-FALL2026-SQA`.

**4. README**
`README.md` lists our team name and members.

**4.a Fuzzing**
`fuzz.py` automatically tests 10 methods with random and broken inputs. It runs in GitHub Actions and found **10 bugs**.
Evidence: `fuzz.py`, `logs/fuzz_report.csv`, `logs/fuzz.log`

**4.b Forensics**
We added logging to 10 methods using a shared logger, `myLogger.py`.
Evidence: `myLogger.py`, `logs/forensics_sample.log`, `logs/forensics_warnings_errors.log`

**4.c Continuous integration**
A GitHub Actions workflow runs the tests, the fuzzer, and the scanner every time we push code, and saves the results.
Evidence: `.github/workflows/sqa.yml` and the Actions tab

**5. Report**
This document, `SQA-REPO.md`.


## 2. Fuzzing

### How it works

Fuzzing means feeding a program lots of random or unexpected inputs to see if it crashes. Our `fuzz.py` uses these kinds of inputs:

- Random text, including special cases like empty strings, a null character, a 5,000-character string, and text that looks like passwords or tokens
- Numbers, decimals, `None`, true/false values, and raw bytes
- Nested dictionaries and lists, including keys that are not text (numbers, `None`, `True`). YAML allows these, so the tool should handle them.
- Very deeply nested data (2,000 levels)
- Broken YAML files, such as unclosed brackets, duplicate keys, tab indentation, and random binary data

Each method is tested with 300 inputs. We use a fixed random seed (2026), so every run produces the same results and any bug can be reproduced. If a method throws an error it does not handle, we count it as a bug. Results are saved to `fuzz_report.csv` and `fuzz.log`.

### The 10 methods we fuzzed

Number of crashing inputs out of 300:

1. `parser.keyMiner`: 8
2. `parser.getKeyRecursively`: 0
3. `parser.getValuesRecursively`: 11
4. `parser.checkIfValidHelm`: 66
5. `parser.getSingleDict4MultiDocs`: 94
6. `parser.find_json_path_keys`: 120
7. `parser.loadMultiYAML`: 31
8. `scanner.checkIfValidSecret`: 0
9. `scanner.scanForSecrets`: 0
10. `graphtaint.constructHelmString`: 240

`fuzz.py` also checks that `main.py`, the tool's starting point, can be loaded at all.

### Bugs we found

**Bug 1: The tool could not start** (fixed)
- Where: `main.py`
- Error: `NameError: name 'typer' is not defined`
- Cause: The code used `Path` and `typer` but never imported them.
- Impact: High. Nobody could run the tool.

**Bug 2: Valid YAML crashes the scanner**
- Where: `parser.loadMultiYAML` (inside `find_json_path_keys`)
- Error: `TypeError: expected string or bytes-like object`
- Cause: YAML allows a list as a key (`? [a, b] : value`), but the code assumes every key is text.
- Impact: High. A valid file crashes the tool.

**Bug 3: Number or empty keys crash the parser**
- Where: `parser.find_json_path_keys`
- Error: `TypeError: expected string ... got 'float'`
- Cause: The code only handles whole-number keys. Keys like `1.5:` or `null:` still crash it.
- Impact: High. These are valid YAML.

**Bug 4: An empty document crashes the parser**
- Where: `parser.getSingleDict4MultiDocs`
- Error: `IndexError: list index out of range`
- Cause: The code grabs the first item of a list without checking that the list has anything in it.
- Impact: Medium. A YAML document containing only `[]` triggers it.

**Bug 5: Repeated non-text keys crash the parser**
- Where: `parser.getSingleDict4MultiDocs`
- Error: `TypeError: unsupported operand type(s) for +`
- Cause: When the same key appears in two documents, the code adds text to the key, assuming it is text.
- Impact: Medium. A file with a `null:` key in two documents triggers it.

**Bug 6: No input checking**
- Where: `parser.checkIfValidHelm`
- Error: `TypeError: argument of type 'float' is not iterable`
- Cause: The method does not check that it received a file path.
- Impact: Low. Only happens if other code passes the wrong type.

**Bug 7: Wrong-sized input crashes the method**
- Where: `graphtaint.constructHelmString`
- Error: `ValueError: not enough values to unpack`
- Cause: The method assumes it always gets exactly 3 values.
- Impact: Low. Only happens if other code passes the wrong input.

**Bug 8: Non-text keys crash the method**
- Where: `graphtaint.constructHelmString`
- Error: `TypeError: can only concatenate str (not "bytes") to str`
- Cause: The method joins keys together as text without checking their type.
- Impact: Medium. Number keys in YAML can reach this code.

**Bugs 9 and 10: Deeply nested files crash the tool**
- Where: `parser.keyMiner` and `parser.getValuesRecursively`
- Error: `RecursionError: maximum recursion depth exceeded`
- Cause: These methods call themselves once per level of nesting with no limit.
- Impact: Low in normal use, but someone could create a file on purpose to crash the scanner.

### What we fixed

We fixed Bug 1 by adding the missing imports to `main.py`. Without this fix, the tool could not run in CI at all. We left Bugs 2 to 10 in place and reported them, as the assignment asks.

The file `logs/fuzz_report_original_main.csv` shows the results from the original code, including Bug 1. The file `logs/fuzz_report.csv` shows the results after the fix.


## 3. Forensics

### How it works

Forensics means recording what a program does so you can figure out later what happened. We created `myLogger.py`, which writes records to a file called `forensics.log`. Each record includes:

- the date and time
- the severity (INFO, WARNING, or ERROR)
- the file, method, and line number
- a short message about what happened

**Important rule: we never log secret values.** This tool finds passwords and tokens in files. If we logged them, the log file would become a new place where secrets could leak. So we only log the name of the setting and how many secrets were found.

### The 10 methods we added logging to

1. `parser.loadMultiYAML`: which file was opened, how many documents it had, and any errors. Before, it only printed "skipping".
2. `parser.checkIfValidK8SYaml`: whether each file was recognized as a Kubernetes file
3. `parser.checkParseError`: whether each file could be read, and the error if not
4. `parser.readYAMLAsStr`: which file was read and how long it was
5. `parser.show_line_for_paths`: each lookup sent to the outside `yq` tool, and the line numbers it returned
6. `scanner.getYAMLFiles`: which folder was scanned and how many YAML files were found
7. `scanner.runScanner`: when each scan started and finished, which files were skipped, and the total number of findings
8. `scanner.scanSingleManifest`: the start and end of each file's scan, with counts of what was found
9. `scanner.scanForSecrets`: each possible hard-coded secret (setting name and count only)
10. `graphtaint.mineSecretGraph`: how secrets connect to the Helm template files they affect

### How forensics helped us find a real bug

The first time we ran the scanner on the test files, it crashed with a confusing error (`KeyError: '2'`). The last line of the forensics log showed exactly where it happened:

```
INFO | parser.show_line_for_paths:341 | Line lookup requested: file=TEST_ARTIFACTS/artifact.nfs.server.yaml key=2
```

This told us the problem was in `show_line_for_paths`, on the file `artifact.nfs.server.yaml`. The method tried to use a key before checking that the key existed. We fixed it to check first, and to log an ERROR record instead of crashing.

After the fix, the full scan finished successfully:

```
=== Scanner run started: directory=TEST_ARTIFACTS candidate_files=76 ===
=== Scanner run finished: analyzed=56 sarif_results=153 ===
```

A full run produces about 7,600 log records, including 31 warnings and 10 errors. Samples are saved in the `logs` folder.


## 4. Continuous Integration (GitHub Actions)

Continuous integration (CI) means our checks run automatically every time code is pushed. Our workflow file is `.github/workflows/sqa.yml`. It runs on every push and pull request, and it can also be started by hand.

Each run does these steps:

1. Downloads the code and sets up Python 3.11
2. Installs the required packages and the `yq` tool
3. Runs the unit tests in `TEST_PARSING.py` (23 tests)
4. Runs the fuzzer (`fuzz.py`)
5. Runs the scanner on the test files, which creates `forensics.log`
6. Prints a summary of the forensics log
7. Saves all the results as a downloadable file called `sqa-results`

We replaced the project's old workflow. It used outdated versions of GitHub's tools, only ran on branches that do not exist in our repo, and only ran one test file.

We did not include `TEST_SCANNING.py` and `TEST_GRAPH.py` in CI. These tests look for files at locations on the original author's computer, so most of them fail on any other computer.


## 5. Screenshots

**GitHub Actions runs.** Our first run failed and our second run passed after we fixed the problem (see Lesson 8).

![GitHub Actions runs](screenshots/sqa1.png)

**Fuzzer output in CI.** All 10 methods were tested with 300 inputs each, and the bugs were listed.

![Fuzzer output](screenshots/sqa2.png)

**Forensics summary in CI.** 7,606 log records, 31 warnings, and 10 errors, plus the start and end of the scan.

![Forensics summary](screenshots/sqa3.png)

**Saved results.** The `sqa-results` file contains the fuzz report, the logs, and the scanner results.

![sqa-results artifact](screenshots/sqa4.png)


## 6. Lessons Learned

**1. Fuzzing finds problems that normal tests miss.**
The existing tests only used well-formed Kubernetes files. Fuzzing showed that unusual but valid YAML crashes the tool. For a security scanner, a crash means a file never gets checked.

**2. One wrong assumption caused most of the bugs.**
Seven of the ten bugs came from the code assuming every key is text. One shared input check could fix most of them.

**3. Mixing data types is a cheap way to find bugs.**
Sending numbers, bytes, or `None` where the code expected text found more bugs than random text alone.

**4. Forensic logs pay off right away.**
The crash error was hard to understand on its own, but one line of our log pointed to the exact file and key. Before our changes, the tool just printed "skipping" with no details.

**5. Logging must not create new security leaks.**
In a tool that finds secrets, it is tempting to log the secrets. We only logged setting names and counts.

**6. CI makes quality checks automatic.**
Our checks now run on every push, so they are never forgotten. Setting up CI also showed that the project's old CI was not working and that two of its three test files only work on the original author's computer.

**7. Repeatable results matter.**
Because we use a fixed random seed, any bug found in CI can be reproduced on our own computers with `python fuzz.py 300 2026`.

**8. CI catches problems that only appear in some setups.**
Our first CI run failed. The fuzzer's deeply nested test input crashed our own reporting code on Python 3.11, which CI uses, but not on the newer Python version we tested with. We fixed it and the next run passed. Without CI, we would not have noticed.

**9. Test data can trigger security tools.**
GitHub blocked our first push because two of the project's sample files contained something that looked like a real API key. We deleted that line instead of overriding GitHub's protection. It makes sense that a secret scanner's test files would contain things that look like secrets.



## 7. Team Contributions

**Sahana Donti**
- Set up the GitHub repo and invited the team
- Uploaded the project and resolved GitHub's push protection block

**Chrystal**
- Fixed the failing CI run and confirmed the workflow passes
- Took the CI, fuzzing, and forensics screenshots
