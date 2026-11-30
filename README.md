# Sachris-FALL2026-SQA

Software Quality Assurance (COMP 5710/6710) team project, Fall 2026, Auburn University.

## Team

**Team name:** Sachris

| Name | Email |
|---|---|
| Sahana Donti | szd0137@auburn.edu |
| Chrystal | cyl0002@auburn.edu |

## What's in this repo

This repo is the SLI-KUBE / KubeSec tool, which scans Kubernetes manifests for security misconfigurations. We added these software quality assurance activities to it:

| Activity | Where |
|---|---|
| Fuzzing of 10 methods | [`fuzz.py`](fuzz.py) → results in `fuzz_report.csv` / [`logs/`](logs/) |
| Forensics (logging) in 10 methods | [`myLogger.py`](myLogger.py) plus changes in `parser.py`, `scanner.py`, `graphtaint.py` |
| Continuous integration | [`.github/workflows/sqa.yml`](.github/workflows/sqa.yml) |
| Report | [`SQA-REPO.md`](SQA-REPO.md) |

The original project README is kept in [`KUBESEC_ORIGINAL_README.md`](KUBESEC_ORIGINAL_README.md).

## Running locally

```bash
pip install -r requirements-ci.txt
python fuzz.py                 # fuzz 10 methods, writes fuzz_report.csv and fuzz.log
python main.py TEST_ARTIFACTS  # run the scanner, writes forensics.log (needs mikefarah yq on PATH)
python TEST_PARSING.py         # unit tests
```
