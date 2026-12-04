# VoiceSentinel — Yubi PS4
Counterfactual digital twins and runtime safety verification for simulated financial voice agents. Final Phase 18 packaging of the Phase 17 implementation.

## One-command evaluation
Windows CMD: `run.bat`. Linux: `make run`. Portable: `python -m src.evaluate`.
Reference CPython 3.13.5; no third-party Python packages. Runs 81 tests, three 1,000-session in-memory trials, 128 persistent sessions and 16 authenticated HTTP sessions. Fails on unsuccessful test/benchmark subprocesses. Writes JSON reports. Phase 18 native execution: 11.474 seconds. No speech model or network download required for sample evaluation.

## Architecture
Text or optional ASR -> regex and calibrated TF-IDF Naive Bayes -> EWMA/CUSUM, entropy/JSD and exact log-odds explanation -> advisory escalation. Separate authenticated controls -> RBAC and ownership checks -> SQLite atomic transaction gate -> persistent ledger and HMAC evidence. Counterfactual mutation and bounded checking of original in-memory gate complement persistent race/recovery tests and historical replay. No real money moves; speech cannot grant authorization.

## Local dashboard
Provision accounts interactively (password at least 12 characters):
```
python -m src.live --add-user alice --role customer --account DEMO-A
python -m src.live --add-user agent1 --role agent --account DEMO-A
python -m src.live --add-user auditor1 --role auditor --account DEMO-A
python -m src.live
```
Open http://127.0.0.1:8765/ and /analytics manually. Login required for protected endpoints. Use synthetic data only. Banking identity and operations remain simulated. Do not expose this HTTP-only lab to external networks. Use a fresh database; keep existing databases and audit keys backed up together and outside Git. See PHASE13.md and PHASE16.md.

## Optional offline speech
Use whisper.cpp v1.7.6 CPU binary and tiny.en model; see PHASE15.md. Set VS_WHISPER_EXE and VS_WHISPER_MODEL to actual absolute paths, then `python -m src.speech samples/demo.wav`. Actual inference and immutable model/binary checksums not verified here. Browser microphone may use an external service. Neither is required for the sample run.

## Benchmarks
```
python -m src.hardened --calls 1000 --workers 4 --output phase17_hardened.json
python -m src.hardened --calls 100000 --workers 4 --seed 42 --output phase17_hardened_100k.json
python -m src.hardened --http --calls 128 --workers 4 --output phase17_http.json
python -m src.concurrency --attempts 1000 --workers 8 --output phase14_concurrency.json
python -m src.twin --calls 1000
python -m src.verify --depth 10
python -m src.ml --output ml_benchmark.json
python -m src.drift --calls 1000
```
Full workloads separate from sample timing; use disposable benchmark databases. Reports bundled are development-environment results. Historical in-memory 100k report predates hardening. No completed hardened 100k run is claimed. HTTP benchmark limited to 256 sessions. Speech excluded. See PHASE17.md and SUBMISSION.md.

## Audit
Stop server, run `python -m src.audit_verify --db data/voicesentinel.sqlite3`. Keep `.audit-key` confidential; externally retain authenticated checkpoints for rollback detection. See PHASE16.md. Do not publish databases, tokens, passwords or keys.

## Container verification (pending)
Dockerfile uses Python 3.13.5-slim version tag; immutable digest and actual Docker build have not been verified. On a Docker-enabled machine run:
```
docker pull python:3.13.5-slim
docker image inspect python:3.13.5-slim --format "{{index .RepoDigests 0}}"
```
Replace the FROM value with the returned digest-qualified reference, then `docker build -t voicesentinel . && docker run --rm voicesentinel`. Time the full build/run against the 180-second requirement. Core dependencies: none. Optional speech assets excluded from container/sample run.

## Limits and submission
See SUBMISSION.md, DEFENSE.md and SUBMIT_CHECKLIST.md. Fill candidate identity and repo URL, verify local runs, pin and test Docker before freeze. A commit cannot contain its own hash; confirm external SHA convention with coordinator, then submit exact `git rev-parse HEAD` before cutoff. No production certification; finite bounded verification, synthetic English data, loopback-only API, single-node SQLite and no pre-emission speech enforcement.
