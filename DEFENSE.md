# Technical defense preparation
1. Why not LLM-only? Semantic predictions are uncertain; a separate deterministic gate enforces structured authorization.
2. Why twins? Mutate legitimate histories and compare against an independent model; report both unsafe escapes and legitimate acceptance.
3. Why integer amounts? Exact consent matching without binary floating-point ambiguity.
4. What is atomic? In-process validation and ledger append under session locks; not distributed guarantees.
5. Why bounded verification? Finite alphabet/depth is tractable, but not a universal proof; deliberate faulty implementation tests checker sensitivity.
6. Why Naive Bayes? CPU-friendly, reproducible, exact log-odds attribution; limited language coverage and calibration.
7. Why EWMA/CUSUM? Smoothed risk and persistent change detection; thresholds require external calibration.
8. Is SHA-256 tamper-proof? No; rewriting a chain and its anchor is possible without external authenticated checkpoints.
9. What is throughput measured on? Synthetic in-process sessions, not audio or HTTP; distinguish service timing from queue latency.
10. What changes at 10x? Profile CPU, memory, contention and tail latency; shard and use durable idempotency, bounded queues and streaming histograms.
11. Can agent speech be blocked? Not yet: transcript escalation is advisory; production would require pre-emission output interception.
12. Demonstrate live: valid and invalid transfers, duplicate race, mutation checker, transcript attribution, analytics refresh and exported evidence.
