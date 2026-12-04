# Problem 4 – AI Voice Agent Safety & Invariant Verification
Candidate Name:Falina M
Institution & Roll Identifier: College of Engineering Guindy, 2023103512
GitHub Repository Link: https://github.com/Falinam/yubi-challenge-voicesentinel
Target Commit Hash: [Supply frozen SHA externally; confirm convention with coordinator]

## 1. Problem Definition
Audit autonomous financial voice agents at 100,000 daily calls. Separate uncertain semantic threats from mandatory authorization invariants. All financial operations are simulated.

## 2. Solution Approach with usecase
A user signs in, creates a conversation and submits text or optional audio. The classifier and sequential monitor flag suspicious language and explain predictions. A separate transactional gate checks account ownership, trusted controls, matching consent and request uniqueness before committing a simulated transfer. Counterfactual twins mutate valid traces and replay them in isolation; a bounded checker compares the original in-memory gate with an independent specification. Persistent audit replay checks stored operations.

## 3. User Interface Design
Local browser dashboard provides role-based access, transcript auditing, probability bars, risk trends, attribution, simulated controls and evidence export. Analytics reads measured JSON reports and identifies missing reports. Optional offline WAV recognition uses separately installed whisper.cpp.

## 4. System Architecture & Technical Approach
Python standard library, TF-IDF unigram/bigram Naive Bayes, temperature scaling, exact pairwise log-odds attribution, EWMA/CUSUM and entropy/Jensen–Shannon diagnostics minimize dependencies. SQLite WAL and serialized write transactions atomically update ledger, consent and action evidence. Integer minor units avoid floating-point currency errors. Unique account/request constraints prevent duplicate commits across sessions/processes sharing the database. PBKDF2-HMAC-SHA256 protects passwords; expiring opaque tokens and RBAC protect local endpoints. HMAC-SHA256 chains persistent evidence with separately retainable checkpoints. Bounded workers reject excess admission. Thirteen counterfactual mutation families and bounded state exploration test the original gate.

## 5. Invariants, Concurrency & Edge Conditions
Protected transfers require active authenticated session, matching unconsumed consent, account ownership and unique request. Text cannot grant privileges. Tests cover reordered/untrusted events, invalid amounts, revoked consent, cross-account access, duplicate races across processes, abrupt termination before commit, audit tampering, missing keys, expired tokens and overload. Formal exploration covers a finite sequential event alphabet of the original engine; persistent enforcement is tested empirically, not universally proven. Semantic alerts do not intercept all unsafe speech.

## 6. Empirical Benchmarks & Performance Metrics
Phase 18 native sample: 81 tests passed; 11.474 s total, including three 1,000-session in-memory trials, 128 persistent sessions and 16 authenticated HTTP sessions. Persistent sample: 172.20 sessions/s, P95 83.06 ms, P99 188.91 ms; zero policy/ledger/evidence errors. Phase 17 measured 1,000 persistent sessions at 160.26/s, P95 110.42 ms, P99 244.14 ms, peak RSS 99.64 MiB, database 3.33 MiB; 64 HTTP sessions at 93.07/s. Linux x86-64, CPython 3.13.5, five logical CPUs, four workers, persistent seed 42, synthetic two-turn sessions, no ASR. Semantic accuracy 83.9%, recall 96.15% on repeated synthetic wording in the 1,000-session run. Phase 14: one commit from 1,000 duplicate attempts. Historical Phase 10 in-memory 100k run is not a hardened benchmark. Full 100k persistent run and real ASR performance remain unverified.

## 7. Trade-Off Analysis & Scalability Limits
SQLite serializes writers; 10x scale increases write contention, storage and audit scans. HTTP cache holds 256 sessions; latency arrays and audit verification consume memory. Proposed remediation: account-sharded durable ledger with transactional idempotency, paginated evidence, bounded eviction, streaming latency histograms and external checkpoint storage. Small synthetic English training/calibration sets limit generalization; probability calibration improved log loss but not ECE. HMAC cannot protect against key compromise. No TLS/MFA, banking identity integration or live speech interception. Docker runtime and immutable image digest remain unverified.

## 8. AI Assistance Audit Log
ChatGPT GPT-6.2 assisted architecture, code, tests and documentation. AI-generated reference logic initially failed to invalidate consumed consent; executed events were added to history. A routing bug returned 404 for /?utm_source=chatgpt.com because the full URL was compared; path parsing and regression tests corrected it. A greeting regression after model changes motivated additional benign examples. Candidate must review the implementation and disclose any additional AI tools used.
