# Phase 16 — Persistent authenticated audit evidence

Run `python -m unittest discover -v` and `python -m src.live`. New databases are recommended. Existing Phase 15 action/security records are not retrospectively authenticated; reports flag coverage mismatch. Keep the old installation and data as historical evidence.

The SQLite database and its `.audit-key` companion must be backed up together. The key is generated locally (32 random bytes), never shipped or returned in reports. Protect it with OS file permissions; on Windows configure appropriate ACLs. Never commit it to Git. A missing or incorrect key for an initialized database is rejected.

Action evidence is appended in the same transaction as the ledger, consent and action audit. Login/logout events and transcript decision metadata have authenticated records. Raw speech/transcripts are not retained. Records and heads use HMAC-SHA256 over canonical JSON with domain separation, stream identifier, index and previous digest. Each payload has a policy version and server timestamp. Session verification checks all chain records, original action rows, and replayed accepted actions against current ledger and session state. Security verification checks recorded login/logout events. This is not a complete formal proof or compliance audit.

Stop writes for a consistent whole-database inspection:

```
python -m src.audit_verify --db data/voicesentinel.sqlite3
python -m src.audit_verify --stream SESSION_ID --save-checkpoint checkpoint.json
python -m src.audit_verify --stream SESSION_ID --checkpoint checkpoint.json
```

Use stream `security` for authentication events. Save trusted checkpoints outside the database and protect them from modification. Verification accepts later valid appends and checks the saved prefix. The local head cannot detect coordinated deletion/rollback of both records and heads without a separately retained checkpoint. Compromise of the key permits forgery. Reports return latest 128 evidence rows but currently read the full stream into memory; action exports are not paginated. Authentication denials at all HTTP routes are not yet logged; transcript drift history is still volatile. Verification is explicit, not a full-chain scan before every write. Actual Whisper execution and Docker validation remain local tasks. Existing large-scale benchmarks still target the earlier in-memory path.
