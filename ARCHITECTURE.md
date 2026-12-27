# Still Valid architecture

```
                 check-in (nonce + phrase)
 owner ───────────────────────────────► still-valid-demo (public)
                                            synthetic, no Box access
                                            (connector policy: restricted)

 owner ── check-in ──► still-valid-worker (private)
                         │  SQLite state machine (core.py)
                         │  daily automation: wake → tick → sleep
                         ▼
                    Sprites connector gateway ──► Box
                    (token stays in Fly.io org)   Still Valid/Claim Packets/ (ciphertext + manifest)
                                                   sealed-packet-tier<N>-<hash>.json
                                                   sealed-manifest-<hash>.json
```

## Components

- `core.py` — the silence state machine. Pure, deterministic, fully tested.
  Tiers arm at silence thresholds, wait out cooling-off, release only after
  both. Hash-chained sealed manifest and append-only audit. Monotonic clock
  guard. Simulation runs this same code on a synthetic clock.
- `app.py` — stdlib HTTP service, one codebase, `demo` / `worker` modes.
  Demo mode refuses Box sealing and allows policy edits + tamper demo;
  worker mode seals into Box and locks policy editing.
- `box_client.py` — Box through the Sprites gateway. Discovers the gateway
  via `sprite-env connectors find box`; uploads use `upload/files/content`
  with `attributes` before `file`; every seal is read back and hash-checked.
- `tick.py` — daily automation entry point on the worker.
- `static/` — night-watch UI: presence ring, silence ladder, future
  rehearsal (day 1/3/7/30), proof panel, audit chain.

## Security boundaries

- Connector access policy grants Box only to Sprites named
  `still-valid-worker*`. Discovery on the demo Sprite returns `restricted`.
- The Box token never enters a Sprite; the gateway attaches it.
- Packet bodies are encrypted on the worker before upload, so Box custody
  is ciphertext plus the hash-chained manifest, never plaintext. Bodies are
  never served before their tier releases. After release, retrieval needs
  the recipient code whose hash is configured on the worker; the worker
  downloads the ciphertext from Box and decrypts it there.
- Check-in challenges are single-use; replays and future client clocks are
  refused. Audit and manifest chains make tampering detectable.
- Known limit, stated plainly: the Box connector can reach the whole Box
  account, so the account is dedicated to this project and application code
  only touches the `Still Valid` folders. Folder scope is an application
  boundary, not a credential boundary.
