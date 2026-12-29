# Still Valid architecture

```
                 check-in (nonce + phrase)
 owner ───────────────────────────────► still-valid-demo (public)
                                            synthetic, no Box access
                                            (connector policy: restricted)

 recipient (no Fly login) ──► still-valid-recipient (public gateway)
                                  │  no Box access, no packet key
                                  │  service grant: role=recipient
                                  │  may call retrieve on role=worker
                                  ▼
 owner ── check-in ──► still-valid-worker (private)
                         │  retrieve service (internal only, port 8081):
                         │  retrieval + read-only evidence, nothing else
                         │  SQLite state machine (core.py)
                         │  daily automation: wake → tick → sleep
                         ▼
                    Sprites connector gateway ──► Box
                    (token stays in Fly.io org)   Still Valid/Claim Packets/ (ciphertext + manifest)
                                                   sealed-packet-tier<N>-<hash>.json
                                                   sealed-manifest-<hash>.json
```

## Components

- `core.py`: the silence state machine. Pure, deterministic, fully tested.
  Tiers arm at silence thresholds, wait out cooling-off, release only after
  both. Hash-chained sealed manifest and append-only audit. Monotonic clock
  guard. Simulation runs this same code on a synthetic clock.
- `app.py`: HTTP service, one codebase, `demo` / `worker` modes.
- `gateway.py`: public recipient gateway. Recipient page plus the
  public evidence page, two forwarded request shapes (retrieval and
  read-only evidence), no Box access, no packet key.
- `retrieve_service.py`: worker internal service, retrieval and
  evidence endpoints alone, reachable only through the service grant.
- `evidence.py`: builds the public proof surface from the Box objects:
  manifest hash chain and root, ciphertext object names, sizes, and
  SHA-256 hashes, tier release status, and the raw Box files for
  independent hashing. No plaintext, key, or code.
  Demo mode refuses Box sealing and allows policy edits + tamper demo;
  worker mode seals into Box and locks policy editing.
- `box_client.py`: Box through the Sprites gateway. Discovers the gateway
  via `sprite-env connectors find box`; uploads use `upload/files/content`
  with `attributes` before `file`; every seal is read back and hash-checked.
- `tick.py`: daily automation entry point on the worker.
- `static/`: vigil UI: presence, silence ladder, future
  rehearsal (day 1/3/7/30 and day 3.5 return), proof panel, audit chain.
  Rehearsal scenarios are cached server-side and preloaded client-side,
  so repeat clicks render instantly and a cold Sprite never leaves a
  blank loading placeholder on screen.

## Security boundaries

- Connector access policy grants Box only to Sprites named
  `still-valid-worker*`. Discovery on the demo Sprite returns `restricted`.
- The Box token never enters a Sprite; the gateway attaches it.
- Packet bodies are encrypted on the worker before upload
  (ChaCha20-Poly1305 AEAD from the maintained `cryptography` package,
  fresh 96-bit random nonce, tier and a fresh per-instance packet
  identity as associated data, so a ciphertext cannot be replayed as
  another tier or another instance of the same tier), so Box
  custody is encrypted packet payloads alongside the hash-chained manifest.
  The 256-bit packet key lives only in the worker environment. Bodies are
  never served before their tier releases. After release, retrieval needs
  that tier's own recipient code: at least 128 bits of entropy, only its
  SHA-256 hash configured per tier on the worker, optional expiry, and a
  lockout of one hour after five failures inside one hour. The code
  authorizes retrieval; it is not the decryption key. The worker
  downloads the ciphertext from Box and decrypts it there. External
  recipients reach that retrieval through the public gateway and the
  internal service grant, never through the worker URL, which stays
  authenticated. Authorization runs before Box is touched.
- The trusted audit checkpoint (manifest root plus audit head) is sealed
  into Box with the manifest. A compromised worker can rewrite its local
  database, but the rewrite cannot match the Box-anchored checkpoint.
  Events after the last seal are worker-trusted until the next seal.
- Check-in challenges are single-use; replays and future client clocks are
  refused. Audit and manifest chains make tampering detectable.
- Known limit, stated plainly: the Box connector can reach the whole Box
  account, so the account is dedicated to this project and application code
  only touches the `Still Valid` folders. Folder scope is an application
  boundary, not a credential boundary.
- Full attacker table and limits: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
  The worker is the trust boundary, not an end-to-end guarantee.
