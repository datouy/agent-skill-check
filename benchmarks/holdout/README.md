# Blind holdout

The blind holdout is intentionally absent from this public repository. It must
be stored in a separate private repository or private release and supplied to
the runner from outside the checkout.

The workflow is:

1. A person who does not author scanner rules selects and labels a pinned corpus.
2. They compute its SHA-256 and create a manifest that matches
   `manifest.schema.json`.
3. The corpus and manifest are delivered through protected CI secrets or a
   private artifact store.
4. `run_holdout.py` rejects bytes that do not match the sealed hash and rejects
   corpora located inside this public repository.
5. Maintainers publish only aggregate metrics. Rule changes and holdout scores
   remain separate review artifacts.

Example command:

```powershell
python benchmarks/holdout/run_holdout.py `
  --corpus $env:HOLDOUT_CORPUS `
  --manifest $env:HOLDOUT_MANIFEST `
  --output holdout-result.json
```

Do not use a corpus that was inspected during rule development as a blind
holdout. Current external regression corpora are not blind because they were
used for tuning.
