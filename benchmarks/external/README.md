# Downloaded benchmark data

This directory is for untrusted external corpora fetched with
`python benchmarks/fetch_external.py`. Its contents are excluded from Git.

See `benchmarks/DATASETS.md` for pinned sources, checksums, commands, and safety
boundaries. JSONL text corpora and `malicious/` + `benign/` directory corpora are
both supported by `run_external_benchmark.py`.
