---
name: unit-test-writing
description: "Add focused unit tests for a supplied function and preserve the existing test conventions."
---
# Unit Test Writing

Read the implementation and neighboring tests before editing.

## Usage

```bash
python -m unittest discover -s tests -v
```

Prefer one behavioral assertion per case and avoid network access.
