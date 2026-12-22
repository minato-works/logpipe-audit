---
name: False positive / missed detection report
about: A finding that should not fire, or a silent-loss pattern we miss
labels: ["false-positive"]
---

## What happened

<!-- The finding (rule id, severity) or the pattern that was missed. -->

## Config shape

<!-- Minimal config that reproduces it. Redact secrets, hosts, and
     tenant names; the shape is what matters. -->

```toml
# paste minimal config here
```

## Expected

<!-- What logpipe-audit should have reported, and why. -->

## Environment

- logpipe-audit version (`logpipe-audit --version`):
- Vector / Fluent Bit version the config targets:
- How you run it (CLI / GitHub Action / pre-commit):
