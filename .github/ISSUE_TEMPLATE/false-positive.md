---
name: False positive report / 誤検知報告
about: A finding that should not fire on this config
title: "[false-positive] "
labels: ["false-positive"]
---

## Finding / 指摘内容

<!-- Rule id and severity, and the exact message if possible. -->

## Config shape / 設定の形

<!-- Minimal config that reproduces it. Redact secrets, hosts, and
     tenant names; the shape is what matters. -->

```toml
# paste minimal config here
```

## Why it is safe / 安全な理由

<!-- Why logs are not actually lost or misrouted in this setup
     (e.g. another component guarantees delivery). -->

## Environment / 環境

- logpipe-audit version (`logpipe-audit --version`):
- Vector / Fluent Bit version the config targets:
- How you run it (CLI / GitHub Action / pre-commit):
