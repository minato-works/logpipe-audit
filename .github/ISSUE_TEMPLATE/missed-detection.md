---
name: Missed detection report / 検出漏れ報告
about: A silent-loss pattern logpipe-audit does not catch
title: "[missed-detection] "
labels: ["missed-detection"]
---

## Silent-loss pattern / 見逃したパターン

<!-- What configuration makes logs disappear or go to the wrong
     place without errors, and how you noticed. -->

## Config shape / 設定の形

<!-- Minimal config that reproduces it. Redact secrets, hosts, and
     tenant names; the shape is what matters. -->

```toml
# paste minimal config here
```

## Evidence / 根拠

<!-- Documentation link, upstream issue, or observed behavior
     (e.g. sent N events, M arrived) showing the loss is real. -->

## Environment / 環境

- logpipe-audit version (`logpipe-audit --version`):
- Vector / Fluent Bit version the config targets:
- How you run it (CLI / GitHub Action / pre-commit):
