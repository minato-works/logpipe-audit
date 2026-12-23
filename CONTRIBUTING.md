# Contributing

logpipe-audit is alpha software maintained by Minato Works. The most
valuable contributions right now are reports from real configurations.

## False positives and missed detections

Use the false-positive issue template. A minimal config that
reproduces the finding (or the silent loss that was not flagged) is
worth more than a description. **Redact secrets, tokens, hostnames
and tenant identifiers before posting** — findings never need them.

Tell us the Vector / Fluent Bit version the config runs on: rules are
version-scoped, and a behaviour measured on 0.64.0 / 5.2.2 may differ
on your version.

## Rule proposals

Every rule must be grounded in a real incident, official
documentation, or a measurement against the real binary — with the
source named. "This setting looks dangerous" is not enough: show
that logs actually disappear (or are duplicated / retained) without
an error the operator would notice, and say how the check can avoid
false positives on intentional configurations.

## Development

Zero dependencies, Python 3.11+ standard library only.

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

New rules need tests for the firing case, the intentional/safe case,
and the placeholder case (`${VAR}` / Helm templates downgrade to
info). Update both READMEs and CHANGELOG.md in the same change.
