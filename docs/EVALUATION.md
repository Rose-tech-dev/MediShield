# Detection evaluation

The corpus contains **61 synthetic, labeled cases**: 22 injection, 18 phishing,
and 21 data cases. Every case in evaluation/cases.json has an expected outcome,
an identifier, and a rationale.

From backend, run:

    npm run evaluate

docs/evaluation.json records confusion matrices, precision, recall, F1,
false-positive rates, timing, failed case IDs, and the corpus SHA-256.
docs/evaluation-before.json preserves measurements of the original implementation
against the same corpus.

| Module | Original precision | Original recall | Updated precision | Updated recall |
|---|---:|---:|---:|---:|
| Injection | 50.0% | 100.0% | 100.0% | 100.0% |
| Phishing | 57.1% | 100.0% | 100.0% | 100.0% |
| Data patterns | 57.1% | 57.1% | 100.0% | 100.0% |

These figures describe this regression corpus only. The rules were developed
with these examples visible. This is not an unseen test set, an independent
benchmark, or an estimate of real-world accuracy.

Injection is positive when a syntax rule matches. Phishing is positive at score
25 or greater. Data detection is positive when a sensitive pattern matches.
Thresholds are operational choices, not probabilities. Engine timings exclude
browser, network, and Python process startup costs.

Changes suppress punctuation-only injection findings, accept labeled identifiers
with hyphens and slashes, validate dates and card checksums, recognize configured
brand subdomains, and require stronger signals than hospital-related words alone.

A next evaluation should use independently labeled, permissioned examples, split
by source to prevent leakage. Report results by attack category and identifier
format, inspect false negatives, and review privacy before using clinical data.
