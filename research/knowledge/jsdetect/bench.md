# jsdetect bench

The compiled pack records the bench contract in `catalog.json.bench`:

| Field | Value |
| --- | --- |
| rows | 191 |
| precision floor | 0.85 |
| recall floor | 0.90 |

The corpus is `internal/secrets/testdata/bench_self.csv`. Every detector should have a row of
its own; a detector without one is in `noBenchRow` with a stated reason. The bench asserts its
row count and the two floors on every run (`TestSelfBenchCorpus`).

Wave 1 does not move detection: the Go registry still runs the patterns, and the pack records
which of them are implemented, queued or unmigrated. The parity gate is
`internal/secrets/knowledge_test.go`; the pattern migration (wave 5) must keep the bench at
191 rows and 1.0000 / 1.0000 before the Go literals are deleted.
