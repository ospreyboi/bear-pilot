# bear-pilotbear-pilot: inherited dependency risk in Go modules

A small, reproducible pilot for the OpenSSF BEAR inherited supply-chain risk project, following up on ossf/wg-bear#95, where deps.dev returned no resolved dependency graph for the Go roots.

Instead of deps.dev's :dependencies endpoint, each Go root's graph is resolved locally with the Go toolchain (go get, go mod graph, go list -m -json all), then joined with:

Source	Used for
deps.dev GetVersion	Mapping each module to its source repo (falls back to the module path for github.com/...)
OpenSSF Scorecard API	Repo score and failing checks
OSV querybatch	Known advisories for each module version

Thresholds match #95: weak dependency = Scorecard < 5.0, strong root = Scorecard >= 7.0.

Run

Requires Go and Python 3.



Outputs in out/: snapshot.json (raw data with timestamp), deps.csv (one row per root/dependency), summary.md (tables).

Data status per dependency
Status	Meaning
scored	Repo found and Scorecard has a result
no_scorecard	Repo found but Scorecard has no result
no_repo	No GitHub source repo could be mapped