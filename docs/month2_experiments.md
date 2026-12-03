# Month 2 experiments

Run benchmarks from the dashboard or with `run_benchmark(...)`.

Recommended default inputs:

- Seeds: `42,43,44`
- Budgets: `50,100`
- Hosts: `25`
- Subnets: `4`

The evaluator reports host precision/recall, service identification accuracy,
visible port-state accuracy, topology edge precision/recall/F1, actions consumed,
budget utilisation, and represented information gain.

Benchmark truth is used only for offline evaluation. Strategy selectors and belief
models receive only discovery observations and explicit priors.
