# Month 2 experiments

## Reproducible strategy comparison

From the repository root in PowerShell, run:

```powershell
$env:PYTHONPATH = "src"
python -m blindspot.experiments.benchmark --seed-start 42 --trials 30 --budget 100 --hosts 25 --subnets 4 --subnet-prefix 26
```

The command prints JSON with aggregate means, sample standard deviations, and
per-environment metrics. It evaluates five implemented strategies: Random,
Fixed order, Greedy information gain, Cost-aware information gain, and
Contextual bandit. The 30 seeds (`42` through `71`) generate 30 distinct
synthetic topologies; each strategy runs once on each topology, for 150 runs.
The benchmark replaces the generator config's seed with each environment seed.
Random and bandit strategy RNGs use the matching environment seed.

The environment uses 25 hosts total (including one gateway in each of four
IPv4 `/26` subnets drawn from `10.20.0.0/16`), across the `corp`, `dmz`,
`servers`, and `iot` zones with the generator's default firewall/service
policies and rates. Observation defaults are 5% ping miss, 10% hidden service
banners, 70% OS-hint rate with 10% hint error, and the 12 configured top
ports. The output includes the full generator and observation settings.

Metric definitions:

- **Discovery efficiency:** distinct discovered hosts divided by completed
  actions (`hosts_per_action`).
- **Information gain:** `max(0, initial - final)` `BeliefModel` entropy, in
  bits (`information_gained_bits`). This measures belief uncertainty reduction
  under the implemented priors, not ground-truth or real-world information.
- **Budget savings:** first action count at which at least
  `ceil(20% × generated host count)` distinct hosts have been discovered, then
  paired per-environment savings against each baseline:
  `(baseline actions - strategy actions) / baseline actions × 100`.
  The report gives the number of paired environments and the mean and sample
  standard deviation of savings; an environment is paired only when both
  strategies reach the milestone within budget.

One budget unit is one completed `ReconAction`, not one address or port probe.
A port-scan action checks the configured top-port list, and a subnet-explore
action ping-sweeps the subnet, but either still consumes one budget unit.
Therefore budget savings are simulator action savings only; they do not
represent normalized network work, elapsed time, or real-world reconnaissance
cost. All runs use the offline synthetic simulator; no external hosts or
networks are contacted.

The evaluator also reports host precision/recall, service identification
accuracy, visible port-state accuracy, topology edge precision/recall/F1,
actions consumed, and budget utilisation.

Benchmark truth is used only for offline evaluation. Strategy selectors and belief
models receive only discovery observations and explicit priors.

## Measured results

The command above was run with 30 environments and a 100-action cap. Values
below are mean ± sample standard deviation across environments. Host recall,
efficiency, information gain, and actions used have `n=30`; the milestone
column gives the number of environments reaching five discovered hosts.

| Strategy | Host recall | Hosts/action | Belief entropy reduction (bits) | Actions used | Actions to 5 hosts |
|---|---:|---:|---:|---:|---:|
| Random | 0.283 ± 0.079 | 0.071 ± 0.020 | 51.4 ± 26.3 | 100.0 ± 0.0 | 61.6 ± 23.8 (29/30) |
| Fixed order | 0.364 ± 0.077 | 0.091 ± 0.019 | 18.2 ± 3.9 | 100.0 ± 0.0 | 40.3 ± 13.2 (29/30) |
| Greedy information gain | 0.701 ± 0.070 | 0.401 ± 0.033 | 438.7 ± 43.9 | 44.0 ± 4.8 | 1.0 ± 0.2 (30/30) |
| Cost-aware information gain | 0.337 ± 0.073 | 0.084 ± 0.018 | 195.5 ± 41.8 | 100.0 ± 0.0 | 44.3 ± 13.2 (29/30) |
| Contextual bandit | 0.703 ± 0.073 | 0.321 ± 0.082 | 437.1 ± 48.4 | 58.6 ± 17.2 | 13.5 ± 12.3 (30/30) |

Paired action-budget savings to reach five discovered hosts, mean ± sample
standard deviation in percentage points:

| Strategy | Versus Random | Versus Fixed order |
|---|---:|---:|
| Greedy information gain | 98.0 ± 0.9 (29 environments) | 97.2 ± 0.8 (29 environments) |
| Cost-aware information gain | 14.1 ± 44.5 (28 environments) | -10.8 ± 3.2 (29 environments) |
| Contextual bandit | 73.3 ± 30.3 (29 environments) | 67.7 ± 27.0 (29 environments) |

Negative savings means the strategy used more actions than its baseline. These
are simulator-specific results under the action-budget definition above, not
claims about normalized network work or real reconnaissance.
