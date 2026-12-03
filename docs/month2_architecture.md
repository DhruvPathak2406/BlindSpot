# Month 2 architecture

BlindSpot separates observation, belief, selection, execution, and evaluation.

- `BeliefModel` maintains neutral host, port, and caller-supplied service priors.
- `BayesianUpdater` applies binary and categorical posterior updates.
- `information_gain.py` estimates entropy and expected gain without simulator truth.
- Greedy and cost-aware selectors rank only currently eligible observations.
- `AdaptiveController` executes one candidate through `DiscoveryEngine`.
- `ContextualBandit` learns rewards in coarse budget/discovery context buckets.
- `SQLiteExperimentStore` persists experiments, decisions, observations, and beliefs.
- `run_benchmark` runs matched seeded comparisons and calculates offline metrics.

The project remains simulation-only. Ping misses do not prove absence, and
subnet coverage is scan coverage rather than a probability of an empty subnet.
