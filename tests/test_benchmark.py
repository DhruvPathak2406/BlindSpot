from types import SimpleNamespace

import pytest

from blindspot.core.config import GeneratorConfig, ObservationConfig
from blindspot.experiments.benchmark import (
    BenchmarkResult,
    _actions_to_discover_n_hosts,
    _cli_report,
)


def test_actions_to_discover_n_hosts_returns_first_action_reaching_unique_target():
    history = (
        SimpleNamespace(sequence=1, newly_discovered_hosts=("host-a",)),
        SimpleNamespace(sequence=2, newly_discovered_hosts=("host-a", "host-b")),
    )

    assert _actions_to_discover_n_hosts(history, 2) == 2
    assert _actions_to_discover_n_hosts(history, 3) is None


def test_actions_to_discover_n_hosts_rejects_non_positive_target():
    with pytest.raises(ValueError, match="target_hosts must be a positive integer"):
        _actions_to_discover_n_hosts((), 0)


def test_cli_report_calculates_paired_budget_savings_and_excludes_unreached_targets():
    milestones = {
        "Random": {42: 10, 43: None},
        "Fixed order": {42: 20, 43: 30},
        "Greedy information gain": {42: 5, 43: 15},
        "Cost-aware information gain": {42: 8, 43: 12},
        "Contextual bandit": {42: 6, 43: 10},
    }
    results = tuple(
        BenchmarkResult(
            strategy=strategy,
            seed=seed,
            budget=100,
            metrics={
                "actions_to_20pct_hosts": target,
                "hosts_per_action": 0.1,
                "information_gained_bits": 2.0,
            },
            config={},
        )
        for strategy, per_seed in milestones.items()
        for seed, target in per_seed.items()
    )

    report = _cli_report(
        results,
        seeds=(42, 43),
        budget=100,
        generator_config=GeneratorConfig(),
        observation_config=ObservationConfig(),
    )
    savings = report["budget_savings"]["Greedy information gain"]

    assert savings["Fixed order"]["paired_environments"] == 2
    assert savings["Fixed order"]["mean_savings_percent"] == pytest.approx(62.5)
    assert savings["Random"]["paired_environments"] == 1
    assert savings["Random"]["mean_savings_percent"] == pytest.approx(50.0)
