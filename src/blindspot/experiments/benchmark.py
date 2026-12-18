"""Paired seeded strategy benchmarks."""
from __future__ import annotations

import argparse
import json
import math
import statistics
import uuid
from dataclasses import dataclass, replace
from typing import Iterable, Protocol

from blindspot.core.config import GeneratorConfig, ObservationConfig
from blindspot.core.models import PortState
from blindspot.discovery.discovery_engine import (
    ActionRecord,
    DiscoveryEngine,
    FixedOrderStrategy,
    RandomDiscoveryStrategy,
)
from blindspot.intelligence.action_selector import (
    CostAwareInformationGainSelector,
    GreedyInformationGainSelector,
)
from blindspot.intelligence.adaptive_controller import AdaptiveController
from blindspot.intelligence.belief_model import BeliefModel
from blindspot.intelligence.contextual_bandit import ContextualBandit
from blindspot.simulator.network_generator import generate_network
from blindspot.simulator.observation_model import ObservationModel
from blindspot.simulator.service import SERVICE_CATALOG
from blindspot.simulator.topology import Topology


STRATEGIES = (
    "Random",
    "Fixed order",
    "Greedy information gain",
    "Cost-aware information gain",
    "Contextual bandit",
)


class BenchmarkStore(Protocol):
    def record_benchmark_result(self, **kwargs: object) -> None: ...


@dataclass(frozen=True)
class BenchmarkResult:
    strategy: str
    seed: int
    budget: int
    metrics: dict[str, float | int | None]
    config: dict[str, object]


def run_benchmark(
    *,
    seeds: Iterable[int],
    budgets: Iterable[int],
    generator_configs: Iterable[GeneratorConfig] | None = None,
    observation_config: ObservationConfig | None = None,
    store: BenchmarkStore | None = None,
) -> tuple[BenchmarkResult, ...]:
    seed_values = tuple(seeds)
    budget_values = tuple(budgets)
    if not seed_values or any(isinstance(seed, bool) or not isinstance(seed, int) or seed < 0 for seed in seed_values):
        raise ValueError("seeds must be a non-empty sequence of non-negative integers")
    if not budget_values or any(isinstance(budget, bool) or not isinstance(budget, int) or budget < 1 for budget in budget_values):
        raise ValueError("budgets must be a non-empty sequence of positive integers")
    if len(set(seed_values)) != len(seed_values):
        raise ValueError("seeds must not contain duplicates")
    if len(set(budget_values)) != len(budget_values):
        raise ValueError("budgets must not contain duplicates")
    configs = tuple(generator_configs or (GeneratorConfig(),))
    observation_config = observation_config or ObservationConfig()
    batch_id = str(uuid.uuid4())
    results: list[BenchmarkResult] = []
    for base_config in configs:
        for seed in seed_values:
            config = replace(base_config, seed=seed)
            topology = generate_network(config)
            for budget in budget_values:
                for strategy_name in STRATEGIES:
                    result = _run_one(topology, config, observation_config, seed, budget, strategy_name)
                    results.append(result)
                    if store is not None:
                        store.record_benchmark_result(
                            batch_id=batch_id,
                            strategy=result.strategy,
                            seed=result.seed,
                            budget=result.budget,
                            metrics=result.metrics,
                            config=result.config,
                        )
    return tuple(results)


def _make_belief_model(scope: tuple[str, ...], observation_config: ObservationConfig) -> BeliefModel:
    from blindspot.discovery.discovery_engine import addresses_in_scope
    addresses = addresses_in_scope(scope)
    port_priors = {
        port: {
            PortState.OPEN: 1 / 3,
            PortState.CLOSED: 1 / 3,
            PortState.FILTERED: 1 / 3,
        }
        for port in observation_config.top_ports
    }
    service_by_port = {
        port: service
        for service, (port, _) in SERVICE_CATALOG.items()
        if port in observation_config.top_ports
    }
    service_priors = {
        (ip, port): {service_by_port[port]: 0.5, None: 0.5}
        for ip in addresses
        for port in service_by_port
    }
    return BeliefModel(scope, port_priors=port_priors, service_priors=service_priors)


def _service_priors() -> dict[int, dict[str | None, float]]:
    return {port: {service_name: 0.5, None: 0.5} for service_name, (port, _) in SERVICE_CATALOG.items()}


def _run_one(
    topology: Topology,
    generator_config: GeneratorConfig,
    observation_config: ObservationConfig,
    seed: int,
    budget: int,
    strategy_name: str,
) -> BenchmarkResult:
    model = ObservationModel(topology, observation_config, seed=seed)
    engine = DiscoveryEngine(model, budget)
    belief_model = _make_belief_model(engine.scope, observation_config)
    initial_uncertainty = belief_model.uncertainty_bits()
    if strategy_name == "Random":
        engine.run(RandomDiscoveryStrategy(seed))
    elif strategy_name == "Fixed order":
        engine.run(FixedOrderStrategy())
    else:
        selector_type = (
            CostAwareInformationGainSelector
            if strategy_name == "Cost-aware information gain"
            else GreedyInformationGainSelector
        )
        selector = selector_type(
            ping_miss_rate=observation_config.ping_miss_rate,
            top_ports=observation_config.top_ports,
            service_priors=_service_priors(),
        )
        bandit = ContextualBandit(epsilon=0.2, seed=seed) if strategy_name == "Contextual bandit" else None
        controller = AdaptiveController(
            engine,
            belief_model,
            selector,
            strategy_name=strategy_name,
            bandit=bandit,
        )
        controller.run()
    if strategy_name in ("Random", "Fixed order"):
        belief_model = _make_belief_model(engine.scope, observation_config)
        for record in engine.history:
            belief_model.update(record.action, record.observations)
    information_gained = max(0.0, initial_uncertainty - belief_model.uncertainty_bits())
    metrics = _metrics(topology, engine, information_gained)
    config = {
        "generator": {
            "seed": generator_config.seed,
            "num_hosts": generator_config.num_hosts,
            "num_subnets": generator_config.num_subnets,
            "subnet_prefix": generator_config.subnet_prefix,
        },
        "observation": {
            "ping_miss_rate": observation_config.ping_miss_rate,
            "top_ports": list(observation_config.top_ports),
        },
    }
    return BenchmarkResult(strategy_name, seed, budget, metrics, config)


def _metrics(
    topology: Topology,
    engine: DiscoveryEngine,
    information_gained: float,
) -> dict[str, float | int | None]:
    truth_hosts = set(topology.hosts)
    discovered_hosts = set(engine.state.discovered_hosts)
    true_positive_hosts = truth_hosts & discovered_hosts
    host_precision = len(true_positive_hosts) / len(discovered_hosts) if discovered_hosts else 0.0
    host_recall = len(true_positive_hosts) / len(truth_hosts) if truth_hosts else 0.0

    observed_ports = engine.state.observed_ports
    correct_ports = sum(
        state is _visible_ground_truth_port(topology, ip, port)
        for ip, port, state in observed_ports
    )
    port_accuracy = correct_ports / len(observed_ports) if observed_ports else 0.0

    correct_services = 0
    for observation in engine.state.services:
        host = topology.hosts.get(observation.ip)
        truth = host.services.get(observation.port) if host and observation.port else None
        if truth is not None and truth.name == observation.service_name:
            correct_services += 1
    service_accuracy = (
        correct_services / len(engine.state.services) if engine.state.services else 0.0
    )

    truth_edges = {
        (min(link.a, link.b), max(link.a, link.b), link.kind)
        for link in topology.links
        if link.kind in ("l2", "routed")
    }
    discovered_edges = {
        (min(source, target), max(source, target), relation)
        for source, target, relation in engine.state.confirmed_links
        if relation in ("l2", "routed")
    }
    true_positive_edges = truth_edges & discovered_edges
    edge_precision = len(true_positive_edges) / len(discovered_edges) if discovered_edges else 0.0
    edge_recall = len(true_positive_edges) / len(truth_edges) if truth_edges else 0.0
    edge_f1 = 2 * edge_precision * edge_recall / (edge_precision + edge_recall) if edge_precision + edge_recall else 0.0
    used = engine.budget_used
    return {
        "host_precision": host_precision,
        "host_recall": host_recall,
        "service_identification_accuracy": service_accuracy,
        "port_state_accuracy": port_accuracy,
        "topology_edge_precision": edge_precision,
        "topology_edge_recall": edge_recall,
        "topology_edge_f1": edge_f1,
        "actions_consumed": used,
        "hosts_per_action": len(discovered_hosts) / used if used else 0.0,
        "services_per_action": len(engine.state.services) / used if used else 0.0,
        "information_gained_bits": information_gained,
        "budget_utilisation": used / engine.budget_total if engine.budget_total else 0.0,
        "actions_to_20pct_hosts": _actions_to_discover_n_hosts(
            engine.history, max(1, math.ceil(len(truth_hosts) * 0.2))
        ),
    }


def _actions_to_discover_n_hosts(
    history: Iterable[ActionRecord],
    target_hosts: int,
) -> int | None:
    if isinstance(target_hosts, bool) or not isinstance(target_hosts, int) or target_hosts < 1:
        raise ValueError("target_hosts must be a positive integer")
    discovered: set[str] = set()
    for record in history:
        discovered.update(record.newly_discovered_hosts)
        if len(discovered) >= target_hosts:
            return record.sequence
    return None


def _visible_ground_truth_port(topology: Topology, ip: str, port: int) -> PortState:
    host = topology.hosts.get(ip)
    subnet = topology.subnet_of_ip(ip)
    if host is None or subnet is None:
        return PortState.FILTERED
    rule = topology.rule_between(topology.vantage_subnet, subnet.id)
    if rule is None:
        return PortState.FILTERED
    if rule.allowed_ports is not None and port not in rule.allowed_ports:
        return PortState.FILTERED
    return host.state_of(port)


def _cli_report(
    results: tuple[BenchmarkResult, ...],
    *,
    seeds: tuple[int, ...],
    budget: int,
    generator_config: GeneratorConfig,
    observation_config: ObservationConfig,
) -> dict[str, object]:
    by_strategy_seed = {(result.strategy, result.seed): result for result in results}
    summary: dict[str, object] = {}
    for strategy in STRATEGIES:
        strategy_results = [result for result in results if result.strategy == strategy]
        metric_names = strategy_results[0].metrics if strategy_results else {}
        metric_summary: dict[str, object] = {}
        for name in metric_names:
            values = [
                float(result.metrics[name])
                for result in strategy_results
                if isinstance(result.metrics[name], (int, float))
                and not isinstance(result.metrics[name], bool)
            ]
            metric_summary[name] = {
                "mean": statistics.fmean(values) if values else None,
                "sample_sd": statistics.stdev(values) if len(values) > 1 else None,
                "n": len(values),
            }
        summary[strategy] = metric_summary

    budget_savings: dict[str, object] = {}
    adaptive_strategies = tuple(strategy for strategy in STRATEGIES if strategy not in ("Random", "Fixed order"))
    for strategy in adaptive_strategies:
        budget_savings[strategy] = {}
        for baseline in ("Random", "Fixed order"):
            paired: list[tuple[int, int]] = []
            for seed in seeds:
                policy_actions = by_strategy_seed[(strategy, seed)].metrics["actions_to_20pct_hosts"]
                baseline_actions = by_strategy_seed[(baseline, seed)].metrics["actions_to_20pct_hosts"]
                if policy_actions is not None and baseline_actions is not None:
                    paired.append((int(policy_actions), int(baseline_actions)))
            savings = [
                (baseline_actions - policy_actions) / baseline_actions * 100
                for policy_actions, baseline_actions in paired
            ]
            budget_savings[strategy][baseline] = {
                "paired_environments": len(paired),
                "target_hosts": max(1, math.ceil(generator_config.num_hosts * 0.2)),
                "mean_policy_actions": statistics.fmean(policy for policy, _ in paired) if paired else None,
                "mean_baseline_actions": statistics.fmean(base for _, base in paired) if paired else None,
                "mean_savings_percent": statistics.fmean(savings) if savings else None,
                "sample_sd_savings_percentage_points": statistics.stdev(savings) if len(savings) > 1 else None,
            }

    return {
        "environment_count": len(seeds),
        "runs_per_strategy": len(seeds),
        "total_strategy_runs": len(results),
        "seeds": list(seeds),
        "budget_actions": budget,
        "generator": {
            key: value
            for key, value in vars(generator_config).items()
            if key != "seed"
        },
        "observation": {
            **vars(observation_config),
            "top_ports": list(observation_config.top_ports),
        },
        "summary": summary,
        "budget_savings": budget_savings,
        "per_environment": [
            {
                "seed": result.seed,
                "strategy": result.strategy,
                "metrics": result.metrics,
            }
            for result in results
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run seeded BlindSpot simulator benchmarks.")
    parser.add_argument("--seed-start", type=int, default=42)
    parser.add_argument("--trials", type=int, default=30, help="number of distinct simulated environments")
    parser.add_argument("--budget", type=int, default=100, help="ReconAction budget per strategy run")
    parser.add_argument("--hosts", type=int, default=25)
    parser.add_argument("--subnets", type=int, default=4)
    parser.add_argument("--subnet-prefix", type=int, default=26)
    args = parser.parse_args()
    if args.seed_start < 0:
        parser.error("--seed-start must be non-negative")
    if args.trials < 1:
        parser.error("--trials must be positive")
    if args.budget < 1:
        parser.error("--budget must be positive")

    seeds = tuple(range(args.seed_start, args.seed_start + args.trials))
    generator_config = GeneratorConfig(
        seed=args.seed_start,
        num_hosts=args.hosts,
        num_subnets=args.subnets,
        subnet_prefix=args.subnet_prefix,
    )
    observation_config = ObservationConfig()
    results = run_benchmark(
        seeds=seeds,
        budgets=(args.budget,),
        generator_configs=(generator_config,),
        observation_config=observation_config,
    )
    print(json.dumps(
        _cli_report(
            results,
            seeds=seeds,
            budget=args.budget,
            generator_config=generator_config,
            observation_config=observation_config,
        ),
        indent=2,
        sort_keys=True,
    ))


if __name__ == "__main__":
    main()
