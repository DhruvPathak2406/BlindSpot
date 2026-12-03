"""Paired seeded strategy benchmarks."""
from __future__ import annotations

import uuid
from dataclasses import dataclass, replace
from typing import Iterable, Protocol

from blindspot.core.config import GeneratorConfig, ObservationConfig
from blindspot.core.models import PortState
from blindspot.discovery.discovery_engine import (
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
    metrics: dict[str, float | int]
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


def _metrics(topology: Topology, engine: DiscoveryEngine, information_gained: float) -> dict[str, float | int]:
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
    }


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
