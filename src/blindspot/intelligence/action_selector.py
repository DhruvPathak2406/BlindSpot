"""Greedy and cost-aware action selection."""
from __future__ import annotations

import ipaddress
import math
from collections.abc import Mapping
from dataclasses import dataclass

from blindspot.core.config import DEFAULT_TOP_PORTS
from blindspot.core.models import ActionType, PortState, ReconAction
from blindspot.discovery.discovery_engine import DiscoveryState
from blindspot.intelligence.belief_model import BeliefModel, ServiceBelief
from blindspot.intelligence.information_gain import (
    host_discovery_information_gain,
    port_scan_information_gain,
    service_identification_information_gain,
    subnet_exploration_information_gain,
)


@dataclass(frozen=True)
class ActionCandidate:
    action: ReconAction
    expected_information_gain: float
    cost: float
    score: float


class InformationGainSelector:
    def __init__(
        self,
        *,
        cost_aware: bool = False,
        ping_miss_rate: float,
        top_ports: tuple[int, ...] = DEFAULT_TOP_PORTS,
        service_priors: Mapping[int, Mapping[str | None, float]] | None = None,
        minimum_information_gain: float = 0.0,
    ) -> None:
        self.__cost_aware = cost_aware
        if isinstance(ping_miss_rate, bool) or not isinstance(ping_miss_rate, (int, float)):
            raise ValueError("ping_miss_rate must be a finite probability")
        if not math.isfinite(float(ping_miss_rate)) or not 0.0 <= ping_miss_rate <= 1.0:
            raise ValueError("ping_miss_rate must be a finite probability")
        self.__ping_miss_rate = float(ping_miss_rate)
        if not top_ports or any(isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535 for port in top_ports):
            raise ValueError("top_ports must be non-empty valid port numbers")
        if len(set(top_ports)) != len(top_ports):
            raise ValueError("top_ports must not contain duplicates")
        self.__top_ports = top_ports
        self.__service_priors: dict[int, dict[str | None, float]] = {}
        if service_priors:
            for port, distribution in service_priors.items():
                if not distribution:
                    raise ValueError("service prior must not be empty")
                values: dict[str | None, float] = {}
                for service, probability in distribution.items():
                    if service is not None and (not isinstance(service, str) or not service):
                        raise ValueError("invalid service name")
                    if isinstance(probability, bool) or not isinstance(probability, (int, float)) or not math.isfinite(float(probability)):
                        raise ValueError("service prior probabilities must be finite")
                    values[service] = float(probability)
                total = sum(values.values())
                if not math.isclose(total, 1.0, rel_tol=1e-9, abs_tol=1e-9):
                    raise ValueError("service prior must sum to 1")
                self.__service_priors[port] = values
        if isinstance(minimum_information_gain, bool) or not isinstance(minimum_information_gain, (int, float)) or not math.isfinite(float(minimum_information_gain)):
            raise ValueError("minimum_information_gain must be finite")
        self.__minimum_information_gain = float(minimum_information_gain)

    @property
    def cost_aware(self) -> bool:
        return self.__cost_aware

    def candidates(
        self,
        scope: tuple[str, ...],
        state: DiscoveryState,
        beliefs: BeliefModel,
    ) -> tuple[ActionCandidate, ...]:
        if tuple(sorted(scope)) != beliefs.scope:
            raise ValueError("selector scope must match belief model scope")
        candidates: list[ActionCandidate] = []
        for ip in sorted(state.unprobed_addresses - beliefs.checked_addresses):
            gain = host_discovery_information_gain(
                beliefs.host_belief(ip),
                ping_miss_rate=self.__ping_miss_rate,
            )
            self.__add(candidates, ReconAction(ActionType.HOST_DISCOVERY, ip), gain, 1)
        for ip in sorted(state.discovered_hosts):
            scan = ReconAction(ActionType.PORT_SCAN, ip)
            if scan not in state.completed_actions:
                gain = 0.0
                for port in self.__top_ports:
                    port_belief = beliefs.port_belief(ip, port)
                    if port_belief is None:
                        gain += math.log2(len(PortState))
                    else:
                        gain += port_scan_information_gain(port_belief)
                self.__add(candidates, scan, gain, len(self.__top_ports))
            for port in self.__top_ports:
                port_belief = beliefs.port_belief(ip, port)
                if port_belief is None or port_belief.confirmed_state is not PortState.OPEN:
                    continue
                action = ReconAction(ActionType.SERVICE_ID, ip, port)
                if action in state.completed_actions:
                    continue
                service_belief = beliefs.service_belief(ip, port)
                if service_belief is None:
                    prior = self.__service_priors.get(port)
                    if prior is None:
                        continue
                    service_belief = ServiceBelief(tuple(prior.items()))
                gain = service_identification_information_gain(port_belief, service_belief)
                self.__add(candidates, action, gain, 1)
        for cidr in scope:
            action = ReconAction(ActionType.SUBNET_EXPLORE, cidr)
            if action in state.completed_actions or beliefs.subnet_exploration_confidence(cidr) >= 1.0:
                continue
            gain = subnet_exploration_information_gain(
                cidr,
                beliefs.host_beliefs(),
                ping_miss_rate=self.__ping_miss_rate,
            )
            network = ipaddress.ip_network(cidr, strict=True)
            cost = network.num_addresses if network.prefixlen >= 31 else network.num_addresses - 2
            self.__add(candidates, action, gain, cost)
        return tuple(sorted(candidates, key=lambda item: (
            -item.score,
            item.action.action_type.value,
            item.action.target,
            item.action.port or 0,
        )))

    def select(
        self,
        scope: tuple[str, ...],
        state: DiscoveryState,
        beliefs: BeliefModel,
        budget_remaining: int,
    ) -> ActionCandidate | None:
        if isinstance(budget_remaining, bool) or not isinstance(budget_remaining, int) or budget_remaining < 0:
            raise ValueError("budget_remaining must be a non-negative integer")
        if budget_remaining == 0:
            return None
        candidates = self.candidates(scope, state, beliefs)
        return candidates[0] if candidates else None

    def __add(
        self,
        candidates: list[ActionCandidate],
        action: ReconAction,
        gain: float,
        cost: float,
    ) -> None:
        if gain <= self.__minimum_information_gain or cost == 0:
            return
        score = gain / cost if self.__cost_aware else gain
        candidates.append(ActionCandidate(action, float(gain), float(cost), float(score)))


class GreedyInformationGainSelector(InformationGainSelector):
    def __init__(self, *, ping_miss_rate: float, top_ports=DEFAULT_TOP_PORTS, service_priors=None, minimum_information_gain=0.0):
        super().__init__(
            cost_aware=False,
            ping_miss_rate=ping_miss_rate,
            top_ports=top_ports,
            service_priors=service_priors,
            minimum_information_gain=minimum_information_gain,
        )


class CostAwareInformationGainSelector(InformationGainSelector):
    def __init__(self, *, ping_miss_rate: float, top_ports=DEFAULT_TOP_PORTS, service_priors=None, minimum_information_gain=0.0):
        super().__init__(
            cost_aware=True,
            ping_miss_rate=ping_miss_rate,
            top_ports=top_ports,
            service_priors=service_priors,
            minimum_information_gain=minimum_information_gain,
        )
