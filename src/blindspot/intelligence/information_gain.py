"""Entropy and expected information-gain estimators."""
from __future__ import annotations

import ipaddress
import math
from collections.abc import Mapping

from blindspot.core.models import PortState
from blindspot.intelligence.belief_model import HostBelief, PortBelief, ServiceBelief


def entropy(probabilities: Mapping[object, float]) -> float:
    total = sum(probabilities.values())
    if not math.isclose(total, 1.0, rel_tol=1e-9, abs_tol=1e-9):
        raise ValueError("probabilities must sum to 1")
    value = 0.0
    for probability in probabilities.values():
        if probability < 0.0 or probability > 1.0:
            raise ValueError("probabilities must be within [0, 1]")
        if probability > 0.0:
            value -= probability * math.log2(probability)
    return value


def host_discovery_information_gain(
    belief: HostBelief,
    *,
    ping_miss_rate: float,
) -> float:
    return host_joint_information_gain(belief, ping_miss_rate)


def host_joint_information_gain(belief: HostBelief, ping_miss_rate: float) -> float:
    if not 0.0 <= ping_miss_rate <= 1.0:
        raise ValueError("ping_miss_rate must be within [0, 1]")
    existence_entropy = entropy({
        True: belief.existence_probability,
        False: 1.0 - belief.existence_probability,
    })
    reachability_entropy = entropy({
        True: belief.reachability_probability,
        False: 1.0 - belief.reachability_probability,
    })
    weighted = belief.existence_probability * (
        belief.reachability_probability
        * (1.0 - ping_miss_rate)
        + (1.0 - belief.reachability_probability)
    )
    observation_entropy = entropy({
        True: weighted,
        False: 1.0 - weighted,
    })
    return existence_entropy + reachability_entropy - observation_entropy


def port_scan_information_gain(belief: PortBelief) -> float:
    if belief.confirmed_state is not None:
        return 0.0
    return entropy({state: probability for state, probability in belief.probabilities})


def service_identification_information_gain(
    port_belief: PortBelief,
    service_belief: ServiceBelief,
) -> float:
    if port_belief.confirmed_state is not PortState.OPEN or service_belief.confirmed:
        return 0.0
    probabilities = dict(port_belief.probabilities)
    open_probability = probabilities.get(PortState.OPEN, 0.0)
    return open_probability * entropy({
        outcome: probability for outcome, probability in service_belief.probabilities
    })


def subnet_exploration_information_gain(
    cidr: str,
    host_beliefs: Mapping[str, HostBelief],
    *,
    ping_miss_rate: float,
) -> float:
    network = ipaddress.ip_network(cidr, strict=True)
    if not isinstance(network, ipaddress.IPv4Network):
        raise ValueError("subnet exploration currently supports IPv4 scopes only")
    total = 0.0
    for address in network.hosts():
        ip = str(address)
        if ip in host_beliefs:
            total += host_discovery_information_gain(
                host_beliefs[ip], ping_miss_rate=ping_miss_rate
            )
    return total
