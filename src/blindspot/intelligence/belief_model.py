"""Agent-side beliefs updated only from reconnaissance evidence."""
from __future__ import annotations

import ipaddress
import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from blindspot.core.models import (
    ActionType,
    Observation,
    ObservationKind,
    PortState,
    ReconAction,
)
from blindspot.intelligence.bayesian_updater import BayesianUpdater


_PORT_PRIOR = {
    PortState.OPEN: 1 / 3,
    PortState.CLOSED: 1 / 3,
    PortState.FILTERED: 1 / 3,
}


def _probability(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite probability")
    value = float(value)
    if not math.isfinite(value) or not 0.0 <= value <= 1.0:
        raise ValueError(f"{name} must be within [0, 1]")
    return value


@dataclass(frozen=True)
class HostBelief:
    existence_probability: float
    reachability_probability: float
    existence_confirmed: bool | None = None
    reachability_confirmed: bool | None = None


@dataclass(frozen=True)
class PortBelief:
    probabilities: tuple[tuple[PortState, float], ...]
    confirmed_state: PortState | None = None


@dataclass(frozen=True)
class ServiceBelief:
    probabilities: tuple[tuple[str | None, float], ...]
    confirmed_service: str | None = None
    confirmed: bool = False


class BeliefModel:
    def __init__(
        self,
        scope: Iterable[str],
        host_existence_prior: float = 0.5,
        reachability_prior: float = 0.5,
        port_priors: Mapping[int, Mapping[PortState, float]] | None = None,
        service_priors: Mapping[tuple[str, int], Mapping[str | None, float]] | None = None,
        updater: type[BayesianUpdater] = BayesianUpdater,
    ) -> None:
        self.__existence_prior = _probability("host_existence_prior", host_existence_prior)
        self.__reachability_prior = _probability("reachability_prior", reachability_prior)
        self.__updater = updater
        self.__networks: dict[str, ipaddress.IPv4Network | ipaddress.IPv6Network] = {}
        self.__addresses: set[str] = set()
        for cidr in scope:
            network = ipaddress.ip_network(cidr, strict=True)
            if str(network) in self.__networks:
                raise ValueError("duplicate scope range")
            self.__networks[str(network)] = network
            self.__addresses.update(str(address) for address in network.hosts())
        if not self.__networks:
            raise ValueError("scope must contain at least one network")
        self.__hosts = {
            address: HostBelief(self.__existence_prior, self.__reachability_prior)
            for address in self.__addresses
        }
        self.__checked_addresses: set[str] = set()
        self.__ports: dict[tuple[str, int], dict[PortState, float]] = {}
        self.__confirmed_port_states: dict[tuple[str, int], PortState] = {}
        if port_priors:
            for port, distribution in port_priors.items():
                self.__check_port(port)
                normalised = self.__updater.update_categorical(
                    distribution,
                    {state: 1.0 for state in distribution},
                )
                if set(normalised) != set(PortState):
                    raise ValueError("port prior must include open, closed and filtered")
                for ip in self.__addresses:
                    self.__ports[(ip, port)] = normalised.copy()
        self.__service_probabilities: dict[tuple[str, int], dict[str | None, float]] = {}
        self.__confirmed_services: dict[tuple[str, int], str | None] = {}
        if service_priors:
            for key, distribution in service_priors.items():
                ip, port = key
                self.__check_ip(ip)
                self.__check_port(port)
                normalised = self.__updater.update_categorical(
                    distribution, {outcome: 1.0 for outcome in distribution}
                )
                self.__service_probabilities[key] = normalised
        self.__confirmed_links: set[tuple[str, str, str]] = set()
        self.__link_probabilities: dict[tuple[str, str, str], float] = {}

    @property
    def scope(self) -> tuple[str, ...]:
        return tuple(sorted(self.__networks))

    @property
    def checked_addresses(self) -> frozenset[str]:
        return frozenset(self.__checked_addresses)

    def host_belief(self, ip: str) -> HostBelief:
        self.__check_ip(ip)
        return self.__hosts[ip]

    def host_beliefs(self) -> dict[str, HostBelief]:
        return dict(self.__hosts)

    def port_belief(self, ip: str, port: int) -> PortBelief | None:
        self.__check_ip(ip)
        self.__check_port(port)
        probabilities = self.__ports.get((ip, port))
        if probabilities is None:
            return None
        return PortBelief(
            tuple((state, probabilities[state]) for state in PortState),
            self.__confirmed_port_states.get((ip, port)),
        )

    def service_belief(self, ip: str, port: int) -> ServiceBelief | None:
        self.__check_ip(ip)
        self.__check_port(port)
        probabilities = self.__service_probabilities.get((ip, port))
        if probabilities is None:
            return None
        key = (ip, port)
        return ServiceBelief(
            tuple(probabilities.items()),
            self.__confirmed_services.get(key),
            key in self.__confirmed_services,
        )

    def subnet_exploration_confidence(self, cidr: str) -> float:
        network = self.__network(cidr)
        addresses = {str(address) for address in network.hosts()}
        if not addresses:
            return 0.0
        return len(addresses & self.__checked_addresses) / len(addresses)

    def uncertainty_bits(self) -> float:
        from blindspot.intelligence.information_gain import entropy

        uncertainty = 0.0
        for belief in self.__hosts.values():
            uncertainty += entropy({True: belief.existence_probability, False: 1 - belief.existence_probability})
            uncertainty += entropy({True: belief.reachability_probability, False: 1 - belief.reachability_probability})
        uncertainty += sum(entropy(probabilities) for probabilities in self.__ports.values())
        for key, probabilities in self.__service_probabilities.items():
            port_probabilities = self.__ports.get(key, _PORT_PRIOR)
            uncertainty += port_probabilities.get(PortState.OPEN, 0.0) * entropy(probabilities)
        uncertainty += sum(
            entropy({True: probability, False: 1 - probability})
            for probability in self.__link_probabilities.values()
        )
        return uncertainty

    def average_host_uncertainty_bits(self) -> float:
        if not self.__hosts:
            return 0.0
        from blindspot.intelligence.information_gain import entropy
        total = sum(
            entropy({True: belief.existence_probability, False: 1 - belief.existence_probability})
            + entropy({True: belief.reachability_probability, False: 1 - belief.reachability_probability})
            for belief in self.__hosts.values()
        )
        return total / len(self.__hosts)

    def snapshot(self) -> dict[str, object]:
        return {
            "hosts": {
                ip: {
                    "existence_probability": belief.existence_probability,
                    "reachability_probability": belief.reachability_probability,
                    "existence_confirmed": belief.existence_confirmed,
                    "reachability_confirmed": belief.reachability_confirmed,
                }
                for ip, belief in sorted(self.__hosts.items())
            },
            "checked_addresses": sorted(self.__checked_addresses),
            "ports": {
                f"{ip}:{port}": {state.value: probability for state, probability in probabilities.items()}
                for (ip, port), probabilities in sorted(self.__ports.items())
            },
            "confirmed_port_states": {
                f"{ip}:{port}": state.value
                for (ip, port), state in sorted(self.__confirmed_port_states.items())
            },
            "services": {
                f"{ip}:{port}": {
                    "probabilities": [
                        {"service": service, "probability": probability}
                        for service, probability in probabilities.items()
                    ],
                    "confirmed_service": self.__confirmed_services.get((ip, port)),
                    "confirmed": (ip, port) in self.__confirmed_services,
                }
                for (ip, port), probabilities in sorted(self.__service_probabilities.items())
            },
            "links": [
                {"source": source, "target": target, "relation": relation, "probability": probability}
                for (source, target, relation), probability in sorted(self.__link_probabilities.items())
            ],
            "subnet_coverage": {
                cidr: self.subnet_exploration_confidence(cidr)
                for cidr in self.scope
            },
        }

    def link_probability(self, ip: str, peer_ip: str, relation: str) -> float:
        self.__check_ip(ip)
        self.__check_ip(peer_ip)
        if not relation:
            raise ValueError("relation must not be empty")
        key = (ip, peer_ip, relation)
        return self.__link_probabilities.setdefault(key, 0.5)

    def update(self, action: ReconAction, observations: Iterable[Observation]) -> None:
        observations = tuple(observations)
        action_network = self.__network(action.target) if action.action_type is ActionType.SUBNET_EXPLORE else None
        if action_network is None:
            self.__check_ip(action.target)
        if action.port is not None:
            self.__check_port(action.port)
        for observation in observations:
            if observation.action_type is not action.action_type:
                raise ValueError("observation action type does not match the action")
            self.__check_ip(observation.ip)
            if action_network is not None and ipaddress.ip_address(observation.ip) not in action_network:
                raise ValueError("observation is outside the explored subnet")
            if observation.peer_ip:
                self.__check_ip(observation.peer_ip)
        if action_network is not None:
            self.__checked_addresses.update(str(address) for address in action_network.hosts())
        for observation in observations:
            self.__apply_observation(observation)

    def __apply_observation(self, observation: Observation) -> None:
        ip = observation.ip
        host = self.__hosts[ip]
        if observation.kind is ObservationKind.HOST:
            if observation.responded is True:
                existence = self.__updater.update_binary(host.existence_probability, likelihood_if_true=1.0, likelihood_if_false=0.0)
                reachability = self.__updater.update_binary(host.reachability_probability, likelihood_if_true=1.0, likelihood_if_false=0.0)
                self.__hosts[ip] = HostBelief(existence, reachability, True, True)
            self.__checked_addresses.add(ip)
            return
        if observation.kind in (ObservationKind.PORT, ObservationKind.SERVICE):
            if observation.port is None or observation.port_state is None:
                return
            key = (ip, observation.port)
            prior = self.__ports.get(key, dict(_PORT_PRIOR))
            likelihoods = {state: float(state is observation.port_state) for state in PortState}
            posterior = self.__updater.update_categorical(prior, likelihoods)
            updated_host = host
            if observation.port_state in (PortState.OPEN, PortState.CLOSED):
                existence = self.__updater.update_binary(host.existence_probability, likelihood_if_true=1.0, likelihood_if_false=0.0)
                reachability = self.__updater.update_binary(host.reachability_probability, likelihood_if_true=1.0, likelihood_if_false=0.0)
                updated_host = HostBelief(existence, reachability, True, True)
            updated_services = None
            service_value = observation.service_name
            has_service_evidence = False
            if observation.kind is ObservationKind.SERVICE:
                has_service_evidence = service_value is not None or observation.port_state is PortState.CLOSED
                if has_service_evidence:
                    prior_services = self.__service_probabilities.get(key)
                    if prior_services is None:
                        updated_services = {service_value: 1.0}
                    else:
                        likelihoods = {candidate: float(candidate == service_value) for candidate in prior_services}
                        updated_services = self.__updater.update_categorical(prior_services, likelihoods)
            self.__ports[key] = posterior
            self.__confirmed_port_states[key] = observation.port_state
            self.__hosts[ip] = updated_host
            if has_service_evidence and updated_services is not None:
                self.__service_probabilities[key] = updated_services
                self.__confirmed_services[key] = service_value
            return
        if observation.kind is ObservationKind.LINK and observation.peer_ip and observation.relation:
            key = (ip, observation.peer_ip, observation.relation)
            self.__confirmed_links.add(key)
            self.__link_probabilities[key] = 1.0

    def __network(self, cidr: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
        try:
            network = ipaddress.ip_network(cidr, strict=True)
        except ValueError as exc:
            raise ValueError(f"invalid or non-canonical subnet {cidr!r}") from exc
        if str(network) not in self.__networks:
            raise ValueError(f"{cidr} is outside the authorised scope")
        return self.__networks[str(network)]

    def __check_ip(self, ip: str) -> None:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError as exc:
            raise ValueError(f"invalid IP address {ip!r}") from exc
        if str(address) not in self.__addresses:
            raise ValueError(f"{ip} is outside the authorised scope")

    def __check_port(self, port: int) -> None:
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError(f"invalid port {port!r}")
