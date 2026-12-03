"""Orchestrates adaptive actions through the discovery engine."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from blindspot.core.models import ReconAction
from blindspot.discovery.discovery_engine import ActionRecord, DiscoveryEngine, addresses_in_scope
from blindspot.intelligence.action_selector import ActionCandidate, InformationGainSelector
from blindspot.intelligence.belief_model import BeliefModel
from blindspot.intelligence.contextual_bandit import BanditContext, ContextualBandit


class DecisionStore(Protocol):
    def record_decision(
        self,
        experiment_id: str,
        strategy: str,
        context: dict[str, float | int],
        candidate: ActionCandidate,
        record: ActionRecord,
        uncertainty_before: float,
        uncertainty_after: float,
        beliefs: BeliefModel,
        actual_information_gain: float,
    ) -> None: ...


@dataclass(frozen=True)
class DecisionRecord:
    candidate: ActionCandidate
    context: BanditContext
    actual_information_gain: float
    action_record: ActionRecord


class AdaptiveController:
    def __init__(
        self,
        engine: DiscoveryEngine,
        beliefs: BeliefModel,
        selector: InformationGainSelector,
        *,
        strategy_name: str,
        bandit: ContextualBandit | None = None,
        store: DecisionStore | None = None,
        experiment_id: str | None = None,
    ) -> None:
        if tuple(sorted(engine.scope)) != beliefs.scope:
            raise ValueError("belief model scope must match discovery engine scope")
        if not strategy_name:
            raise ValueError("strategy_name must not be empty")
        if store is not None and not experiment_id:
            raise ValueError("experiment_id is required when a store is configured")
        self.__engine = engine
        self.__beliefs = beliefs
        self.__selector = selector
        self.__strategy_name = strategy_name
        self.__bandit = bandit
        self.__store = store
        self.__experiment_id = experiment_id
        self.__decisions: list[DecisionRecord] = []
        for record in engine.history:
            beliefs.update(record.action, record.observations)

    @property
    def engine(self) -> DiscoveryEngine:
        return self.__engine

    @property
    def beliefs(self) -> BeliefModel:
        return self.__beliefs

    @property
    def history(self) -> tuple[DecisionRecord, ...]:
        return tuple(self.__decisions)

    @property
    def latest_decision(self) -> DecisionRecord | None:
        return self.__decisions[-1] if self.__decisions else None

    def next_action(self) -> ActionCandidate | None:
        if self.__engine.budget_remaining == 0:
            return None
        candidates = self.__selector.candidates(
            self.__engine.scope,
            self.__engine.state,
            self.__beliefs,
        )
        if not candidates:
            return None
        if self.__bandit is None:
            return candidates[0]
        return self.__bandit.select(candidates, self.__context())

    def step(self) -> DecisionRecord | None:
        candidate = self.next_action()
        return self.__execute(candidate) if candidate is not None else None

    def execute_action(self, action: ReconAction) -> DecisionRecord:
        candidates = self.__selector.candidates(
            self.__engine.scope,
            self.__engine.state,
            self.__beliefs,
        )
        candidate = next((item for item in candidates if item.action == action), None)
        if candidate is None:
            raise ValueError("the requested action is not currently eligible")
        return self.__execute(candidate)

    def __execute(self, candidate: ActionCandidate) -> DecisionRecord:
        context = self.__context()
        before = self.__beliefs.uncertainty_bits()
        record = self.__engine.execute(candidate.action)
        self.__beliefs.update(candidate.action, record.observations)
        after = self.__beliefs.uncertainty_bits()
        actual_gain = max(0.0, before - after)
        decision = DecisionRecord(candidate, context, actual_gain, record)
        self.__decisions.append(decision)
        if self.__bandit is not None:
            reward = actual_gain / candidate.cost if candidate.cost else 0.0
            self.__bandit.update(context, candidate.action.action_type, reward)
        if self.__store is not None:
            self.__store.record_decision(
                self.__experiment_id or "",
                self.__strategy_name,
                context.to_dict(),
                candidate,
                record,
                before,
                after,
                self.__beliefs,
                actual_gain,
            )
        return decision

    def run(self, max_actions: int | None = None) -> tuple[DecisionRecord, ...]:
        if max_actions is not None and (isinstance(max_actions, bool) or not isinstance(max_actions, int) or max_actions < 0):
            raise ValueError("max_actions must be a non-negative integer or None")
        start = len(self.__decisions)
        while self.__engine.budget_remaining > 0 and (max_actions is None or len(self.__decisions) - start < max_actions):
            if self.step() is None:
                break
        return tuple(self.__decisions[start:])

    def __context(self) -> BanditContext:
        state = self.__engine.state
        total_addresses = len(addresses_in_scope(self.__engine.scope))
        discovered_fraction = len(state.discovered_hosts) / total_addresses if total_addresses else 0.0
        unexplored = sum(
            self.__beliefs.subnet_exploration_confidence(cidr) < 1.0
            for cidr in self.__engine.scope
        )
        return BanditContext(
            budget_fraction=(
                self.__engine.budget_remaining / self.__engine.budget_total
                if self.__engine.budget_total else 0.0
            ),
            discovered_fraction=discovered_fraction,
            remaining_candidate_hosts=len(state.unprobed_addresses),
            unexplored_subnets=unexplored,
            average_uncertainty_bits=self.__beliefs.average_host_uncertainty_bits(),
        )
