"""Reproducible epsilon-greedy contextual bandit."""
from __future__ import annotations

import math
import random
from dataclasses import dataclass

from blindspot.core.models import ActionType
from blindspot.intelligence.action_selector import ActionCandidate


@dataclass(frozen=True)
class BanditContext:
    budget_fraction: float
    discovered_fraction: float
    remaining_candidate_hosts: int
    unexplored_subnets: int
    average_uncertainty_bits: float

    def bucket(self) -> tuple[str, str]:
        budget = "low" if self.budget_fraction < 0.25 else "high"
        discovery = "early" if self.discovered_fraction < 0.5 else "late"
        return budget, discovery

    def to_dict(self) -> dict[str, float | int]:
        return {
            "budget_fraction": self.budget_fraction,
            "discovered_fraction": self.discovered_fraction,
            "remaining_candidate_hosts": self.remaining_candidate_hosts,
            "unexplored_subnets": self.unexplored_subnets,
            "average_uncertainty_bits": self.average_uncertainty_bits,
        }


class ContextualBandit:
    def __init__(self, *, epsilon: float = 0.1, seed: int = 0) -> None:
        if isinstance(epsilon, bool) or not isinstance(epsilon, (int, float)) or not math.isfinite(float(epsilon)) or not 0.0 <= epsilon <= 1.0:
            raise ValueError("epsilon must be within [0, 1]")
        if isinstance(seed, bool) or not isinstance(seed, int):
            raise ValueError("seed must be an integer")
        self.__epsilon = float(epsilon)
        self.__rng = random.Random(seed)
        self.__counts: dict[tuple[tuple[str, str], ActionType], int] = {}
        self.__values: dict[tuple[tuple[str, str], ActionType], float] = {}

    @property
    def epsilon(self) -> float:
        return self.__epsilon

    def select(self, candidates: tuple[ActionCandidate, ...], context: BanditContext) -> ActionCandidate | None:
        if not candidates:
            return None
        bucket = context.bucket()
        by_type: dict[ActionType, list[ActionCandidate]] = {}
        for candidate in candidates:
            by_type.setdefault(candidate.action.action_type, []).append(candidate)
        eligible = tuple(sorted(by_type, key=lambda action_type: action_type.value))
        if self.__rng.random() < self.__epsilon:
            action_type = self.__rng.choice(eligible)
        else:
            action_type = max(
                eligible,
                key=lambda action_type: (
                    self.__values.get((bucket, action_type), 0.0),
                    -eligible.index(action_type),
                ),
            )
        return max(
            by_type[action_type],
            key=lambda candidate: (
                candidate.score,
                candidate.expected_information_gain,
                candidate.action.target,
                candidate.action.port or 0,
            ),
        )

    def update(self, context: BanditContext, action_type: ActionType, reward: float) -> None:
        if isinstance(reward, bool) or not isinstance(reward, (int, float)) or not math.isfinite(float(reward)) or reward < 0:
            raise ValueError("reward must be finite and non-negative")
        key = (context.bucket(), action_type)
        count = self.__counts.get(key, 0) + 1
        old_value = self.__values.get(key, 0.0)
        self.__counts[key] = count
        self.__values[key] = old_value + (float(reward) - old_value) / count

    def estimates(self) -> dict[tuple[tuple[str, str], ActionType], tuple[int, float]]:
        return {key: (self.__counts[key], value) for key, value in self.__values.items()}
