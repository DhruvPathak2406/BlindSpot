"""Small Bayesian update helpers used by agent-side beliefs."""
from __future__ import annotations

import math
from collections.abc import Mapping
from typing import TypeVar


T = TypeVar("T")


def _probability(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite probability")
    probability = float(value)
    if not math.isfinite(probability) or not 0.0 <= probability <= 1.0:
        raise ValueError(f"{name} must be within [0, 1]")
    return probability


class BayesianUpdater:
    @staticmethod
    def update_binary(
        prior: float,
        *,
        likelihood_if_true: float,
        likelihood_if_false: float,
    ) -> float:
        prior = _probability("prior", prior)
        likelihood_if_true = _probability("likelihood_if_true", likelihood_if_true)
        likelihood_if_false = _probability("likelihood_if_false", likelihood_if_false)
        numerator = prior * likelihood_if_true
        denominator = numerator + (1.0 - prior) * likelihood_if_false
        if denominator == 0.0:
            raise ValueError("observation is impossible under the supplied model")
        return numerator / denominator

    @staticmethod
    def update_categorical(
        prior: Mapping[T, float],
        likelihood: Mapping[T, float],
    ) -> dict[T, float]:
        if not prior:
            raise ValueError("prior must not be empty")
        if set(prior) != set(likelihood):
            raise ValueError("prior and likelihood must have the same outcomes")

        weights: dict[T, float] = {}
        for outcome, probability in prior.items():
            prior_probability = _probability(f"prior {outcome}", probability)
            likelihood_probability = _probability(
                f"likelihood {outcome}", likelihood[outcome]
            )
            weights[outcome] = prior_probability * likelihood_probability
        total = sum(weights.values())
        if total == 0.0:
            raise ValueError("observation is impossible under the supplied model")
        posterior = {outcome: weight / total for outcome, weight in weights.items()}
        if not math.isclose(sum(posterior.values()), 1.0, rel_tol=1e-9, abs_tol=1e-9):
            raise ValueError("posterior probabilities must sum to 1")
        return posterior
