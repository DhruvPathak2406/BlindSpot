"""Local web dashboard for the synthetic BlindSpot network simulator."""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, TypedDict
from urllib.parse import urlparse

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from blindspot.core.config import GeneratorConfig, ObservationConfig
from blindspot.core.models import ActionType, PortState, ReconAction
from blindspot.discovery.discovery_engine import (
    BudgetExceededError,
    DiscoveryEngine,
    DiscoveryStrategy,
    FixedOrderStrategy,
    RandomDiscoveryStrategy,
)
from blindspot.experiments.benchmark import run_benchmark
from blindspot.experiments.storage import SQLiteExperimentStore
from blindspot.intelligence.action_selector import (
    CostAwareInformationGainSelector,
    GreedyInformationGainSelector,
)
from blindspot.intelligence.adaptive_controller import AdaptiveController
from blindspot.intelligence.belief_model import BeliefModel
from blindspot.intelligence.contextual_bandit import ContextualBandit
from blindspot.simulator.network_generator import generate_network
from blindspot.simulator.observation_model import InvalidActionError, ObservationModel
from blindspot.simulator.service import SERVICE_CATALOG

STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_REQUEST_BYTES = 16_384
MAX_ACTION_BUDGET = 500
MAX_BENCHMARK_COMBINATIONS = 6
SESSION_COOKIE = "blindspot_session"
SESSION_IDLE_SECONDS = 3600
MAX_ACTIVE_SESSIONS = 500
STRATEGIES = (
    "Fixed order",
    "Random",
    "Greedy information gain",
    "Cost-aware information gain",
    "Contextual bandit",
)
DATABASE_PATH = Path(__file__).resolve().parents[1] / "results" / "blindspot.sqlite"


class DashboardSession(TypedDict):
    engine: DiscoveryEngine
    strategy: DiscoveryStrategy | None
    strategy_name: str
    controller: AdaptiveController | None
    experiment_id: str | None


_sessions: dict[str, tuple[float, DashboardSession | None]] = {}
_session_lock = threading.Lock()


class SessionCapacityError(Exception):
    """Raised when the dashboard has reached its active-session limit."""


def build_session(
    config: GeneratorConfig,
    budget: int,
    strategy_name: str,
    store: SQLiteExperimentStore | None = None,
) -> DashboardSession:
    topology = generate_network(config)
    observation_config = ObservationConfig()
    model = ObservationModel(topology, observation_config, seed=config.seed)
    engine = DiscoveryEngine(model, budget)
    controller: AdaptiveController | None = None
    strategy: DiscoveryStrategy | None = None
    experiment_id: str | None = None
    if strategy_name == "Fixed order":
        strategy = FixedOrderStrategy()
    elif strategy_name == "Random":
        strategy = RandomDiscoveryStrategy(config.seed)
    elif strategy_name in (
        "Greedy information gain",
        "Cost-aware information gain",
        "Contextual bandit",
    ):
        service_by_port = {
            port: service
            for service, (port, _) in SERVICE_CATALOG.items()
            if port in observation_config.top_ports
        }
        addresses = engine.state.unprobed_addresses
        service_priors = {
            (ip, port): {service_by_port[port]: 0.5, None: 0.5}
            for ip in addresses
            for port in service_by_port
        }
        port_priors = {
            port: {PortState.OPEN: 1 / 3, PortState.CLOSED: 1 / 3, PortState.FILTERED: 1 / 3}
            for port in observation_config.top_ports
        }
        beliefs = BeliefModel(
            engine.scope,
            port_priors=port_priors,
            service_priors=service_priors,
        )
        selector_type = (
            CostAwareInformationGainSelector
            if strategy_name == "Cost-aware information gain"
            else GreedyInformationGainSelector
        )
        selector = selector_type(
            ping_miss_rate=observation_config.ping_miss_rate,
            top_ports=observation_config.top_ports,
            service_priors={
                port: {service: 0.5, None: 0.5}
                for port, service in service_by_port.items()
            },
        )
        if store is not None:
            experiment_id = store.start_experiment(
                strategy=strategy_name,
                seed=config.seed,
                budget=budget,
                config={
                    "num_hosts": config.num_hosts,
                    "num_subnets": config.num_subnets,
                    "subnet_prefix": config.subnet_prefix,
                    "top_ports": list(observation_config.top_ports),
                    "ping_miss_rate": observation_config.ping_miss_rate,
                },
            )
        controller = AdaptiveController(
            engine,
            beliefs,
            selector,
            strategy_name=strategy_name,
            bandit=ContextualBandit(seed=config.seed) if strategy_name == "Contextual bandit" else None,
            store=store,
            experiment_id=experiment_id,
        )
    else:
        raise ValueError(f"unsupported strategy: {strategy_name}")
    return {
        "engine": engine,
        "strategy": strategy,
        "strategy_name": strategy_name,
        "controller": controller,
        "experiment_id": experiment_id,
    }


def step(session: DashboardSession, max_actions: int | None) -> tuple[Any, ...]:
    controller = session["controller"]
    if controller is not None:
        return controller.run(max_actions)
    strategy = session["strategy"]
    if strategy is None:
        raise RuntimeError("session has no strategy")
    return session["engine"].run(strategy, max_actions=max_actions)


def explore(session: DashboardSession, subnet: str) -> None:
    action = ReconAction(ActionType.SUBNET_EXPLORE, subnet)
    controller = session["controller"]
    if controller is not None:
        controller.execute_action(action)
    else:
        session["engine"].execute(action)


def session_state(session: DashboardSession | None) -> dict[str, object] | None:
    if session is None:
        return None
    engine = session["engine"]
    state = engine.state
    os_map = dict(state.os_estimates)
    open_ports: dict[str, list[int]] = {}
    for ip, port, port_state in state.observed_ports:
        if port_state is PortState.OPEN:
            open_ports.setdefault(ip, []).append(port)
    hosts = [
        {"ip": ip, "osEstimate": os_map.get(ip, ""), "openPorts": sorted(open_ports.get(ip, []))}
        for ip in sorted(state.discovered_hosts)
    ]
    services = [
        {"ip": observation.ip, "port": observation.port, "service": observation.service_name,
         "version": observation.service_version or "(hidden)", "osHint": observation.os_hint or ""}
        for observation in state.services
    ]
    history = [
        {
            "sequence": record.sequence,
            "time": record.timestamp.strftime("%H:%M:%S"),
            "action": record.action.action_type.value,
            "target": record.action.target,
            "port": record.action.port,
            "observations": len(record.observations),
            "newHosts": len(record.newly_discovered_hosts),
            "newServices": len(record.newly_discovered_services),
            "budgetRemaining": record.budget_remaining,
        }
        for record in engine.history
    ]
    result: dict[str, object] = {
        "strategy": session["strategy_name"],
        "scope": list(engine.scope),
        "budgetTotal": engine.budget_total,
        "budgetRemaining": engine.budget_remaining,
        "budgetUsed": engine.budget_used,
        "hosts": hosts,
        "services": services,
        "links": [
            {"source": source, "target": target, "relation": relation}
            for source, target, relation in sorted(state.confirmed_links)
        ],
        "history": history,
    }
    controller = session["controller"]
    if controller is not None:
        result["uncertaintyBits"] = controller.beliefs.uncertainty_bits()
        result["subnetCoverage"] = {
            cidr: controller.beliefs.subnet_exploration_confidence(cidr)
            for cidr in engine.scope
        }
        checked = controller.beliefs.checked_addresses
        result["subnetCoverageCounts"] = {
            cidr: sum(address in checked for address in ipaddress.ip_network(cidr, strict=True).hosts())
            for cidr in engine.scope
        }
        result["beliefs"] = controller.beliefs.snapshot()
        decision = controller.latest_decision
        result["latestDecision"] = (
            {
                "action": decision.action_record.action.action_type.value,
                "target": decision.action_record.action.target,
                "port": decision.action_record.action.port,
                "expectedInformationGain": decision.candidate.expected_information_gain,
                "cost": decision.candidate.cost,
                "score": decision.candidate.score,
                "actualInformationGain": decision.actual_information_gain,
                "context": decision.context.to_dict(),
                "observations": [
                    observation.to_dict() for observation in decision.action_record.observations
                ],
            }
            if decision else None
        )
    return result


def _integer(payload: dict[str, object], key: str, default: int) -> int:
    value = payload.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{key} must be an integer")
    return value


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "BlindSpotDashboard/1.0"
    _pending_session_cookie: str | None = None

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/":
            self._serve_asset("index.html", "text/html; charset=utf-8")
        elif path == "/styles.css":
            self._serve_asset("styles.css", "text/css; charset=utf-8")
        elif path == "/dashboard.js":
            self._serve_asset("dashboard.js", "text/javascript; charset=utf-8")
        elif path == "/api/health":
            self._send_json(200, {"status": "ok", "mode": "simulation", "database": str(DATABASE_PATH)})
        elif path == "/api/state":
            try:
                session_id, _ = self._session_key(create=True)
            except SessionCapacityError as exc:
                self._send_json(503, {"error": str(exc)})
                return
            with _session_lock:
                session = _sessions[session_id][1]
                self._send_json(200, {"session": session_state(session)})
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        origin = self.headers.get("Origin")
        if origin and urlparse(origin).netloc != self.headers.get("Host"):
            self._send_json(403, {"error": "cross-origin requests are not allowed"})
            return
        try:
            payload = self._read_json()
            if path == "/api/generate":
                session_id, _ = self._session_key(create=True)
                self._generate(payload, session_id)
            elif path == "/api/run":
                session_id, _ = self._session_key(create=False)
                if session_id is None:
                    raise ValueError("generate a network before running reconnaissance")
                self._run(payload, session_id)
            elif path == "/api/explore":
                session_id, _ = self._session_key(create=False)
                if session_id is None:
                    raise ValueError("generate a network before exploring a subnet")
                self._explore(payload, session_id)
            elif path == "/api/benchmark":
                self._benchmark(payload)
            else:
                self._send_json(404, {"error": "not found"})
        except SessionCapacityError as exc:
            self._send_json(503, {"error": str(exc)})
        except (ValueError, InvalidActionError, BudgetExceededError) as exc:
            self._send_json(400, {"error": str(exc)})

    def _session_key(self, *, create: bool) -> tuple[str | None, bool]:
        session_id = None
        for item in self.headers.get("Cookie", "").split(";"):
            name, separator, value = item.strip().partition("=")
            if (
                separator
                and name == SESSION_COOKIE
                and re.fullmatch(r"[A-Za-z0-9_-]{20,128}", value)
            ):
                session_id = value
                break

        now = time.monotonic()
        with _session_lock:
            expired = [
                key for key, (last_seen, _) in _sessions.items()
                if now - last_seen > SESSION_IDLE_SECONDS
            ]
            for key in expired:
                del _sessions[key]

            if session_id is not None and session_id in _sessions:
                _, session = _sessions[session_id]
                _sessions[session_id] = (now, session)
                return session_id, False
            if not create:
                return None, False
            if len(_sessions) >= MAX_ACTIVE_SESSIONS:
                raise SessionCapacityError("dashboard is busy; try again later")

            session_id = secrets.token_urlsafe(32)
            _sessions[session_id] = (now, None)
            self._pending_session_cookie = session_id
            return session_id, True

    def _generate(self, payload: dict[str, object], session_id: str) -> None:
        seed = _integer(payload, "seed", 42)
        num_hosts = _integer(payload, "hosts", 25)
        num_subnets = _integer(payload, "subnets", 4)
        budget = _integer(payload, "budget", 100)
        strategy = payload.get("strategy", "Fixed order")
        if not isinstance(strategy, str):
            raise ValueError("strategy must be a string")
        if not 1 <= budget <= MAX_ACTION_BUDGET:
            raise ValueError(f"budget must be between 1 and {MAX_ACTION_BUDGET}")
        config = GeneratorConfig(seed=seed, num_hosts=num_hosts, num_subnets=num_subnets)
        with _session_lock:
            store = SQLiteExperimentStore(DATABASE_PATH) if strategy in STRATEGIES[2:] else None
            session = build_session(config, budget, strategy, store=store)
            _sessions[session_id] = (time.monotonic(), session)
            response = {"session": session_state(session)}
        self._send_json(200, response)

    def _run(self, payload: dict[str, object], session_id: str) -> None:
        steps = payload.get("steps")
        if steps is not None and (isinstance(steps, bool) or not isinstance(steps, int) or steps < 0):
            raise ValueError("steps must be a non-negative integer or null")
        if steps is not None and steps > MAX_ACTION_BUDGET:
            raise ValueError(f"steps must not exceed {MAX_ACTION_BUDGET}")
        with _session_lock:
            entry = _sessions.get(session_id)
            if entry is None or entry[1] is None:
                raise ValueError("generate a network before running reconnaissance")
            session = entry[1]
            step(session, steps)
            _sessions[session_id] = (time.monotonic(), session)
            response = {"session": session_state(session)}
        self._send_json(200, response)

    def _explore(self, payload: dict[str, object], session_id: str) -> None:
        subnet = payload.get("subnet")
        if not isinstance(subnet, str):
            raise ValueError("subnet must be a string")
        with _session_lock:
            entry = _sessions.get(session_id)
            if entry is None or entry[1] is None:
                raise ValueError("generate a network before exploring a subnet")
            session = entry[1]
            explore(session, subnet)
            _sessions[session_id] = (time.monotonic(), session)
            response = {"session": session_state(session)}
        self._send_json(200, response)

    def _benchmark(self, payload: dict[str, object]) -> None:
        seeds_value = payload.get("seeds", [42, 43, 44])
        budgets_value = payload.get("budgets", [50, 100])
        if (
            not isinstance(seeds_value, list)
            or not seeds_value
            or any(isinstance(seed, bool) or not isinstance(seed, int) or seed < 0 for seed in seeds_value)
        ):
            raise ValueError("seeds must be a non-empty list of non-negative integers")
        if (
            not isinstance(budgets_value, list)
            or not budgets_value
            or any(
                isinstance(budget, bool)
                or not isinstance(budget, int)
                or not 1 <= budget <= MAX_ACTION_BUDGET
                for budget in budgets_value
            )
        ):
            raise ValueError(f"budgets must be a non-empty list of integers from 1 to {MAX_ACTION_BUDGET}")
        if len(seeds_value) * len(budgets_value) > MAX_BENCHMARK_COMBINATIONS:
            raise ValueError(f"at most {MAX_BENCHMARK_COMBINATIONS} seed/budget combinations are allowed")
        num_hosts = _integer(payload, "hosts", 25)
        num_subnets = _integer(payload, "subnets", 4)
        config = GeneratorConfig(
            seed=seeds_value[0] if seeds_value else 42,
            num_hosts=num_hosts,
            num_subnets=num_subnets,
        )
        results = run_benchmark(
            seeds=seeds_value,
            budgets=budgets_value,
            generator_configs=(config,),
            store=SQLiteExperimentStore(DATABASE_PATH),
        )
        self._send_json(200, {"results": [
            {"strategy": result.strategy, "seed": result.seed, "budget": result.budget,
             "metrics": result.metrics, "config": result.config}
            for result in results
        ]})

    def _read_json(self) -> dict[str, object]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ValueError("invalid Content-Length header") from exc
        if length < 0 or length > MAX_REQUEST_BYTES:
            raise ValueError("request body is too large")
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("request body must be valid JSON") from exc
        if not isinstance(payload, dict):
            raise ValueError("request body must be a JSON object")
        return payload

    def _serve_asset(self, name: str, content_type: str) -> None:
        content = (STATIC_DIR / name).read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(content)

    def _send_json(self, status: int, value: dict[str, object]) -> None:
        content = json.dumps(value).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        if self._pending_session_cookie is not None:
            secure = "; Secure" if self.headers.get("X-Forwarded-Proto") == "https" else ""
            self.send_header(
                "Set-Cookie",
                f"{SESSION_COOKIE}={self._pending_session_cookie}; Path=/; "
                f"Max-Age={SESSION_IDLE_SECONDS}; HttpOnly; SameSite=Strict{secure}",
            )
            self._pending_session_cookie = None
        self.end_headers()
        self.wfile.write(content)

    def log_message(self, format: str, *args: object) -> None:
        print(f"{self.address_string()} - {format % args}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the local BlindSpot simulator dashboard.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    server = ThreadingHTTPServer((args.host, args.port), DashboardHandler)
    print(f"BlindSpot simulator dashboard: http://{args.host}:{args.port}")
    print("Simulation only; this server does not scan real networks.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping dashboard.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
