# BlindSpot

Adaptive network reconnaissance under partial observability: a synthetic network
generator, a noisy observation model, and a budgeted discovery engine. The
dashboard uses plain HTML, CSS, and JavaScript with a small Python standard-library
server. It is a simulator and does not probe real networks.

BlindSpot is a synthetic network reconnaissance simulator. It uses a local HTML
dashboard and a standard-library Python HTTP server. It does not contact real
networks.

## Setup

```
pip install -r requirements.txt
```

## Launch the dashboard

From the project root, run:

```powershell
python app/dashboard.py
```

Open http://127.0.0.1:8000. Set a seed, network size, action budget, and strategy,
then click **Generate network**. Use **Run steps**, **Run to completion**, or
**Explore subnet**. The dashboard shows discovered hosts/services, confirmed
links, action history, and remaining budget. Stop the local server with Ctrl+C.

The server binds to loopback (`127.0.0.1`) and only serves the synthetic simulator;
it has no real-network scanning functionality.

## Tests

```powershell
python -m pytest
```

## Adaptive strategies

The dashboard includes greedy and cost-aware information gain, plus a contextual
epsilon-greedy bandit. Adaptive runs expose belief uncertainty, subnet coverage,
decision gains, and SQLite-persisted experiment evidence.

Seeded benchmark runs compare Fixed order, Random, greedy, cost-aware, and
contextual-bandit strategies on matched synthetic topologies.

The dashboard also shows measured results from 30 seeded synthetic networks;
benchmark methodology and the simulator-action budget caveat are documented in
`docs/month2_experiments.md`.

## Public demo deployment

The repository includes a Render Blueprint in `render.yaml`. GitHub Pages can
serve static files, but it cannot run this Python dashboard server; Render runs
the app while deploying its source from GitHub.

1. Sign in to Render and choose **New > Blueprint**.
2. Connect `DhruvPathak2406/BlindSpot` and deploy the detected `render.yaml`.
3. Open the public `onrender.com` URL shown for the service.

Each browser gets an isolated session that expires after one hour of inactivity.
Sessions and SQLite experiment history are held on the service's temporary disk,
so a service restart or redeploy resets them. The dashboard only simulates
synthetic networks and does not probe real systems.
