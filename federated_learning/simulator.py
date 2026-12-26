"""SHEN Federated Learning Simulator.

Executes end-to-end multi-round Federated Averaging across simulated AWS, Azure,
and GCP tenants. Evaluates convergence, benchmarks against a centralized baseline,
and logs metrics to the SHEN database.
"""
from __future__ import annotations
import argparse
import logging
from pathlib import Path
from typing import Any
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from ml.features import FEATURE_COLUMNS, event_to_features
from ml.model import ThreatNeuralNet
from federated_learning.client import TenantFLClient
from federated_learning.server import FederatedCoordinator

logger = logging.getLogger("shen.federated")

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
TEST_DATA = DATA_DIR / "processed" / "test_events.csv"
GLOBAL_CHECKPOINT = BASE_DIR / "ml" / "checkpoints" / "global_model.json"


def _build_clients_from_db() -> tuple[list[TenantFLClient], np.ndarray, np.ndarray]:
    """Construct tenant-isolated FL clients from real DB events when CSV datasets are absent.

    Each tenant loads strictly its own rows. A held-out evaluation split is combined solely from
    each tenant's local validation partition to compute genuine FedAvg evaluation metrics.
    """
    from database.db import get_events
    clients: list[TenantFLClient] = []
    val_Xs: list[np.ndarray] = []
    val_ys: list[np.ndarray] = []

    for tid in ["T001", "T002", "T003"]:
        events = get_events(limit=500, tenant_id=tid)
        if len(events) < 4:
            continue
        feats = []
        labels = []
        for ev in events:
            raw = ev.get("raw_json") if isinstance(ev.get("raw_json"), dict) else ev
            feats.append(event_to_features(raw))
            gt = ev.get("ground_truth")
            labels.append(int(gt) if gt is not None else int(ev.get("is_suspicious", 0)))
        X_arr = np.asarray(feats, dtype="float32")
        y_arr = np.asarray(labels, dtype="int64")
        try:
            client = TenantFLClient(tenant_id=tid, X=X_arr, y=y_arr)
            clients.append(client)
            val_Xs.append(client.X_val)
            val_ys.append(client.y_val)
        except Exception as exc:
            logger.debug("Skipping FL client %s: %s", tid, exc)

    if val_Xs:
        return clients, np.vstack(val_Xs), np.concatenate(val_ys)
    return clients, np.empty((0, len(FEATURE_COLUMNS)), dtype="float32"), np.empty((0,), dtype="int64")


def run_centralized_baseline(epochs: int = 15) -> dict[str, float]:
    """Train a centralized model on pooled data from all tenants as a benchmark."""
    print("\n--- Running Centralized Baseline (Pooled Datasets) ---")
    dfs = []
    for tid in ["tenant_aws", "tenant_azure", "tenant_gcp"]:
        p = DATA_DIR / tid / "events.csv"
        if p.exists():
            dfs.append(pd.read_csv(p))

    if not dfs:
        raise FileNotFoundError("Tenant datasets not found.")

    pooled = pd.concat(dfs, ignore_index=True)
    X = pooled[FEATURE_COLUMNS].astype("float32").values
    y = pooled["label"].astype("int64").values

    X_train, _, y_train, _ = train_test_split(X, y, test_size=0.1, random_state=42, stratify=y)

    model = ThreatNeuralNet(input_dim=len(FEATURE_COLUMNS), seed=42)
    for epoch in range(epochs):
        model.train_epoch(X_train, y_train, lr=0.005, batch_size=32)

    # Test on held-out test data
    test_df = pd.read_csv(TEST_DATA)
    X_test = test_df[FEATURE_COLUMNS].astype("float32").values
    y_test = test_df["label"].astype("int64").values

    metrics = model.evaluate(X_test, y_test)
    print(f"Centralized Benchmark -> Acc: {metrics['accuracy']:.4f}, F1: {metrics['f1']:.4f}, Loss: {metrics['loss']:.4f}")
    return metrics


def run_federated_simulation(
    rounds: int = 5,
    local_epochs: int = 3,
    lr: float = 0.005,
    start_round: int | None = None,
    include_baseline: bool = True,
) -> dict[str, Any]:
    """Run privacy-preserving weighted FedAvg rounds across AWS, Azure, and GCP tenants.

    Uses isolated CSV tenant datasets when present; otherwise falls back honestly to each
    tenant's recorded telemetry in the SHEN database. Never trains on random noise or
    fabricates metrics when insufficient data is available.
    """
    from database.db import get_federated_rounds

    existing_rounds = get_federated_rounds()
    next_round_start = start_round if start_round is not None else ((existing_rounds[-1]["round_id"] + 1) if existing_rounds else 1)

    csv_paths = [
        ("T001", DATA_DIR / "tenant_aws" / "events.csv"),
        ("T002", DATA_DIR / "tenant_azure" / "events.csv"),
        ("T003", DATA_DIR / "tenant_gcp" / "events.csv"),
    ]
    has_csv_data = all(p.exists() for _, p in csv_paths)

    data_source = "tenant_csv_datasets"
    if has_csv_data:
        clients = [TenantFLClient(tid, path) for tid, path in csv_paths]
        coordinator = FederatedCoordinator(
            test_data_path=TEST_DATA if TEST_DATA.exists() else None,
            checkpoint_path=GLOBAL_CHECKPOINT,
            load_existing=next_round_start > 1,
        )
    else:
        data_source = "tenant_live_telemetry_db"
        clients, X_val_eval, y_val_eval = _build_clients_from_db()
        if len(clients) < 2 or len(X_val_eval) == 0:
            return {
                "status": "insufficient_data",
                "data_source": data_source,
                "message": "Insufficient tenant-isolated telemetry (need >= 2 clouds with >= 4 events each) to run a genuine FedAvg round.",
                "rounds": [],
                "final_federated": None,
                "centralized_baseline": None,
            }
        coordinator = FederatedCoordinator(
            checkpoint_path=GLOBAL_CHECKPOINT,
            X_test=X_val_eval,
            y_test=y_val_eval,
            load_existing=next_round_start > 1,
        )

    history = []

    for offset in range(rounds):
        round_idx = next_round_start + offset
        global_params = coordinator.get_global_parameters()
        client_updates = []

        for client in clients:
            # 1. Distribute global model to client
            client.set_parameters(global_params)
            # 2. Local training on private tenant data
            update = client.fit(epochs=local_epochs, lr=lr)
            client_updates.append(update)
            logger.info(
                "FL Round %s [%s] samples=%s loss=%.4f val_acc=%.4f",
                round_idx, client.tenant_id, update["num_samples"], update["train_loss"], update["val_accuracy"],
            )

        # 3. Federated Averaging aggregation
        coordinator.aggregate_fedavg(client_updates)

        # 4. Evaluate updated global model on held-out validation set
        metrics = coordinator.evaluate_global()

        note_source = "CSV" if has_csv_data else "live DB telemetry"
        coordinator.log_round(
            round_id=round_idx,
            num_clients=len(clients),
            metrics=metrics,
            notes=f"Weighted FedAvg ({len(clients)} tenants, {note_source})",
        )

        history.append({
            "round": round_idx,
            "round_id": round_idx,
            "participating_clients": len(clients),
            "accuracy": metrics["accuracy"],
            "f1": metrics["f1"],
            "precision": metrics["precision"],
            "recall": metrics["recall"],
            "loss": round(float(metrics["loss"]), 4),
            "data_source": data_source,
        })

    # Persist updated global model checkpoint only when trained on full CSV datasets or a
    # sufficiently large, balanced two-class live telemetry validation split.
    # This prevents tiny or single-class online simulation bursts (e.g. Normal Ops runs)
    # from collapsing the production ThreatMLP checkpoint.
    final_metrics = history[-1] if history else None
    should_promote_checkpoint = has_csv_data
    if not should_promote_checkpoint and final_metrics is not None:
        has_both_classes = len(np.unique(y_val_eval)) >= 2
        enough_samples = len(y_val_eval) >= 20
        healthy_quality = final_metrics["f1"] >= 0.70 and final_metrics["accuracy"] >= 0.80
        should_promote_checkpoint = has_both_classes and enough_samples and healthy_quality

    if should_promote_checkpoint:
        coordinator.save_checkpoint()
        try:
            from monitoring.collector import invalidate_model_cache
            invalidate_model_cache()
        except Exception:
            pass
    else:
        logger.info(
            "FL round logged without overwriting global checkpoint (source=%s, val_samples=%d, f1=%s).",
            data_source,
            len(coordinator.y_test),
            final_metrics["f1"] if final_metrics else None,
        )

    baseline_metrics = None
    if include_baseline and has_csv_data and TEST_DATA.exists():
        try:
            baseline_metrics = run_centralized_baseline()
        except Exception as exc:
            logger.warning("Centralized baseline benchmark skipped: %s", exc)

    return {
        "status": "completed",
        "data_source": data_source,
        "rounds": history,
        "final_federated": history[-1] if history else None,
        "centralized_baseline": baseline_metrics,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SHEN FL Simulation")
    parser.add_argument("--rounds", type=int, default=5, help="Number of FL rounds")
    parser.add_argument("--local-epochs", type=int, default=3, help="Epochs per client per round")
    args = parser.parse_args()

    run_federated_simulation(rounds=args.rounds, local_epochs=args.local_epochs)
