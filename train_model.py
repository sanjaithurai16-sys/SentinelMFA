"""Train and compare Scikit-learn models for SentinelMFA v2 Login Risk Detection.

Compares:
  1. RandomForestClassifier (primary deployed pipeline)
  2. GradientBoostingClassifier (ensemble comparison)
  3. LogisticRegression (linear baseline comparison)
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from ml.generate_dataset import generate_dataset

FEATURE_COLUMNS = [
    "login_hour",
    "is_unusual_hour",
    "is_new_device",
    "is_new_ip",
    "is_new_location",
    "failed_attempts_recent",
    "ip_change_count_24h",
    "time_since_last_login_hours",
    "is_rapid_retry",
]

FEATURE_LABELS = {
    "login_hour": "Login Hour (0–23)",
    "is_unusual_hour": "Unusual Login Hour",
    "is_new_device": "New / Unseen Device",
    "is_new_ip": "New / Changed IP Address",
    "is_new_location": "Unusual Login Location",
    "failed_attempts_recent": "Recent Failed Attempts",
    "ip_change_count_24h": "IP Changes (Last 24h)",
    "time_since_last_login_hours": "Hours Since Last Login",
    "is_rapid_retry": "Rapid Retry After Failure",
}

CLASS_NAMES = ["Low Risk", "Medium Risk", "High Risk"]


def train_and_save(
    dataset_path: Path | None = None,
    model_path: Path | None = None,
    metrics_path: Path | None = None,
) -> dict[str, Any]:
    ml_dir = Path(__file__).resolve().parent
    dataset_path = dataset_path or (ml_dir / "login_risk_dataset.csv")
    model_path = model_path or (ml_dir / "risk_model.joblib")
    metrics_path = metrics_path or (ml_dir / "model_metrics.json")

    df = generate_dataset(dataset_path)
    X = df[FEATURE_COLUMNS].astype(float)
    y = df["risk_label"].astype(int)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    rf_pipeline = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", RandomForestClassifier(
            n_estimators=220,
            max_depth=13,
            min_samples_leaf=3,
            class_weight="balanced",
            random_state=42,
        )),
    ])
    rf_pipeline.fit(X_train, y_train)
    rf_pred = rf_pipeline.predict(X_test)

    gb_pipeline = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", GradientBoostingClassifier(random_state=42)),
    ])
    gb_pipeline.fit(X_train, y_train)
    gb_pred = gb_pipeline.predict(X_test)

    lr_pipeline = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", LogisticRegression(max_iter=1000, random_state=42)),
    ])
    lr_pipeline.fit(X_train, y_train)
    lr_pred = lr_pipeline.predict(X_test)

    low_risk_df = X_train[y_train == 0]
    baseline_values: dict[str, float] = {
        col: float(np.median(low_risk_df[col])) for col in FEATURE_COLUMNS
    }
    baseline_values.update({
        "login_hour": 14.0,
        "is_unusual_hour": 0.0,
        "is_new_device": 0.0,
        "is_new_ip": 0.0,
        "is_new_location": 0.0,
        "failed_attempts_recent": 0.0,
        "ip_change_count_24h": 1.0,
        "is_rapid_retry": 0.0,
    })

    rf_clf: RandomForestClassifier = rf_pipeline.named_steps["clf"]
    importances = [
        {
            "feature": col,
            "label": FEATURE_LABELS[col],
            "importance": round(float(imp), 4),
            "importance_pct": round(float(imp) * 100, 1),
        }
        for col, imp in zip(FEATURE_COLUMNS, rf_clf.feature_importances_)
    ]
    importances.sort(key=lambda item: item["importance"], reverse=True)

    cm = confusion_matrix(y_test, rf_pred, labels=[0, 1, 2]).tolist()
    class_counts = {CLASS_NAMES[i]: int((y == i).sum()) for i in range(len(CLASS_NAMES))}

    metrics: dict[str, Any] = {
        "model_name": "RandomForestClassifier (Scikit-learn)",
        "baseline_model_name": "LogisticRegression (Scikit-learn)",
        "comparison_models": [
            {
                "name": "RandomForestClassifier (Deployed)",
                "accuracy": round(float(accuracy_score(y_test, rf_pred)), 4),
                "f1_weighted": round(float(f1_score(y_test, rf_pred, average="weighted", zero_division=0)), 4),
            },
            {
                "name": "GradientBoostingClassifier",
                "accuracy": round(float(accuracy_score(y_test, gb_pred)), 4),
                "f1_weighted": round(float(f1_score(y_test, gb_pred, average="weighted", zero_division=0)), 4),
            },
            {
                "name": "LogisticRegression (Baseline)",
                "accuracy": round(float(accuracy_score(y_test, lr_pred)), 4),
                "f1_weighted": round(float(f1_score(y_test, lr_pred, average="weighted", zero_division=0)), 4),
            },
        ],
        "dataset_path": "ml/login_risk_dataset.csv",
        "dataset_note": "Synthetic documented demo dataset (9 features including simulated location change).",
        "total_samples": int(len(df)),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "class_distribution": class_counts,
        "accuracy": round(float(accuracy_score(y_test, rf_pred)), 4),
        "precision_weighted": round(float(precision_score(y_test, rf_pred, average="weighted", zero_division=0)), 4),
        "recall_weighted": round(float(recall_score(y_test, rf_pred, average="weighted", zero_division=0)), 4),
        "f1_weighted": round(float(f1_score(y_test, rf_pred, average="weighted", zero_division=0)), 4),
        "baseline_accuracy": round(float(accuracy_score(y_test, lr_pred)), 4),
        "baseline_f1_weighted": round(float(f1_score(y_test, lr_pred, average="weighted", zero_division=0)), 4),
        "confusion_matrix": cm,
        "class_names": CLASS_NAMES,
        "feature_importances": importances,
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }

    bundle = {
        "pipeline": rf_pipeline,
        "feature_columns": FEATURE_COLUMNS,
        "feature_labels": FEATURE_LABELS,
        "class_names": CLASS_NAMES,
        "baseline_values": baseline_values,
        "metrics": metrics,
    }

    joblib.dump(bundle, str(model_path))
    metrics_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics


if __name__ == "__main__":
    result = train_and_save()
    print(f"Trained {result['model_name']} on {result['total_samples']} rows")
    for m in result["comparison_models"]:
        print(f"  - {m['name']}: Accuracy {m['accuracy'] * 100:.2f}%, F1 {m['f1_weighted'] * 100:.2f}%")
