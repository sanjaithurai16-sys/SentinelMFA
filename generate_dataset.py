"""Generate documented synthetic demo dataset for SentinelMFA v2 ML Risk Engine.

Includes 9 features including unusual login location (is_new_location).
All values are synthetically generated for safe educational/college evaluation.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd


def generate_dataset(
    output_path: Path | None = None,
    n_samples: int = 2400,
    seed: int = 42,
) -> pd.DataFrame:
    rng = np.random.default_rng(seed)

    n_normal = int(n_samples * 0.45)
    n_mixed = int(n_samples * 0.30)
    n_attack = n_samples - n_normal - n_mixed

    def _build_rows(count: int, scenario: str) -> list[dict[str, float | int]]:
        rows: list[dict[str, float | int]] = []
        for _ in range(count):
            if scenario == "normal":
                hour = int(rng.choice(np.arange(8, 22)))
                unusual = 1 if rng.random() < 0.05 else 0
                if unusual:
                    hour = int(rng.choice([0, 1, 2, 3, 4, 5, 23]))
                new_device = 1 if rng.random() < 0.06 else 0
                new_ip = 1 if rng.random() < 0.08 else 0
                new_loc = 1 if (new_ip and rng.random() < 0.25) else 0
                failed = int(rng.choice([0, 0, 0, 0, 1, 2], p=[0.72, 0.10, 0.06, 0.04, 0.06, 0.02]))
                ip_changes = int(rng.choice([0, 1, 2], p=[0.66, 0.29, 0.05]))
                hrs_since = float(np.round(rng.lognormal(mean=2.8, sigma=0.9), 2))
                rapid_retry = 1 if (failed >= 1 and rng.random() < 0.08) else 0
            elif scenario == "mixed":
                hour = int(rng.integers(0, 24))
                unusual = 1 if hour in (0, 1, 2, 3, 4, 5) or rng.random() < 0.22 else 0
                new_device = 1 if rng.random() < 0.48 else 0
                new_ip = 1 if rng.random() < 0.56 else 0
                new_loc = 1 if (new_ip and rng.random() < 0.55) or rng.random() < 0.18 else 0
                failed = int(rng.choice([0, 1, 2, 3, 4], p=[0.28, 0.30, 0.24, 0.13, 0.05]))
                ip_changes = int(rng.choice([1, 2, 3, 4], p=[0.35, 0.38, 0.20, 0.07]))
                hrs_since = float(np.round(rng.lognormal(mean=3.8, sigma=1.1), 2))
                rapid_retry = 1 if (failed >= 1 and rng.random() < 0.30) else 0
            else:
                hour = int(rng.choice([0, 1, 2, 3, 4, 5, 22, 23, 14], p=[0.16, 0.16, 0.15, 0.13, 0.11, 0.09, 0.07, 0.07, 0.06]))
                unusual = 1 if hour in (0, 1, 2, 3, 4, 5, 23) else int(rng.random() < 0.55)
                new_device = 1 if rng.random() < 0.85 else 0
                new_ip = 1 if rng.random() < 0.92 else 0
                new_loc = 1 if rng.random() < 0.84 else 0
                failed = int(rng.choice([2, 3, 4, 5, 6, 7, 8], p=[0.12, 0.20, 0.22, 0.20, 0.12, 0.08, 0.06]))
                ip_changes = int(rng.choice([2, 3, 4, 5, 6], p=[0.15, 0.25, 0.28, 0.20, 0.12]))
                hrs_since = float(np.round(rng.lognormal(mean=4.6, sigma=1.3), 2))
                rapid_retry = 1 if rng.random() < 0.78 else 0

            hrs_since = float(np.clip(hrs_since, 0.1, 720.0))

            latent = (
                1.35 * new_ip
                + 1.55 * new_loc
                + 1.30 * new_device
                + 1.00 * unusual
                + 0.76 * min(failed, 6)
                + 0.50 * max(0, ip_changes - 1)
                + 1.10 * rapid_retry
                + (0.42 if hrs_since > 168 else 0.0)
                + (0.32 if hour in (1, 2, 3, 4) else 0.0)
                + rng.normal(0.0, 0.65)
            )

            if latent < 2.25:
                label = 0  # Low Risk
            elif latent < 5.75:
                label = 1  # Medium Risk
            else:
                label = 2  # High Risk

            rows.append(
                {
                    "login_hour": hour,
                    "is_unusual_hour": unusual,
                    "is_new_device": new_device,
                    "is_new_ip": new_ip,
                    "is_new_location": new_loc,
                    "failed_attempts_recent": failed,
                    "ip_change_count_24h": ip_changes,
                    "time_since_last_login_hours": hrs_since,
                    "is_rapid_retry": rapid_retry,
                    "risk_label": label,
                }
            )
        return rows

    all_rows = (
        _build_rows(n_normal, "normal")
        + _build_rows(n_mixed, "mixed")
        + _build_rows(n_attack, "attack")
    )
    df = pd.DataFrame(all_rows).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        df.to_csv(output_path, index=False)
    return df


if __name__ == "__main__":
    default_out = Path(__file__).resolve().parent / "login_risk_dataset.csv"
    frame = generate_dataset(default_out)
    print(f"Saved {len(frame)} rows to {default_out}")
    print("Class distribution:", frame["risk_label"].value_counts().sort_index().to_dict())
