"""Attach insider-threat labels from answers/insiders.csv.

Two labels per row:
  - is_malicious_user : the user is a red-team insider somewhere in the dataset
  - is_malicious_day  : this specific day falls inside that user's attack window
The day-level label is what scenario detection actually targets; it is extremely
rare, which is the central difficulty of the problem.
"""

import pandas as pd

from . import config


def load_insiders(read_csv):
    """Read insiders.csv (verified) and keep only the r4.2 incidents.

    ``read_csv`` is the evidence-verified reader from the forensics package.
    Returns a dict: user_id -> list of (start_date, end_date, scenario).
    """
    df = read_csv(config.INSIDERS, purpose="load ground-truth insider labels")
    df = df[df["dataset"].astype(str) == "4.2"].copy()

    df["start"] = pd.to_datetime(df["start"], format="mixed").dt.normalize()
    df["end"] = pd.to_datetime(df["end"], format="mixed").dt.normalize()
    df["scenario"] = df["scenario"].astype(int)

    windows = {}
    for _, r in df.iterrows():
        windows.setdefault(r["user"], []).append((r["start"], r["end"], r["scenario"]))
    return windows


def apply_labels(features, windows):
    """Add is_malicious_user / is_malicious_day / scenario columns in place.

    *features* must have a plain integer index with 'user_id' and 'day' columns.
    """
    insider_users = set(windows)
    features["is_malicious_user"] = features["user_id"].isin(insider_users)
    features["is_malicious_day"] = False
    features["scenario"] = pd.NA

    # Only insider users can have malicious days, so we touch just those rows.
    mask_user = features["is_malicious_user"]
    for user_id, group_idx in features[mask_user].groupby("user_id").groups.items():
        rows = features.loc[group_idx]
        for start, end, scenario in windows[user_id]:
            in_window = (rows["day"] >= start) & (rows["day"] <= end)
            hit = rows.index[in_window]
            features.loc[hit, "is_malicious_day"] = True
            features.loc[hit, "scenario"] = scenario

    features["scenario"] = features["scenario"].astype("Int16")
    return features
