from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd

from ml_assets import (
    PROJECT_ROOT,
    classification_metrics,
    confusion_chart,
    enhance_ml_text,
    load_unique_cve_dataset,
    metrics_chart,
    terms_chart,
)


SKLEARN_TABLES_DIR = PROJECT_ROOT / "outputs" / "ml_sklearn_tables"
SKLEARN_FIGURES_DIR = PROJECT_ROOT / "outputs" / "ml_sklearn_figures"
SKLEARN_SUMMARY_PATH = PROJECT_ROOT / "outputs" / "ml_sklearn_summary.json"


def require_sklearn():
    try:
        from sklearn.calibration import CalibratedClassifierCV  # noqa: F401
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import LogisticRegression, SGDClassifier
        from sklearn.metrics import roc_auc_score
        from sklearn.model_selection import train_test_split
        from sklearn.naive_bayes import ComplementNB
        from sklearn.pipeline import Pipeline
        from sklearn.svm import LinearSVC
    except ImportError as exc:
        raise ImportError(
            "scikit-learn n'est pas disponible dans cet environnement Python. "
            "Lancez ce script depuis le kernel Jupyter ou l'environnement ou sklearn est installe."
        ) from exc

    return {
        "TfidfVectorizer": TfidfVectorizer,
        "LogisticRegression": LogisticRegression,
        "SGDClassifier": SGDClassifier,
        "ComplementNB": ComplementNB,
        "LinearSVC": LinearSVC,
        "Pipeline": Pipeline,
        "train_test_split": train_test_split,
        "roc_auc_score": roc_auc_score,
    }


def decision_scores(model, x_test):
    clf = model.named_steps["clf"]
    if hasattr(model, "predict_proba"):
        return model.predict_proba(x_test)[:, 1]
    if hasattr(clf, "decision_function"):
        return model.decision_function(x_test)
    return None


def extract_terms(model, top_n: int = 20) -> pd.DataFrame:
    vectorizer = model.named_steps["tfidf"]
    clf = model.named_steps["clf"]
    names = vectorizer.get_feature_names_out()

    if hasattr(clf, "coef_"):
        scores = clf.coef_[0]
    elif hasattr(clf, "feature_log_prob_"):
        classes = list(clf.classes_)
        high_idx = classes.index(1)
        low_idx = classes.index(0)
        scores = clf.feature_log_prob_[high_idx] - clf.feature_log_prob_[low_idx]
    else:
        return pd.DataFrame(columns=["terme", "orientation", "score"])

    high = np.argsort(scores)[::-1][:top_n]
    low = np.argsort(scores)[:top_n]
    return pd.DataFrame(
        [{"terme": names[i], "orientation": "high_severity", "score": float(scores[i])} for i in high]
        + [{"terme": names[i], "orientation": "low_or_medium", "score": float(scores[i])} for i in low]
    )


def build_sklearn_supervised(project_root: Path = PROJECT_ROOT) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    sk = require_sklearn()
    TfidfVectorizer = sk["TfidfVectorizer"]
    LogisticRegression = sk["LogisticRegression"]
    SGDClassifier = sk["SGDClassifier"]
    ComplementNB = sk["ComplementNB"]
    LinearSVC = sk["LinearSVC"]
    Pipeline = sk["Pipeline"]
    train_test_split = sk["train_test_split"]
    roc_auc_score = sk["roc_auc_score"]

    df = load_unique_cve_dataset(project_root / "outputs" / "anssi_cve_enriched.csv")
    supervised = df.dropna(subset=["cvss_score"]).copy()
    supervised = supervised[supervised["cvss_score"].between(0, 10)]
    supervised["target_high_severity"] = supervised["cvss_score"].ge(7).astype(int)
    supervised["ml_text_enhanced"] = enhance_ml_text(supervised)

    x_train, x_test, y_train, y_test = train_test_split(
        supervised["ml_text_enhanced"],
        supervised["target_high_severity"],
        test_size=0.25,
        random_state=42,
        stratify=supervised["target_high_severity"],
    )

    vectorizer = TfidfVectorizer(
        min_df=3,
        max_df=0.9,
        max_features=25000,
        ngram_range=(1, 2),
        sublinear_tf=True,
        strip_accents="unicode",
        lowercase=True,
    )

    candidates = [
        (
            "LogisticRegression balanced",
            LogisticRegression(max_iter=1200, class_weight="balanced", C=2.0, solver="liblinear"),
        ),
        ("LinearSVC balanced", LinearSVC(class_weight="balanced", C=0.75, max_iter=5000)),
        (
            "SGD log_loss balanced",
            SGDClassifier(loss="log_loss", class_weight="balanced", alpha=1e-5, max_iter=1500, random_state=42),
        ),
        ("ComplementNB", ComplementNB(alpha=0.5)),
    ]

    rows = []
    fitted = {}
    for name, clf in candidates:
        model = Pipeline([("tfidf", vectorizer), ("clf", clf)])
        model.fit(x_train, y_train)
        pred = model.predict(x_test)
        metrics = classification_metrics(y_test.to_numpy(dtype=int), pred.astype(int))

        scores = decision_scores(model, x_test)
        auc = None
        if scores is not None:
            try:
                auc = float(roc_auc_score(y_test, scores))
            except Exception:
                auc = None

        rows.append(
            {
                "modèle": name,
                "accuracy": metrics["accuracy"],
                "balanced_accuracy": metrics["balanced_accuracy"],
                "precision": metrics["precision"],
                "recall": metrics["recall"],
                "f1": metrics["f1"],
                "macro_f1": metrics["macro_f1"],
                "specificity": metrics["specificity"],
                "roc_auc": auc,
                "tp": metrics["tp"],
                "tn": metrics["tn"],
                "fp": metrics["fp"],
                "fn": metrics["fn"],
            }
        )
        fitted[name] = (model, pred, metrics)

    majority_label = int(y_train.mode().iloc[0])
    baseline = np.full(len(y_test), majority_label)
    baseline_metrics = classification_metrics(y_test.to_numpy(dtype=int), baseline)
    rows.append(
        {
            "modèle": "Baseline classe majoritaire",
            "accuracy": baseline_metrics["accuracy"],
            "balanced_accuracy": baseline_metrics["balanced_accuracy"],
            "precision": baseline_metrics["precision"],
            "recall": baseline_metrics["recall"],
            "f1": baseline_metrics["f1"],
            "macro_f1": baseline_metrics["macro_f1"],
            "specificity": baseline_metrics["specificity"],
            "roc_auc": None,
            "tp": baseline_metrics["tp"],
            "tn": baseline_metrics["tn"],
            "fp": baseline_metrics["fp"],
            "fn": baseline_metrics["fn"],
        }
    )

    metrics_df = pd.DataFrame(rows)
    model_rows = metrics_df[~metrics_df["modèle"].str.startswith("Baseline")]
    selected_name = model_rows.sort_values(["balanced_accuracy", "f1", "roc_auc"], ascending=False).iloc[0]["modèle"]
    selected_model, selected_pred, selected_metrics = fitted[selected_name]

    confusion = pd.DataFrame(
        [
            {
                "reel": "Non high",
                "predit_non_high": selected_metrics["tn"],
                "predit_high": selected_metrics["fp"],
            },
            {
                "reel": "High/Critical",
                "predit_non_high": selected_metrics["fn"],
                "predit_high": selected_metrics["tp"],
            },
        ]
    )
    selected = pd.DataFrame([{"selected_model": selected_name, **selected_metrics}])
    terms = extract_terms(selected_model)

    SKLEARN_TABLES_DIR.mkdir(parents=True, exist_ok=True)
    SKLEARN_FIGURES_DIR.mkdir(parents=True, exist_ok=True)

    metrics_df.to_csv(SKLEARN_TABLES_DIR / "supervised_metrics_sklearn.csv", index=False, encoding="utf-8")
    selected.to_csv(SKLEARN_TABLES_DIR / "supervised_selected_model_sklearn.csv", index=False, encoding="utf-8")
    confusion.to_csv(SKLEARN_TABLES_DIR / "supervised_confusion_matrix_sklearn.csv", index=False, encoding="utf-8")
    terms.to_csv(SKLEARN_TABLES_DIR / "supervised_terms_sklearn.csv", index=False, encoding="utf-8")

    metrics_chart(selected, SKLEARN_FIGURES_DIR / "supervised_metrics_sklearn.svg")
    confusion_chart(confusion, SKLEARN_FIGURES_DIR / "supervised_confusion_matrix_sklearn.svg")
    terms_chart(terms, SKLEARN_FIGURES_DIR / "supervised_terms_sklearn.svg")

    selected_row = selected.iloc[0]
    summary = {
        "unique_cves": int(len(df)),
        "supervised_rows": int(len(supervised)),
        "target": "cvss_score >= 7",
        "model": selected_row["selected_model"],
        "accuracy": float(selected_row["accuracy"]),
        "balanced_accuracy": float(selected_row["balanced_accuracy"]),
        "precision": float(selected_row["precision"]),
        "recall": float(selected_row["recall"]),
        "f1": float(selected_row["f1"]),
        "macro_f1": float(selected_row["macro_f1"]),
    }
    SKLEARN_SUMMARY_PATH.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    return metrics_df, selected, terms


def main() -> None:
    metrics_df, selected, _ = build_sklearn_supervised(PROJECT_ROOT)
    print("scikit-learn ML assets written.")
    print(metrics_df.to_string(index=False))
    print(selected.to_string(index=False))


if __name__ == "__main__":
    main()
