from __future__ import annotations

import html
import json
import math
import re
import unicodedata
from collections import Counter
from pathlib import Path
from typing import Iterable

import numpy as np
import pandas as pd

from eda_assets import bar_chart, write_svg


PROJECT_ROOT = Path(__file__).resolve().parents[1]
CSV_PATH = PROJECT_ROOT / "outputs" / "anssi_cve_enriched.csv"
ML_TABLES_DIR = PROJECT_ROOT / "outputs" / "ml_tables"
ML_FIGURES_DIR = PROJECT_ROOT / "outputs" / "ml_figures"
ML_SUMMARY_PATH = PROJECT_ROOT / "outputs" / "ml_summary.json"

ML_COLUMNS = [
    "id_anssi",
    "type_bulletin",
    "cve",
    "cvss_score",
    "epss_score",
    "base_severity",
    "cwe",
    "cwe_description",
    "description",
    "vendor",
    "produit",
    "anssi_vendors",
    "anssi_products",
]

STOPWORDS = {
    "the",
    "and",
    "for",
    "with",
    "that",
    "this",
    "from",
    "are",
    "was",
    "were",
    "via",
    "dans",
    "les",
    "des",
    "une",
    "que",
    "qui",
    "par",
    "pour",
    "avec",
    "sur",
    "aux",
    "allow",
    "allows",
    "attacker",
    "vulnerability",
    "vulnerabilities",
    "affected",
    "version",
    "versions",
    "prior",
    "before",
    "remote",
    "local",
    "user",
    "users",
    "crafted",
    "through",
    "could",
    "would",
    "should",
    "may",
    "can",
    "has",
    "have",
    "had",
    "been",
    "being",
    "following",
    "needed",
    "severity",
    "security",
    "addressed",
    "improper",
    "multiple",
    "successful",
    "unspecified",
    "certain",
    "because",
    "when",
    "where",
    "which",
    "into",
    "out",
    "its",
    "their",
    "they",
    "them",
    "not",
    "all",
    "any",
    "issue",
    "product",
    "products",
    "server",
    "software",
    "system",
    "systems",
    "cve",
    "cwe",
}


def esc(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def clean_text(value: object) -> str:
    if pd.isna(value):
        return ""
    text = str(value)
    text = re.sub(r"<[^>]+>", " ", text)
    text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")
    text = text.lower()
    text = re.sub(r"[^a-z0-9]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def tokenize(text: str, include_bigrams: bool = False) -> list[str]:
    tokens = [
        token
        for token in clean_text(text).split()
        if len(token) >= 3 and token not in STOPWORDS and not token.isdigit()
    ]
    if include_bigrams:
        tokens.extend(f"{left}_{right}" for left, right in zip(tokens, tokens[1:]))
    return tokens


def epss_bucket(value: float | None) -> str:
    if value is None or pd.isna(value):
        return "epss_unknown"
    if value >= 0.8:
        return "epss_very_high"
    if value >= 0.1:
        return "epss_high"
    if value >= 0.01:
        return "epss_medium"
    if value >= 0.001:
        return "epss_low"
    return "epss_very_low"


def bulletin_bucket(value: float | None) -> str:
    if value is None or pd.isna(value) or value <= 1:
        return "bulletin_single"
    if value >= 5:
        return "bulletin_many"
    return "bulletin_multiple"


def enhance_ml_text(df: pd.DataFrame) -> pd.Series:
    metadata = []
    for row in df.itertuples(index=False):
        tokens = [
            epss_bucket(getattr(row, "epss_score", None)),
            bulletin_bucket(getattr(row, "bulletin_count", None)),
            "appears_in_alert" if getattr(row, "has_alert", False) else "appears_in_avis",
        ]
        if isinstance(getattr(row, "cwe", None), str):
            tokens.append(getattr(row, "cwe").lower().replace("-", "_"))
        metadata.append(" ".join(tokens))
    return df["ml_text"].fillna("") + " " + pd.Series(metadata, index=df.index)


def first_non_null(values: pd.Series) -> str | None:
    valid = values.dropna()
    if valid.empty:
        return None
    return str(valid.iloc[0])


def mode_non_null(values: pd.Series) -> str | None:
    valid = values.dropna().astype(str)
    if valid.empty:
        return None
    return valid.value_counts().index[0]


def severity_from_score(score: float | None) -> str | None:
    if score is None or pd.isna(score):
        return None
    if score >= 9:
        return "CRITICAL"
    if score >= 7:
        return "HIGH"
    if score >= 4:
        return "MEDIUM"
    return "LOW"


def load_unique_cve_dataset(csv_path: Path = CSV_PATH) -> pd.DataFrame:
    df = pd.read_csv(csv_path, usecols=ML_COLUMNS, low_memory=False)
    df["cvss_score"] = pd.to_numeric(df["cvss_score"], errors="coerce")
    df["epss_score"] = pd.to_numeric(df["epss_score"], errors="coerce")
    df["has_alert"] = df["type_bulletin"].eq("Alerte")

    grouped = (
        df.groupby("cve", as_index=False)
        .agg(
            cvss_score=("cvss_score", "max"),
            epss_score=("epss_score", "max"),
            base_severity=("base_severity", mode_non_null),
            cwe=("cwe", mode_non_null),
            cwe_description=("cwe_description", first_non_null),
            description=("description", first_non_null),
            vendor=("vendor", first_non_null),
            produit=("produit", first_non_null),
            anssi_vendors=("anssi_vendors", first_non_null),
            anssi_products=("anssi_products", first_non_null),
            has_alert=("has_alert", "max"),
            bulletin_count=("id_anssi", "nunique"),
        )
        .reset_index(drop=True)
    )

    grouped["severity_from_cvss"] = grouped["cvss_score"].apply(severity_from_score)
    grouped["is_high_severity"] = grouped["cvss_score"].ge(7)
    grouped["is_critical"] = grouped["cvss_score"].ge(9)
    grouped["high_epss"] = grouped["epss_score"].ge(0.8)

    text_columns = [
        "description",
        "cwe",
        "cwe_description",
        "vendor",
        "produit",
        "anssi_vendors",
        "anssi_products",
    ]
    grouped["ml_text"] = grouped[text_columns].fillna("").agg(" ".join, axis=1)
    grouped["ml_text"] = grouped["ml_text"].where(grouped["ml_text"].str.strip().ne(""), grouped["cve"])
    return grouped


def build_vocabulary(
    texts: Iterable[str],
    max_features: int = 900,
    min_df: int = 5,
    include_bigrams: bool = False,
) -> list[str]:
    doc_freq: Counter[str] = Counter()
    for text in texts:
        doc_freq.update(set(tokenize(text, include_bigrams=include_bigrams)))
    items = [
        (token, count)
        for token, count in doc_freq.items()
        if count >= min_df and count <= len(doc_freq) * 0.9
    ]
    items.sort(key=lambda item: (-item[1], item[0]))
    return [token for token, _ in items[:max_features]]


def count_matrix(texts: Iterable[str], vocabulary: list[str], include_bigrams: bool = False) -> np.ndarray:
    index = {token: i for i, token in enumerate(vocabulary)}
    rows = list(texts)
    matrix = np.zeros((len(rows), len(vocabulary)), dtype=np.float32)
    for row_idx, text in enumerate(rows):
        counts = Counter(token for token in tokenize(text, include_bigrams=include_bigrams) if token in index)
        for token, count in counts.items():
            matrix[row_idx, index[token]] = count
    return matrix


def tfidf_matrix(counts: np.ndarray) -> np.ndarray:
    binary = counts > 0
    doc_freq = binary.sum(axis=0)
    idf = np.log((1 + counts.shape[0]) / (1 + doc_freq)) + 1
    tf = counts / np.maximum(counts.sum(axis=1, keepdims=True), 1)
    return (tf * idf).astype(np.float32)


def normalize_rows(matrix: np.ndarray) -> np.ndarray:
    norm = np.linalg.norm(matrix, axis=1, keepdims=True)
    return matrix / np.maximum(norm, 1e-9)


def stratified_split(y: np.ndarray, test_size: float = 0.25, seed: int = 42) -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    train_indices = []
    test_indices = []
    for label in sorted(np.unique(y)):
        indices = np.where(y == label)[0]
        rng.shuffle(indices)
        n_test = max(1, int(round(len(indices) * test_size)))
        test_indices.extend(indices[:n_test])
        train_indices.extend(indices[n_test:])
    return np.array(train_indices), np.array(test_indices)


def fit_multinomial_nb(x_train: np.ndarray, y_train: np.ndarray, alpha: float = 1.0) -> dict[str, np.ndarray]:
    classes = np.array(sorted(np.unique(y_train)))
    class_log_prior = np.zeros(len(classes), dtype=np.float64)
    feature_log_prob = np.zeros((len(classes), x_train.shape[1]), dtype=np.float64)

    for idx, label in enumerate(classes):
        subset = x_train[y_train == label]
        class_log_prior[idx] = math.log(len(subset) / len(x_train))
        feature_count = subset.sum(axis=0) + alpha
        feature_log_prob[idx] = np.log(feature_count / feature_count.sum())

    return {
        "classes": classes,
        "class_log_prior": class_log_prior,
        "feature_log_prob": feature_log_prob,
    }


def predict_multinomial_nb(model: dict[str, np.ndarray], x: np.ndarray) -> np.ndarray:
    scores = x @ model["feature_log_prob"].T + model["class_log_prior"]
    return model["classes"][np.argmax(scores, axis=1)]


def classification_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, float | int]:
    tp = int(((y_true == 1) & (y_pred == 1)).sum())
    tn = int(((y_true == 0) & (y_pred == 0)).sum())
    fp = int(((y_true == 0) & (y_pred == 1)).sum())
    fn = int(((y_true == 1) & (y_pred == 0)).sum())
    accuracy = (tp + tn) / max(len(y_true), 1)
    precision = tp / max(tp + fp, 1)
    recall = tp / max(tp + fn, 1)
    f1 = 2 * precision * recall / max(precision + recall, 1e-9)
    specificity = tn / max(tn + fp, 1)
    balanced_accuracy = (recall + specificity) / 2
    negative_precision = tn / max(tn + fn, 1)
    negative_recall = specificity
    negative_f1 = 2 * negative_precision * negative_recall / max(negative_precision + negative_recall, 1e-9)
    macro_f1 = (f1 + negative_f1) / 2
    return {
        "accuracy": accuracy,
        "balanced_accuracy": balanced_accuracy,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "macro_f1": macro_f1,
        "specificity": specificity,
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
    }


def fit_complement_nb(x_train: np.ndarray, y_train: np.ndarray, alpha: float = 1.0) -> dict[str, np.ndarray]:
    classes = np.array(sorted(np.unique(y_train)))
    weights = np.zeros((len(classes), x_train.shape[1]), dtype=np.float64)
    total = x_train.sum(axis=0)

    for idx, label in enumerate(classes):
        complement = total - x_train[y_train == label].sum(axis=0) + alpha
        weights[idx] = np.log(complement / complement.sum())
        weights[idx] = weights[idx] / max(np.abs(weights[idx]).sum(), 1e-9)

    return {"classes": classes, "weights": weights}


def predict_complement_nb(model: dict[str, np.ndarray], x: np.ndarray) -> np.ndarray:
    scores = x @ model["weights"].T
    return model["classes"][np.argmin(scores, axis=1)]


def kmeans_cosine(x: np.ndarray, k: int = 6, max_iter: int = 35, seed: int = 42) -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    initial = rng.choice(x.shape[0], size=k, replace=False)
    centroids = x[initial].copy()
    labels = np.zeros(x.shape[0], dtype=np.int32)

    for _ in range(max_iter):
        similarities = x @ centroids.T
        new_labels = np.argmax(similarities, axis=1)
        if np.array_equal(labels, new_labels):
            break
        labels = new_labels
        for cluster in range(k):
            members = x[labels == cluster]
            if len(members) == 0:
                centroids[cluster] = x[rng.integers(0, x.shape[0])]
            else:
                centroids[cluster] = members.mean(axis=0)
        centroids = normalize_rows(centroids)
    return labels, centroids


def make_supervised_model(df_unique: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    supervised = df_unique.dropna(subset=["cvss_score"]).copy()
    supervised = supervised[supervised["cvss_score"].between(0, 10)]
    supervised["target_high_severity"] = supervised["cvss_score"].ge(7).astype(int)
    supervised["ml_text_enhanced"] = enhance_ml_text(supervised)

    train_idx, test_idx = stratified_split(supervised["target_high_severity"].to_numpy(), test_size=0.25)
    train = supervised.iloc[train_idx].reset_index(drop=True)
    test = supervised.iloc[test_idx].reset_index(drop=True)
    y_train = train["target_high_severity"].to_numpy(dtype=int)
    y_test = test["target_high_severity"].to_numpy(dtype=int)

    majority_label = int(pd.Series(y_train).mode().iloc[0])
    baseline = np.full_like(y_test, majority_label)
    baseline_metrics = classification_metrics(y_test, baseline)

    experiments = [
        {
            "modèle": "Multinomial NB texte simple",
            "column": "ml_text",
            "max_features": 900,
            "min_df": 4,
            "include_bigrams": False,
            "kind": "multinomial",
        },
        {
            "modèle": "Multinomial NB enrichi",
            "column": "ml_text_enhanced",
            "max_features": 1800,
            "min_df": 4,
            "include_bigrams": True,
            "kind": "multinomial",
        },
        {
            "modèle": "Complement NB enrichi",
            "column": "ml_text_enhanced",
            "max_features": 1800,
            "min_df": 4,
            "include_bigrams": True,
            "kind": "complement",
        },
    ]

    results = []
    artifacts = {}
    for experiment in experiments:
        vocab = build_vocabulary(
            train[experiment["column"]],
            max_features=experiment["max_features"],
            min_df=experiment["min_df"],
            include_bigrams=experiment["include_bigrams"],
        )
        x_train = count_matrix(train[experiment["column"]], vocab, include_bigrams=experiment["include_bigrams"])
        x_test = count_matrix(test[experiment["column"]], vocab, include_bigrams=experiment["include_bigrams"])

        if experiment["kind"] == "complement":
            model = fit_complement_nb(x_train, y_train, alpha=1.0)
            y_pred = predict_complement_nb(model, x_test)
        else:
            model = fit_multinomial_nb(x_train, y_train, alpha=1.0)
            y_pred = predict_multinomial_nb(model, x_test)

        metrics = classification_metrics(y_test, y_pred)
        row = {
            "modèle": experiment["modèle"],
            "features": experiment["column"],
            "max_features": experiment["max_features"],
            "bigrams": experiment["include_bigrams"],
            **metrics,
        }
        results.append(row)
        artifacts[experiment["modèle"]] = {
            "model": model,
            "vocab": vocab,
            "x_test": x_test,
            "y_pred": y_pred,
            "metrics": metrics,
            "kind": experiment["kind"],
        }

    results.append(
        {
            "modèle": "Baseline classe majoritaire",
            "features": "aucune",
            "max_features": 0,
            "bigrams": False,
            **baseline_metrics,
        }
    )
    metrics_df = pd.DataFrame(results)
    model_rows = metrics_df[~metrics_df["modèle"].str.startswith("Baseline")].copy()
    best_name = model_rows.sort_values(["balanced_accuracy", "f1", "accuracy"], ascending=False).iloc[0]["modèle"]
    best = artifacts[best_name]
    y_pred = best["y_pred"]
    metrics = best["metrics"]

    confusion = pd.DataFrame(
        [
            {"reel": "Non high", "predit_non_high": metrics["tn"], "predit_high": metrics["fp"]},
            {"reel": "High/Critical", "predit_non_high": metrics["fn"], "predit_high": metrics["tp"]},
        ]
    )

    model = best["model"]
    vocab = best["vocab"]
    if best["kind"] == "complement":
        high_index = int(np.where(model["classes"] == 1)[0][0])
        low_index = int(np.where(model["classes"] == 0)[0][0])
        log_ratio = model["weights"][low_index] - model["weights"][high_index]
    else:
        high_index = int(np.where(model["classes"] == 1)[0][0])
        low_index = int(np.where(model["classes"] == 0)[0][0])
        log_ratio = model["feature_log_prob"][high_index] - model["feature_log_prob"][low_index]
    order_high = np.argsort(log_ratio)[::-1][:20]
    order_low = np.argsort(log_ratio)[:20]
    terms = pd.DataFrame(
        [{"terme": vocab[i], "orientation": "high_severity", "score": float(log_ratio[i])} for i in order_high]
        + [{"terme": vocab[i], "orientation": "low_or_medium", "score": float(log_ratio[i])} for i in order_low]
    )
    selected = pd.DataFrame([{"selected_model": best_name, **metrics}])
    return metrics_df, confusion, terms, selected


def make_clusters(df_unique: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    cluster_base = df_unique[df_unique["ml_text"].str.len().gt(5)].copy()
    if len(cluster_base) > 12000:
        cluster_base = cluster_base.sample(12000, random_state=42).reset_index(drop=True)

    vocab = build_vocabulary(cluster_base["ml_text"], max_features=700, min_df=5)
    counts = count_matrix(cluster_base["ml_text"], vocab)
    x = normalize_rows(tfidf_matrix(counts))
    labels, centroids = kmeans_cosine(x, k=6, max_iter=35, seed=42)
    cluster_base["cluster"] = labels

    rows = []
    term_rows = []
    for cluster in sorted(cluster_base["cluster"].unique()):
        members = cluster_base[cluster_base["cluster"] == cluster]
        centroid = centroids[cluster]
        top_indices = np.argsort(centroid)[::-1][:10]
        top_terms = [vocab[i] for i in top_indices if centroid[i] > 0]
        rows.append(
            {
                "cluster": int(cluster),
                "taille": int(len(members)),
                "cvss_moyen": float(members["cvss_score"].mean()) if members["cvss_score"].notna().any() else np.nan,
                "epss_moyen": float(members["epss_score"].mean()) if members["epss_score"].notna().any() else np.nan,
                "part_high_critical": float(members["cvss_score"].ge(7).mean()),
                "part_alertes": float(members["has_alert"].mean()),
                "top_terms": ", ".join(top_terms),
            }
        )
        for rank, token in enumerate(top_terms, start=1):
            term_rows.append({"cluster": int(cluster), "rang": rank, "terme": token, "poids": float(centroid[vocab.index(token)])})
    return pd.DataFrame(rows), pd.DataFrame(term_rows)


def metrics_chart(selected: pd.DataFrame, path: Path) -> None:
    row = selected.iloc[0]
    bar_chart(
        [
            ("Accuracy", row["accuracy"] * 100),
            ("Balanced accuracy", row["balanced_accuracy"] * 100),
            ("Precision", row["precision"] * 100),
            ("Recall", row["recall"] * 100),
            ("F1-score", row["f1"] * 100),
            ("Specificite", row["specificity"] * 100),
        ],
        path,
        "Validation du modèle supervisé",
        f"Modèle sélectionné : {row['selected_model']}",
        color="#2563eb",
        left_margin=240,
    )


def confusion_chart(confusion: pd.DataFrame, path: Path) -> None:
    values = np.array(
        [
            [confusion.loc[0, "predit_non_high"], confusion.loc[0, "predit_high"]],
            [confusion.loc[1, "predit_non_high"], confusion.loc[1, "predit_high"]],
        ],
        dtype=float,
    )
    width, height = 700, 460
    left, top, cell = 210, 115, 120
    max_value = values.max()
    labels_x = ["Predit non high", "Predit high"]
    labels_y = ["Reel non high", "Reel high/critical"]
    parts = [
        '<text x="32" y="38" class="title">Matrice de confusion</text>',
        '<text x="32" y="62" class="subtitle">Modèle supervisé sur le jeu de test</text>',
    ]
    for col, label in enumerate(labels_x):
        parts.append(f'<text x="{left + col * cell + cell / 2}" y="{top - 18}" class="label" text-anchor="middle">{esc(label)}</text>')
    for row, label in enumerate(labels_y):
        parts.append(f'<text x="{left - 18}" y="{top + row * cell + cell / 2 + 5}" class="label" text-anchor="end">{esc(label)}</text>')
    for row in range(2):
        for col in range(2):
            value = values[row, col]
            intensity = int(245 - 135 * (value / max(max_value, 1)))
            color = f"rgb({intensity},{intensity + 8},{255})"
            parts.append(f'<rect x="{left + col * cell}" y="{top + row * cell}" width="{cell}" height="{cell}" fill="{color}" stroke="#ffffff" stroke-width="2"/>')
            parts.append(f'<text x="{left + col * cell + cell / 2}" y="{top + row * cell + cell / 2 + 7}" class="value" text-anchor="middle">{int(value):,}</text>'.replace(",", " "))
    write_svg(path, "\n".join(parts), width, height)


def terms_chart(terms: pd.DataFrame, path: Path) -> None:
    top = terms[terms["orientation"].eq("high_severity")].head(10)
    low = terms[terms["orientation"].eq("low_or_medium")].head(10)
    rows = list(reversed([(row.terme, row.score, "#d92d20") for row in top.itertuples(index=False)])) + [
        (row.terme, row.score, "#12b76a") for row in low.itertuples(index=False)
    ]
    width, height = 980, 650
    left, center, top_y = 230, 540, 82
    max_abs = max(abs(score) for _, score, _ in rows) or 1
    parts = [
        '<text x="32" y="36" class="title">Termes influents du modèle supervisé</text>',
        '<text x="32" y="58" class="subtitle">Rouge : associe a High/Critical, vert : associe a Low/Medium</text>',
        f'<line x1="{center}" y1="{top_y - 10}" x2="{center}" y2="{top_y + len(rows) * 26}" stroke="#d0d5dd"/>',
    ]
    for idx, (term, score, color) in enumerate(rows):
        y = top_y + idx * 26
        w = abs(score) / max_abs * 265
        if score >= 0:
            x = center
            text_x = center + w + 8
            anchor = "start"
        else:
            x = center - w
            text_x = center - w - 8
            anchor = "end"
        parts.append(f'<rect x="{x:.1f}" y="{y}" width="{w:.1f}" height="18" fill="{color}"/>')
        parts.append(f'<text x="{text_x:.1f}" y="{y + 14}" class="tick" text-anchor="{anchor}">{esc(term)}</text>')
    write_svg(path, "\n".join(parts), width, height)


def cluster_risk_chart(cluster_summary: pd.DataFrame, path: Path) -> None:
    width, height = 980, 430
    left, top = 95, 86
    plot_w, plot_h = 820, 260
    max_size = cluster_summary["taille"].max()
    parts = [
        '<text x="32" y="36" class="title">Clusters non supervisés : risque moyen</text>',
        '<text x="32" y="58" class="subtitle">Position : CVSS moyen / EPSS moyen, taille : nombre de CVE dans le cluster</text>',
        f'<line x1="{left}" y1="{top + plot_h}" x2="{left + plot_w}" y2="{top + plot_h}" class="axis"/>',
        f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top + plot_h}" class="axis"/>',
    ]
    for row in cluster_summary.itertuples(index=False):
        cvss = 0 if pd.isna(row.cvss_moyen) else row.cvss_moyen
        epss = 0 if pd.isna(row.epss_moyen) else min(row.epss_moyen, 1)
        x = left + (cvss / 10) * plot_w
        y = top + plot_h - epss * plot_h
        radius = 12 + 32 * math.sqrt(row.taille / max(max_size, 1))
        parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{radius:.1f}" fill="#2563eb" opacity="0.35" stroke="#1d4ed8"/>')
        parts.append(f'<text x="{x:.1f}" y="{y + 5:.1f}" class="value" text-anchor="middle">C{row.cluster}</text>')
    for tick in range(0, 11, 2):
        x = left + tick / 10 * plot_w
        parts.append(f'<text x="{x:.1f}" y="{top + plot_h + 28}" class="tick" text-anchor="middle">{tick}</text>')
    for tick in np.linspace(0, 1, 6):
        y = top + plot_h - tick * plot_h
        parts.append(f'<text x="{left - 10}" y="{y + 4:.1f}" class="tick" text-anchor="end">{tick:.1f}</text>')
    parts.append(f'<text x="{left + plot_w / 2}" y="{height - 22}" class="label" text-anchor="middle">CVSS moyen</text>')
    parts.append(f'<text x="24" y="{top + plot_h / 2}" class="label" transform="rotate(-90 24 {top + plot_h / 2})" text-anchor="middle">EPSS moyen</text>')
    write_svg(path, "\n".join(parts), width, height)


def write_outputs(
    df_unique: pd.DataFrame,
    metrics_df: pd.DataFrame,
    confusion: pd.DataFrame,
    terms: pd.DataFrame,
    selected: pd.DataFrame,
    cluster_summary: pd.DataFrame,
    cluster_terms: pd.DataFrame,
) -> None:
    ML_TABLES_DIR.mkdir(parents=True, exist_ok=True)
    ML_FIGURES_DIR.mkdir(parents=True, exist_ok=True)

    df_unique.to_csv(ML_TABLES_DIR / "unique_cve_ml_dataset.csv", index=False, encoding="utf-8")
    metrics_df.to_csv(ML_TABLES_DIR / "supervised_metrics.csv", index=False, encoding="utf-8")
    selected.to_csv(ML_TABLES_DIR / "supervised_selected_model.csv", index=False, encoding="utf-8")
    confusion.to_csv(ML_TABLES_DIR / "supervised_confusion_matrix.csv", index=False, encoding="utf-8")
    terms.to_csv(ML_TABLES_DIR / "supervised_terms.csv", index=False, encoding="utf-8")
    cluster_summary.to_csv(ML_TABLES_DIR / "cluster_summary.csv", index=False, encoding="utf-8")
    cluster_terms.to_csv(ML_TABLES_DIR / "cluster_terms.csv", index=False, encoding="utf-8")

    metrics_chart(selected, ML_FIGURES_DIR / "supervised_metrics.svg")
    confusion_chart(confusion, ML_FIGURES_DIR / "supervised_confusion_matrix.svg")
    terms_chart(terms, ML_FIGURES_DIR / "supervised_terms.svg")
    bar_chart(
        [(f"C{row.cluster} - {row.top_terms.split(', ')[0] if row.top_terms else ''}", row.taille) for row in cluster_summary.itertuples(index=False)],
        ML_FIGURES_DIR / "cluster_sizes.svg",
        "Taille des clusters non supervisés",
        "Clustering TF-IDF + k-means sur un échantillon de CVE uniques",
        color="#7c3aed",
        left_margin=260,
    )
    cluster_risk_chart(cluster_summary, ML_FIGURES_DIR / "cluster_risk.svg")

    model_row = selected.iloc[0]
    baseline_row = metrics_df.loc[metrics_df["modèle"].eq("Baseline classe majoritaire")].iloc[0]
    summary = {
        "unique_cves": int(len(df_unique)),
        "supervised_rows": int(df_unique["cvss_score"].notna().sum()),
        "target": "cvss_score >= 7",
        "model": model_row["selected_model"],
        "accuracy": float(model_row["accuracy"]),
        "balanced_accuracy": float(model_row["balanced_accuracy"]),
        "precision": float(model_row["precision"]),
        "recall": float(model_row["recall"]),
        "f1": float(model_row["f1"]),
        "macro_f1": float(model_row["macro_f1"]),
        "baseline_accuracy": float(baseline_row["accuracy"]),
        "baseline_balanced_accuracy": float(baseline_row["balanced_accuracy"]),
        "clusters": int(len(cluster_summary)),
        "cluster_sample_size": int(cluster_summary["taille"].sum()),
    }
    ML_SUMMARY_PATH.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")


def build_ml_assets(project_root: Path = PROJECT_ROOT) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    global CSV_PATH, ML_TABLES_DIR, ML_FIGURES_DIR, ML_SUMMARY_PATH
    CSV_PATH = project_root / "outputs" / "anssi_cve_enriched.csv"
    ML_TABLES_DIR = project_root / "outputs" / "ml_tables"
    ML_FIGURES_DIR = project_root / "outputs" / "ml_figures"
    ML_SUMMARY_PATH = project_root / "outputs" / "ml_summary.json"

    df_unique = load_unique_cve_dataset(CSV_PATH)
    metrics_df, confusion, terms, selected = make_supervised_model(df_unique)
    cluster_summary, cluster_terms = make_clusters(df_unique)
    write_outputs(df_unique, metrics_df, confusion, terms, selected, cluster_summary, cluster_terms)
    return df_unique, metrics_df, cluster_summary


def main() -> None:
    df_unique, metrics_df, cluster_summary = build_ml_assets(PROJECT_ROOT)
    print(f"ML assets written under: {PROJECT_ROOT / 'outputs'}")
    print(f"Unique CVE analysed: {len(df_unique)}")
    print(metrics_df.to_string(index=False))
    print(cluster_summary[["cluster", "taille", "top_terms"]].to_string(index=False))


if __name__ == "__main__":
    main()
