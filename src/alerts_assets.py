from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pandas as pd

from eda_assets import bar_chart


PROJECT_ROOT = Path(__file__).resolve().parents[1]
CSV_PATH = PROJECT_ROOT / "outputs" / "anssi_cve_enriched.csv"
CONFIG_PATH = PROJECT_ROOT / "config" / "alert_config.json"
ALERT_TABLES_DIR = PROJECT_ROOT / "outputs" / "alert_tables"
ALERT_FIGURES_DIR = PROJECT_ROOT / "outputs" / "alert_figures"
ALERT_EMAILS_DIR = PROJECT_ROOT / "outputs" / "alert_emails"
ALERT_SUMMARY_PATH = PROJECT_ROOT / "outputs" / "alert_summary.json"

ALERT_COLUMNS = [
    "id_anssi",
    "titre_anssi",
    "type_bulletin",
    "date_publication",
    "date_derniere_revision",
    "lien_bulletin",
    "cve",
    "cvss_score",
    "base_severity",
    "cwe",
    "cwe_description",
    "epss_score",
    "epss_percentile",
    "description",
    "vendor",
    "produit",
    "versions_affectees",
    "anssi_vendors",
    "anssi_products",
    "anssi_affected_systems",
    "summary_anssi",
]


def load_config(path: Path = CONFIG_PATH) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def norm(value: object) -> str:
    if value is None or pd.isna(value):
        return ""
    text = str(value).lower()
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", text)


def compact(value: object, limit: int = 500) -> str:
    text = re.sub(r"\s+", " ", "" if value is None or pd.isna(value) else str(value)).strip()
    return text if len(text) <= limit else text[: limit - 1] + "..."


def load_alert_dataset(csv_path: Path = CSV_PATH) -> pd.DataFrame:
    df = pd.read_csv(csv_path, usecols=ALERT_COLUMNS, low_memory=False)
    for column in ["date_publication", "date_derniere_revision"]:
        df[column] = pd.to_datetime(df[column], errors="coerce")
    for column in ["cvss_score", "epss_score", "epss_percentile"]:
        df[column] = pd.to_numeric(df[column], errors="coerce")
    return df


def matched_labels(row: pd.Series, watchlist: list[dict[str, Any]]) -> list[str]:
    haystack = " ".join(
        norm(row.get(column))
        for column in [
            "titre_anssi",
            "vendor",
            "produit",
            "anssi_vendors",
            "anssi_products",
            "anssi_affected_systems",
            "description",
            "summary_anssi",
        ]
    )
    labels = []
    for item in watchlist:
        for keyword in item["keywords"]:
            if norm(keyword) and norm(keyword) in haystack:
                labels.append(item["label"])
                break
    return labels


def priority_score(row: pd.Series, thresholds: dict[str, Any]) -> float:
    cvss = row.get("cvss_score")
    epss = row.get("epss_score")
    cvss_norm = 0.0 if pd.isna(cvss) else min(max(float(cvss) / 10, 0), 1)
    epss_norm = 0.0 if pd.isna(epss) else min(max(float(epss), 0), 1)
    alert_bonus = 1.0 if row.get("type_bulletin") == "Alerte" else 0.0
    critical_bonus = 1.0 if str(row.get("base_severity")).upper() == "CRITICAL" else 0.0
    score = 100 * (0.45 * cvss_norm + 0.35 * epss_norm + 0.15 * alert_bonus + 0.05 * critical_bonus)
    if pd.notna(cvss) and float(cvss) >= thresholds["critical_cvss"]:
        score += 5
    if pd.notna(epss) and float(epss) >= thresholds["critical_epss"]:
        score += 8
    return round(min(score, 100), 2)


def priority_level(row: pd.Series, thresholds: dict[str, Any]) -> str:
    cvss = row.get("cvss_score")
    epss = row.get("epss_score")
    score = row.get("priority_score", 0)
    if (
        row.get("type_bulletin") == "Alerte"
        or (pd.notna(cvss) and float(cvss) >= thresholds["critical_cvss"])
        or (pd.notna(epss) and float(epss) >= thresholds["critical_epss"])
        or score >= 80
    ):
        return "Critique"
    if (pd.notna(cvss) and float(cvss) >= thresholds["min_cvss"]) or (
        pd.notna(epss) and float(epss) >= thresholds["min_epss"]
    ):
        return "Elevee"
    return "Surveillance"


def build_alerts(df: pd.DataFrame, config: dict[str, Any]) -> pd.DataFrame:
    thresholds = config["thresholds"]
    df = df.copy()
    df["alert_reference_date"] = df["date_derniere_revision"].combine_first(df["date_publication"])
    lookback_days = thresholds.get("lookback_days")
    if lookback_days:
        reference_date = df["alert_reference_date"].max()
        if pd.notna(reference_date):
            min_date = reference_date - pd.Timedelta(days=int(lookback_days))
            df = df[df["alert_reference_date"].ge(min_date)]

    rows = []
    for _, row in df.iterrows():
        labels = matched_labels(row, config["watchlist"])
        if not labels:
            continue
        cvss = row.get("cvss_score")
        epss = row.get("epss_score")
        is_relevant = (
            row.get("type_bulletin") == "Alerte"
            or (pd.notna(cvss) and float(cvss) >= thresholds["min_cvss"])
            or (pd.notna(epss) and float(epss) >= thresholds["min_epss"])
        )
        if not is_relevant:
            continue

        for label in labels:
            alert = row.to_dict()
            alert["watchlist_label"] = label
            rows.append(alert)

    alerts = pd.DataFrame(rows)
    if alerts.empty:
        return alerts

    alerts["priority_score"] = alerts.apply(lambda row: priority_score(row, thresholds), axis=1)
    alerts["priority_level"] = alerts.apply(lambda row: priority_level(row, thresholds), axis=1)
    alerts["description_courte"] = alerts["description"].apply(lambda value: compact(value, 320))
    alerts["produit_cible"] = alerts["produit"].combine_first(alerts["anssi_products"])
    alerts["vendor_cible"] = alerts["vendor"].combine_first(alerts["anssi_vendors"])

    alerts = alerts.sort_values(
        ["watchlist_label", "cve", "priority_score", "date_derniere_revision"],
        ascending=[True, True, False, False],
    ).drop_duplicates(["watchlist_label", "cve"], keep="first")

    return alerts.sort_values(
        ["priority_score", "epss_score", "cvss_score"], ascending=[False, False, False]
    ).reset_index(drop=True)


def alert_subject(label: str, alerts: pd.DataFrame) -> str:
    critical = int(alerts["priority_level"].eq("Critique").sum())
    high = int(alerts["priority_level"].eq("Elevee").sum())
    top = alerts.iloc[0]
    return (
        f"[ANSSI/CVE] {label} - {len(alerts)} alerte(s), "
        f"{critical} critique(s), top {top['cve']}"
    )


def alert_body(label: str, alerts: pd.DataFrame, config: dict[str, Any], recipient: dict[str, Any]) -> str:
    max_items = int(config["thresholds"].get("max_items_per_email", 8))
    selected = alerts.head(max_items)
    lines = [
        f"Bonjour {recipient['name']},",
        "",
        f"Voici la synthèse des vulnérabilités prioritaires détectées pour le périmètre : {label}.",
        "",
        f"Nombre total d'alertes : {len(alerts)}",
        f"Critiques : {int(alerts['priority_level'].eq('Critique').sum())}",
        f"Elevees : {int(alerts['priority_level'].eq('Elevee').sum())}",
        "",
        "Vulnerabilites prioritaires :",
    ]
    for index, row in selected.iterrows():
        cvss = "N/A" if pd.isna(row.get("cvss_score")) else f"{row['cvss_score']:.1f}"
        epss = "N/A" if pd.isna(row.get("epss_score")) else f"{row['epss_score']:.3f}"
        lines.extend(
            [
                "",
                f"- {row['cve']} | Priorite {row['priority_level']} | score {row['priority_score']}",
                f"  Bulletin : {row.get('id_anssi')} ({row.get('type_bulletin')})",
                f"  CVSS : {cvss} | EPSS : {epss}",
                f"  Produit/Vendor : {compact(row.get('vendor_cible'), 120)} / {compact(row.get('produit_cible'), 160)}",
                f"  Résumé : {compact(row.get('description_courte'), 260)}",
                f"  Lien : {row.get('lien_bulletin')}",
            ]
        )
    lines.extend(
        [
            "",
            "Actions recommandees :",
            "- verifier si les produits/versions cites sont presents dans le parc ;",
            "- prioriser les CVE critiques ou avec EPSS élevé ;",
            "- consulter les bulletins éditeur et ANSSI avant remédiation ;",
            "- documenter les decisions de patch, contournement ou acceptation du risque.",
            "",
            f"Cordialement,",
            config["mail"]["signature"],
        ]
    )
    return "\n".join(lines)


def build_email_previews(alerts: pd.DataFrame, config: dict[str, Any]) -> pd.DataFrame:
    rows = []
    for subscriber in config["subscribers"]:
        allowed_labels = set(subscriber.get("labels") or [])
        for label, group in alerts.groupby("watchlist_label"):
            if allowed_labels and label not in allowed_labels:
                continue
            subject = alert_subject(label, group)
            body = alert_body(label, group, config, subscriber)
            rows.append(
                {
                    "to_email": subscriber["email"],
                    "to_name": subscriber["name"],
                    "watchlist_label": label,
                    "subject": subject,
                    "body": body,
                    "alert_count": len(group),
                    "critical_count": int(group["priority_level"].eq("Critique").sum()),
                }
            )
    return pd.DataFrame(rows)


def write_email_markdown(emails: pd.DataFrame) -> None:
    ALERT_EMAILS_DIR.mkdir(parents=True, exist_ok=True)
    parts = ["# Aperçu des emails générés", ""]
    for idx, row in emails.iterrows():
        filename = f"email_{idx + 1:02d}_{re.sub(r'[^a-zA-Z0-9]+', '_', row['watchlist_label']).strip('_')}.md"
        content = f"""# {row['subject']}

**Destinataire :** {row['to_name']} <{row['to_email']}>

```text
{row['body']}
```
"""
        (ALERT_EMAILS_DIR / filename).write_text(content, encoding="utf-8")
        parts.append(f"- [{row['watchlist_label']}]({filename}) - {row['alert_count']} alerte(s)")
    (ALERT_EMAILS_DIR / "emails_preview.md").write_text("\n".join(parts) + "\n", encoding="utf-8")


def write_alert_figures(alerts: pd.DataFrame) -> None:
    ALERT_FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    by_level = alerts["priority_level"].value_counts().reindex(["Critique", "Elevee", "Surveillance"]).dropna()
    bar_chart(
        list(by_level.items()),
        ALERT_FIGURES_DIR / "alerts_by_priority.svg",
        "Alertes par niveau de priorité",
        "Apres filtrage par watchlist et seuils CVSS/EPSS",
        color="#d92d20",
        left_margin=190,
    )
    by_label = alerts["watchlist_label"].value_counts().head(12)
    bar_chart(
        list(by_label.items()),
        ALERT_FIGURES_DIR / "alerts_by_watchlist.svg",
        "Alertes par périmètre surveillé",
        "Nombre de CVE uniques par label de watchlist",
        color="#2563eb",
        left_margin=230,
    )
    top = alerts.head(12)
    bar_chart(
        [(f"{row.cve} ({row.watchlist_label})", row.priority_score) for row in top.itertuples(index=False)],
        ALERT_FIGURES_DIR / "top_priority_alerts.svg",
        "Top alertes prioritaires",
        "Score combine CVSS, EPSS et type de bulletin",
        color="#7c3aed",
        left_margin=310,
    )


def write_outputs(alerts: pd.DataFrame, emails: pd.DataFrame) -> None:
    ALERT_TABLES_DIR.mkdir(parents=True, exist_ok=True)
    ALERT_FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    ALERT_EMAILS_DIR.mkdir(parents=True, exist_ok=True)

    alerts.to_csv(ALERT_TABLES_DIR / "personalized_alerts.csv", index=False, encoding="utf-8")
    emails.to_csv(ALERT_TABLES_DIR / "email_previews.csv", index=False, encoding="utf-8")
    write_email_markdown(emails)
    write_alert_figures(alerts)

    summary = {
        "alerts": int(len(alerts)),
        "unique_cves": int(alerts["cve"].nunique()) if not alerts.empty else 0,
        "emails": int(len(emails)),
        "critical_alerts": int(alerts["priority_level"].eq("Critique").sum()) if not alerts.empty else 0,
        "high_alerts": int(alerts["priority_level"].eq("Elevee").sum()) if not alerts.empty else 0,
        "by_watchlist": alerts["watchlist_label"].value_counts().to_dict() if not alerts.empty else {},
    }
    ALERT_SUMMARY_PATH.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")


def build_alert_assets(project_root: Path = PROJECT_ROOT) -> tuple[pd.DataFrame, pd.DataFrame]:
    global CSV_PATH, CONFIG_PATH, ALERT_TABLES_DIR, ALERT_FIGURES_DIR, ALERT_EMAILS_DIR, ALERT_SUMMARY_PATH
    CSV_PATH = project_root / "outputs" / "anssi_cve_enriched.csv"
    CONFIG_PATH = project_root / "config" / "alert_config.json"
    ALERT_TABLES_DIR = project_root / "outputs" / "alert_tables"
    ALERT_FIGURES_DIR = project_root / "outputs" / "alert_figures"
    ALERT_EMAILS_DIR = project_root / "outputs" / "alert_emails"
    ALERT_SUMMARY_PATH = project_root / "outputs" / "alert_summary.json"

    config = load_config(CONFIG_PATH)
    df = load_alert_dataset(CSV_PATH)
    alerts = build_alerts(df, config)
    emails = build_email_previews(alerts, config)
    write_outputs(alerts, emails)
    return alerts, emails


def main() -> None:
    alerts, emails = build_alert_assets(PROJECT_ROOT)
    print(f"Alerts generated: {len(alerts)}")
    print(f"Email previews generated: {len(emails)}")
    print(alerts[["watchlist_label", "cve", "priority_level", "priority_score", "cvss_score", "epss_score"]].head(12).to_string(index=False))


if __name__ == "__main__":
    main()
