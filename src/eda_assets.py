from __future__ import annotations

import html
import json
import math
import re
from pathlib import Path
from typing import Iterable

import numpy as np
import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parents[1]
CSV_PATH = PROJECT_ROOT / "outputs" / "anssi_cve_enriched.csv"
FIGURES_DIR = PROJECT_ROOT / "outputs" / "figures"
TABLES_DIR = PROJECT_ROOT / "outputs" / "eda_tables"
SUMMARY_PATH = PROJECT_ROOT / "outputs" / "eda_summary.json"

EDA_COLUMNS = [
    "id_anssi",
    "titre_anssi",
    "type_bulletin",
    "date_publication",
    "date_derniere_revision",
    "cve",
    "cvss_score",
    "base_severity",
    "cvss_version",
    "cwe",
    "cwe_description",
    "epss_score",
    "epss_percentile",
    "epss_date",
    "vendor",
    "produit",
    "anssi_vendors",
    "anssi_products",
]

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "Non renseigné"]
SEVERITY_COLORS = {
    "CRITICAL": "#b42318",
    "HIGH": "#d92d20",
    "MEDIUM": "#f79009",
    "LOW": "#12b76a",
    "NONE": "#667085",
    "Non renseigné": "#98a2b3",
}


def read_eda_dataset(csv_path: Path = CSV_PATH) -> pd.DataFrame:
    df = pd.read_csv(csv_path, usecols=EDA_COLUMNS, low_memory=False)

    for column in ["date_publication", "date_derniere_revision", "epss_date"]:
        df[column] = pd.to_datetime(df[column], errors="coerce")

    for column in ["cvss_score", "epss_score", "epss_percentile"]:
        df[column] = pd.to_numeric(df[column], errors="coerce")

    severity = df["base_severity"].fillna("Non renseigné").astype(str).str.upper()
    severity = severity.replace(
        {
            "NAN": "Non renseigné",
            "NONE": "NONE",
            "NON RENSEIGNE": "Non renseigné",
        }
    )
    df["severity_clean"] = severity
    df.loc[df["severity_clean"].isin(["", "N/A", "NA"]), "severity_clean"] = "Non renseigné"
    df.loc[~df["severity_clean"].isin(SEVERITY_ORDER), "severity_clean"] = "Non renseigné"

    df["month"] = df["date_publication"].dt.to_period("M").astype(str)
    return df


def esc(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def trunc(value: object, limit: int = 42) -> str:
    text = re.sub(r"\s+", " ", "" if value is None else str(value)).strip()
    return text if len(text) <= limit else text[: limit - 1] + "..."


def ensure_dirs() -> None:
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    TABLES_DIR.mkdir(parents=True, exist_ok=True)


def write_svg(path: Path, body: str, width: int, height: int) -> None:
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">
<rect width="100%" height="100%" fill="#ffffff"/>
<style>
text {{ font-family: Arial, Helvetica, sans-serif; fill: #1f2937; }}
.title {{ font-size: 22px; font-weight: 700; }}
.subtitle {{ font-size: 12px; fill: #667085; }}
.axis {{ stroke: #d0d5dd; stroke-width: 1; }}
.tick {{ font-size: 11px; fill: #667085; }}
.label {{ font-size: 12px; }}
.value {{ font-size: 12px; font-weight: 700; }}
</style>
{body}
</svg>
"""
    path.write_text(svg, encoding="utf-8")


def bar_chart(
    data: Iterable[tuple[str, float]],
    path: Path,
    title: str,
    subtitle: str = "",
    color: str = "#2563eb",
    width: int = 980,
    bar_height: int = 26,
    left_margin: int = 270,
) -> None:
    values = [(str(k), float(v)) for k, v in data if pd.notna(v)]
    max_value = max([v for _, v in values], default=1.0)
    height = max(260, 105 + len(values) * (bar_height + 9))
    plot_width = width - left_margin - 95

    parts = [
        f'<text x="32" y="36" class="title">{esc(title)}</text>',
        f'<text x="32" y="58" class="subtitle">{esc(subtitle)}</text>' if subtitle else "",
    ]
    y = 88
    for label, value in values:
        bar_w = 0 if max_value == 0 else (value / max_value) * plot_width
        formatted_value = f"{value:,.0f}".replace(",", " ")
        parts.append(f'<text x="{left_margin - 14}" y="{y + 18}" class="label" text-anchor="end">{esc(trunc(label, 48))}</text>')
        parts.append(f'<rect x="{left_margin}" y="{y}" width="{bar_w:.1f}" height="{bar_height}" rx="3" fill="{color}"/>')
        estimated_text_width = max(44, len(formatted_value) * 8)
        if left_margin + bar_w + 12 + estimated_text_width > width - 18 and bar_w > estimated_text_width + 16:
            parts.append(
                f'<text x="{left_margin + bar_w - 8:.1f}" y="{y + 18}" class="value" '
                f'text-anchor="end" fill="#ffffff">{formatted_value}</text>'
            )
        else:
            parts.append(f'<text x="{left_margin + bar_w + 8}" y="{y + 18}" class="value">{formatted_value}</text>')
        y += bar_height + 9
    write_svg(path, "\n".join(parts), width, height)


def grouped_log_chart(
    table: pd.DataFrame,
    path: Path,
    title: str,
    subtitle: str,
    width: int = 980,
    height: int = 380,
) -> None:
    metrics = [
        ("lignes", "Lignes bulletin/CVE"),
        ("bulletins_uniques", "Bulletins uniques"),
        ("cve_uniques", "CVE uniques"),
    ]
    colors = {"Avis": "#2563eb", "Alerte": "#d92d20"}
    left, top = 250, 92
    plot_w = width - left - 80
    row_gap = 84
    bar_h = 22
    max_value = max(float(table[column].max()) for column, _ in metrics)
    max_log = math.log10(max(max_value, 1) + 1)

    parts = [
        f'<text x="32" y="36" class="title">{esc(title)}</text>',
        f'<text x="32" y="58" class="subtitle">{esc(subtitle)}</text>',
    ]

    for metric_index, (column, label) in enumerate(metrics):
        y0 = top + metric_index * row_gap
        parts.append(f'<text x="32" y="{y0 + 28}" class="label">{esc(label)}</text>')
        for type_index, bulletin_type in enumerate(["Avis", "Alerte"]):
            row = table.loc[table["type_bulletin"] == bulletin_type]
            value = float(row[column].iloc[0]) if not row.empty else 0.0
            value_log = math.log10(value + 1)
            bar_w = (value_log / max_log) * plot_w if max_log else 0
            y = y0 + type_index * (bar_h + 8)
            formatted_value = f"{value:,.0f}".replace(",", " ")
            parts.append(f'<text x="{left - 14}" y="{y + 16}" class="tick" text-anchor="end">{esc(bulletin_type)}</text>')
            parts.append(f'<rect x="{left}" y="{y}" width="{bar_w:.1f}" height="{bar_h}" rx="3" fill="{colors[bulletin_type]}"/>')
            parts.append(f'<text x="{left + bar_w + 8:.1f}" y="{y + 16}" class="value">{formatted_value}</text>')

    legend_y = height - 42
    legend_x = left
    for bulletin_type in ["Avis", "Alerte"]:
        parts.append(f'<rect x="{legend_x}" y="{legend_y}" width="14" height="14" fill="{colors[bulletin_type]}"/>')
        parts.append(f'<text x="{legend_x + 20}" y="{legend_y + 12}" class="tick">{bulletin_type}</text>')
        legend_x += 90
    write_svg(path, "\n".join(parts), width, height)


def histogram(
    values: pd.Series,
    path: Path,
    title: str,
    subtitle: str,
    bins: int,
    value_range: tuple[float, float],
    color: str,
    width: int = 980,
    height: int = 430,
) -> None:
    clean = values.dropna().astype(float)
    counts, edges = np.histogram(clean, bins=bins, range=value_range)
    left, right, top, bottom = 70, 35, 85, 62
    plot_w = width - left - right
    plot_h = height - top - bottom
    max_count = max(counts.max(), 1)
    bar_gap = 3
    bar_w = plot_w / bins - bar_gap

    parts = [
        f'<text x="32" y="36" class="title">{esc(title)}</text>',
        f'<text x="32" y="58" class="subtitle">{esc(subtitle)}</text>',
        f'<line x1="{left}" y1="{top + plot_h}" x2="{left + plot_w}" y2="{top + plot_h}" class="axis"/>',
        f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top + plot_h}" class="axis"/>',
    ]
    for idx, count in enumerate(counts):
        x = left + idx * (plot_w / bins)
        h = (count / max_count) * plot_h
        y = top + plot_h - h
        parts.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_w:.1f}" height="{h:.1f}" fill="{color}"/>')
    for tick in np.linspace(value_range[0], value_range[1], 6):
        x = left + ((tick - value_range[0]) / (value_range[1] - value_range[0])) * plot_w
        parts.append(f'<text x="{x:.1f}" y="{top + plot_h + 28}" class="tick" text-anchor="middle">{tick:.1f}</text>')
    parts.append(f'<text x="{left - 10}" y="{top + 5}" class="tick" text-anchor="end">{int(max_count):,}</text>'.replace(",", " "))
    write_svg(path, "\n".join(parts), width, height)


def line_chart(data: pd.DataFrame, path: Path, title: str, subtitle: str) -> None:
    width, height = 1100, 460
    left, right, top, bottom = 78, 40, 90, 70
    plot_w = width - left - right
    plot_h = height - top - bottom
    values = data["vulnérabilités"].astype(float).to_numpy()
    max_value = max(values.max() if len(values) else 0, 1)
    points = []
    for i, value in enumerate(values):
        x = left + (i / max(len(values) - 1, 1)) * plot_w
        y = top + plot_h - (value / max_value) * plot_h
        points.append((x, y))
    polyline = " ".join(f"{x:.1f},{y:.1f}" for x, y in points)

    parts = [
        f'<text x="32" y="36" class="title">{esc(title)}</text>',
        f'<text x="32" y="58" class="subtitle">{esc(subtitle)}</text>',
        f'<line x1="{left}" y1="{top + plot_h}" x2="{left + plot_w}" y2="{top + plot_h}" class="axis"/>',
        f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top + plot_h}" class="axis"/>',
        f'<polyline points="{polyline}" fill="none" stroke="#2563eb" stroke-width="2.5"/>',
    ]
    for x, y in points:
        parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="2.2" fill="#2563eb"/>')
    if len(data):
        step = max(1, len(data) // 10)
        for i in range(0, len(data), step):
            x, _ = points[i]
            parts.append(f'<text x="{x:.1f}" y="{top + plot_h + 28}" class="tick" text-anchor="middle">{esc(data.iloc[i]["month"])}</text>')
    parts.append(f'<text x="{left - 10}" y="{top + 5}" class="tick" text-anchor="end">{int(max_value):,}</text>'.replace(",", " "))
    write_svg(path, "\n".join(parts), width, height)


def scatter_chart(df: pd.DataFrame, path: Path) -> None:
    width, height = 980, 560
    left, right, top, bottom = 80, 40, 88, 70
    plot_w = width - left - right
    plot_h = height - top - bottom
    sample = df.dropna(subset=["cvss_score", "epss_score", "severity_clean"]).copy()
    if len(sample) > 5500:
        sample = sample.sample(5500, random_state=42)

    parts = [
        '<text x="32" y="36" class="title">Relation CVSS / EPSS</text>',
        f'<text x="32" y="58" class="subtitle">Echantillon de {len(sample):,} points parmi les lignes avec deux scores</text>'.replace(",", " "),
        f'<line x1="{left}" y1="{top + plot_h}" x2="{left + plot_w}" y2="{top + plot_h}" class="axis"/>',
        f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top + plot_h}" class="axis"/>',
        f'<line x1="{left}" y1="{top + plot_h * 0.5}" x2="{left + plot_w}" y2="{top + plot_h * 0.5}" stroke="#f2c94c" stroke-dasharray="5 5"/>',
        f'<text x="{left + plot_w - 6}" y="{top + plot_h * 0.5 - 8}" class="tick" text-anchor="end">EPSS 0.5</text>',
    ]
    for _, row in sample.iterrows():
        x = left + (min(max(row["cvss_score"], 0), 10) / 10) * plot_w
        y = top + plot_h - (min(max(row["epss_score"], 0), 1) * plot_h)
        color = SEVERITY_COLORS.get(row["severity_clean"], "#667085")
        parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="2.4" fill="{color}" opacity="0.35"/>')
    for tick in range(0, 11, 2):
        x = left + tick / 10 * plot_w
        parts.append(f'<text x="{x:.1f}" y="{top + plot_h + 28}" class="tick" text-anchor="middle">{tick}</text>')
    for tick in np.linspace(0, 1, 6):
        y = top + plot_h - tick * plot_h
        parts.append(f'<text x="{left - 10}" y="{y + 4:.1f}" class="tick" text-anchor="end">{tick:.1f}</text>')
    parts.append(f'<text x="{left + plot_w / 2}" y="{height - 18}" class="label" text-anchor="middle">Score CVSS</text>')
    parts.append(f'<text x="22" y="{top + plot_h / 2}" class="label" transform="rotate(-90 22 {top + plot_h / 2})" text-anchor="middle">Score EPSS</text>')
    write_svg(path, "\n".join(parts), width, height)


def stacked_severity_chart(table: pd.DataFrame, path: Path) -> None:
    width, height = 980, 350
    left, top = 190, 95
    bar_w, bar_h = 680, 42
    parts = [
        '<text x="32" y="36" class="title">Sévérité par type de bulletin</text>',
        '<text x="32" y="58" class="subtitle">Comparaison des avis et alertes apres enrichissement CVSS</text>',
    ]
    for row_idx, bulletin_type in enumerate(table.index):
        y = top + row_idx * 82
        total = table.loc[bulletin_type].sum()
        x = left
        parts.append(f'<text x="{left - 20}" y="{y + 27}" class="label" text-anchor="end">{esc(bulletin_type)}</text>')
        for severity in SEVERITY_ORDER:
            value = table.loc[bulletin_type].get(severity, 0)
            if value == 0 or total == 0:
                continue
            w = value / total * bar_w
            parts.append(f'<rect x="{x:.1f}" y="{y}" width="{w:.1f}" height="{bar_h}" fill="{SEVERITY_COLORS[severity]}"/>')
            if w > 50:
                parts.append(f'<text x="{x + w / 2:.1f}" y="{y + 27}" class="tick" text-anchor="middle" fill="#fff">{value:,.0f}</text>'.replace(",", " "))
            x += w
        parts.append(f'<text x="{left + bar_w + 14}" y="{y + 27}" class="value">{total:,.0f}</text>'.replace(",", " "))
    legend_x = 220
    legend_y = height - 55
    for severity in SEVERITY_ORDER:
        parts.append(f'<rect x="{legend_x}" y="{legend_y}" width="14" height="14" fill="{SEVERITY_COLORS[severity]}"/>')
        parts.append(f'<text x="{legend_x + 20}" y="{legend_y + 12}" class="tick">{esc(severity)}</text>')
        legend_x += 135
    write_svg(path, "\n".join(parts), width, height)


def boxplot_chart(records: pd.DataFrame, path: Path) -> None:
    width, height = 980, 460
    left, right, top, bottom = 250, 45, 82, 65
    plot_w = width - left - right
    row_h = 34
    parts = [
        '<text x="32" y="36" class="title">Dispersion CVSS par vendor</text>',
        '<text x="32" y="58" class="subtitle">Top vendors avec scores CVSS disponibles</text>',
        f'<line x1="{left}" y1="{top + len(records) * row_h + 16}" x2="{left + plot_w}" y2="{top + len(records) * row_h + 16}" class="axis"/>',
    ]
    for tick in range(0, 11, 2):
        x = left + tick / 10 * plot_w
        parts.append(f'<line x1="{x:.1f}" y1="{top - 5}" x2="{x:.1f}" y2="{top + len(records) * row_h + 16}" stroke="#eef2f6"/>')
        parts.append(f'<text x="{x:.1f}" y="{top + len(records) * row_h + 40}" class="tick" text-anchor="middle">{tick}</text>')
    for idx, row in records.iterrows():
        y = top + idx * row_h + 14
        values = {name: left + row[name] / 10 * plot_w for name in ["min", "q1", "median", "q3", "max"]}
        parts.append(f'<text x="{left - 14}" y="{y + 4}" class="label" text-anchor="end">{esc(trunc(row["vendor"], 38))}</text>')
        parts.append(f'<line x1="{values["min"]:.1f}" y1="{y}" x2="{values["max"]:.1f}" y2="{y}" stroke="#667085" stroke-width="1.4"/>')
        parts.append(f'<rect x="{values["q1"]:.1f}" y="{y - 9}" width="{values["q3"] - values["q1"]:.1f}" height="18" fill="#dbeafe" stroke="#2563eb"/>')
        parts.append(f'<line x1="{values["median"]:.1f}" y1="{y - 10}" x2="{values["median"]:.1f}" y2="{y + 10}" stroke="#1d4ed8" stroke-width="2"/>')
        parts.append(f'<text x="{left + plot_w + 12}" y="{y + 4}" class="tick">n={int(row["n"])}</text>')
    write_svg(path, "\n".join(parts), width, height)


def split_values(series: pd.Series) -> pd.Series:
    split = series.dropna().astype(str).str.split(r",\s*", regex=True).explode().str.strip()
    split = split[(split != "") & (split.str.lower() != "nan") & (split.str.lower() != "n/a")]
    return split


def build_tables(df: pd.DataFrame) -> dict[str, pd.DataFrame]:
    severity_counts = (
        df["severity_clean"]
        .value_counts()
        .reindex(SEVERITY_ORDER)
        .fillna(0)
        .astype(int)
        .rename_axis("severity")
        .reset_index(name="lignes")
    )
    type_counts = df["type_bulletin"].value_counts().rename_axis("type_bulletin").reset_index(name="lignes")
    type_summary = (
        df.groupby("type_bulletin")
        .agg(
            lignes=("cve", "count"),
            bulletins_uniques=("id_anssi", "nunique"),
            cve_uniques=("cve", "nunique"),
        )
        .reset_index()
        .sort_values("lignes", ascending=False)
    )

    coverage = pd.DataFrame(
        [
            ("CVSS", df["cvss_score"].notna().sum()),
            ("EPSS", df["epss_score"].notna().sum()),
            ("CWE", df["cwe"].notna().sum()),
            ("Vendor MITRE", df["vendor"].notna().sum()),
            ("Produit MITRE", df["produit"].notna().sum()),
            ("Vendor ANSSI", df["anssi_vendors"].notna().sum()),
            ("Produit ANSSI", df["anssi_products"].notna().sum()),
        ],
        columns=["champ", "lignes_renseignées"],
    )
    coverage["taux"] = coverage["lignes_renseignées"] / len(df)

    cwe_base = df.dropna(subset=["cwe"]).drop_duplicates(["cve", "cwe"]).copy()
    cwe_descriptions = (
        cwe_base.dropna(subset=["cwe_description"])
        .groupby("cwe")["cwe_description"]
        .agg(lambda values: values.value_counts().index[0])
    )
    top_cwe = (
        cwe_base.groupby("cwe")["cve"]
        .nunique()
        .sort_values(ascending=False)
        .head(15)
        .rename("cve_uniques")
        .reset_index()
    )
    top_cwe["description"] = top_cwe["cwe"].map(cwe_descriptions).fillna("")
    top_cwe["cwe_label"] = top_cwe["cwe"] + " - " + top_cwe["description"]

    vendor_df = df[["cve", "vendor", "anssi_vendors"]].copy()
    vendor_df["vendor_final"] = vendor_df["vendor"].combine_first(vendor_df["anssi_vendors"])
    vendor_df["vendor"] = vendor_df["vendor_final"].dropna().astype(str).str.split(r",\s*", regex=True)
    vendor_df = vendor_df.explode("vendor")
    vendor_df["vendor"] = vendor_df["vendor"].astype(str).str.strip()
    vendor_df = vendor_df[(vendor_df["vendor"] != "") & (vendor_df["vendor"].str.lower() != "nan") & (vendor_df["vendor"].str.lower() != "n/a")]
    top_vendors = (
        vendor_df.groupby("vendor")
        .agg(cve_uniques=("cve", "nunique"), occurrences=("cve", "count"))
        .sort_values(["cve_uniques", "occurrences"], ascending=False)
        .head(15)
        .reset_index()
    )

    product_df = df[["cve", "produit", "anssi_products"]].copy()
    product_df["produit_final"] = product_df["produit"].combine_first(product_df["anssi_products"])
    product_df["produit"] = product_df["produit_final"].dropna().astype(str).str.split(r",\s*", regex=True)
    product_df = product_df.explode("produit")
    product_df["produit"] = product_df["produit"].astype(str).str.strip()
    product_df = product_df[(product_df["produit"] != "") & (product_df["produit"].str.lower() != "nan") & (product_df["produit"].str.lower() != "n/a")]
    top_products = (
        product_df.groupby("produit")
        .agg(cve_uniques=("cve", "nunique"), occurrences=("cve", "count"))
        .sort_values(["cve_uniques", "occurrences"], ascending=False)
        .head(15)
        .reset_index()
    )

    monthly = (
        df.dropna(subset=["date_publication"])
        .groupby("month")
        .agg(
            vulnérabilités=("cve", "count"),
            cve_uniques=("cve", "nunique"),
            bulletins=("id_anssi", "nunique"),
        )
        .reset_index()
        .sort_values("month")
    )

    stacked = pd.crosstab(df["type_bulletin"], df["severity_clean"]).reindex(columns=SEVERITY_ORDER, fill_value=0)

    vendor_cvss = df[["vendor", "cvss_score"]].dropna()
    vendor_exploded = vendor_cvss.assign(vendor=vendor_cvss["vendor"].str.split(r",\s*", regex=True)).explode("vendor")
    top_vendor_names = vendor_exploded["vendor"].value_counts().head(10).index
    box_rows = []
    for vendor in top_vendor_names:
        values = vendor_exploded.loc[vendor_exploded["vendor"] == vendor, "cvss_score"].astype(float)
        if len(values) < 5:
            continue
        box_rows.append(
            {
                "vendor": vendor,
                "min": float(values.min()),
                "q1": float(values.quantile(0.25)),
                "median": float(values.quantile(0.50)),
                "q3": float(values.quantile(0.75)),
                "max": float(values.max()),
                "n": int(len(values)),
            }
        )
    boxplot = pd.DataFrame(box_rows)

    return {
        "severity_counts": severity_counts,
        "type_counts": type_counts,
        "type_summary": type_summary,
        "coverage": coverage,
        "top_cwe": top_cwe,
        "top_vendors": top_vendors,
        "top_products": top_products,
        "monthly": monthly,
        "stacked_severity": stacked,
        "vendor_cvss_boxplot": boxplot,
    }


def write_tables(tables: dict[str, pd.DataFrame]) -> None:
    for name, table in tables.items():
        table.to_csv(TABLES_DIR / f"{name}.csv", index=True if name == "stacked_severity" else False, encoding="utf-8")


def write_figures(df: pd.DataFrame, tables: dict[str, pd.DataFrame]) -> None:
    bar_chart(
        [(row.champ, row.taux * 100) for row in tables["coverage"].itertuples(index=False)],
        FIGURES_DIR / "coverage.svg",
        "Taux de couverture des champs clefs",
        "Pourcentage de lignes renseignées dans le CSV consolidé",
        color="#344054",
        left_margin=210,
    )
    bar_chart(
        [(row.type_bulletin, row.lignes) for row in tables["type_counts"].itertuples(index=False)],
        FIGURES_DIR / "type_bulletin.svg",
        "Volume par type de bulletin",
        "Nombre de lignes bulletin/CVE après consolidation",
        color="#2563eb",
        left_margin=190,
    )
    grouped_log_chart(
        tables["type_summary"],
        FIGURES_DIR / "type_bulletin_summary.svg",
        "Avis vs alertes : lignes, bulletins et CVE",
        "Échelle logarithmique pour rendre visible l'écart de volume",
    )
    bar_chart(
        [(row.severity, row.lignes) for row in tables["severity_counts"].itertuples(index=False)],
        FIGURES_DIR / "severity.svg",
        "Répartition par sévérité CVSS",
        "Les valeurs non renseignées correspondent aux CVE sans score exploitable dans MITRE",
        color="#d92d20",
        left_margin=210,
    )
    histogram(
        df["cvss_score"],
        FIGURES_DIR / "cvss_histogram.svg",
        "Distribution des scores CVSS",
        "Scores entre 0 et 10 pour les lignes enrichies",
        bins=20,
        value_range=(0, 10),
        color="#d92d20",
    )
    histogram(
        df["epss_score"],
        FIGURES_DIR / "epss_histogram.svg",
        "Distribution des scores EPSS",
        "Probabilité d'exploitation entre 0 et 1",
        bins=20,
        value_range=(0, 1),
        color="#12b76a",
    )
    scatter_chart(df, FIGURES_DIR / "cvss_vs_epss.svg")
    bar_chart(
        [(row.cwe_label, row.cve_uniques) for row in tables["top_cwe"].itertuples(index=False)],
        FIGURES_DIR / "top_cwe.svg",
        "Top CWE",
        "Classement par nombre de CVE uniques, regroupé par code CWE",
        color="#7c3aed",
        left_margin=430,
    )
    bar_chart(
        [(row.vendor, row.cve_uniques) for row in tables["top_vendors"].itertuples(index=False)],
        FIGURES_DIR / "top_vendors.svg",
        "Top vendors affectés",
        "Classement par nombre de CVE uniques",
        color="#0e7490",
        left_margin=285,
    )
    bar_chart(
        [(row.produit, row.cve_uniques) for row in tables["top_products"].itertuples(index=False)],
        FIGURES_DIR / "top_products.svg",
        "Top produits affectés",
        "Classement par nombre de CVE uniques",
        color="#ea580c",
        left_margin=340,
    )
    line_chart(
        tables["monthly"],
        FIGURES_DIR / "monthly_evolution.svg",
        "Évolution temporelle des vulnérabilités",
        "Nombre de lignes bulletin/CVE par mois de publication",
    )
    stacked_severity_chart(tables["stacked_severity"], FIGURES_DIR / "severity_by_type.svg")
    if not tables["vendor_cvss_boxplot"].empty:
        boxplot_chart(tables["vendor_cvss_boxplot"], FIGURES_DIR / "vendor_cvss_boxplot.svg")


def write_summary(df: pd.DataFrame, tables: dict[str, pd.DataFrame]) -> None:
    high_epss = df[df["epss_score"] >= 0.8]["cve"].nunique()
    critical = df[df["severity_clean"] == "CRITICAL"]["cve"].nunique()
    both = df[(df["severity_clean"] == "CRITICAL") & (df["epss_score"] >= 0.8)]["cve"].nunique()
    summary = {
        "rows": int(len(df)),
        "unique_cves": int(df["cve"].nunique()),
        "unique_bulletins": int(df["id_anssi"].nunique()),
        "date_min": str(df["date_publication"].min().date()) if df["date_publication"].notna().any() else None,
        "date_max": str(df["date_publication"].max().date()) if df["date_publication"].notna().any() else None,
        "cvss_coverage": float(df["cvss_score"].notna().mean()),
        "epss_coverage": float(df["epss_score"].notna().mean()),
        "cwe_coverage": float(df["cwe"].notna().mean()),
        "critical_unique_cves": int(critical),
        "high_epss_unique_cves": int(high_epss),
        "critical_and_high_epss_unique_cves": int(both),
        "top_vendor": tables["top_vendors"].iloc[0].to_dict() if not tables["top_vendors"].empty else None,
        "top_product": tables["top_products"].iloc[0].to_dict() if not tables["top_products"].empty else None,
        "top_cwe": tables["top_cwe"].iloc[0].to_dict() if not tables["top_cwe"].empty else None,
    }
    SUMMARY_PATH.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")


def build_eda_assets(project_root: Path = PROJECT_ROOT) -> tuple[pd.DataFrame, dict[str, pd.DataFrame]]:
    global CSV_PATH, FIGURES_DIR, TABLES_DIR, SUMMARY_PATH
    CSV_PATH = project_root / "outputs" / "anssi_cve_enriched.csv"
    FIGURES_DIR = project_root / "outputs" / "figures"
    TABLES_DIR = project_root / "outputs" / "eda_tables"
    SUMMARY_PATH = project_root / "outputs" / "eda_summary.json"

    ensure_dirs()
    df = read_eda_dataset(CSV_PATH)
    tables = build_tables(df)
    write_tables(tables)
    write_figures(df, tables)
    write_summary(df, tables)
    return df, tables


def main() -> None:
    df, _ = build_eda_assets(PROJECT_ROOT)
    print(f"EDA assets written under: {PROJECT_ROOT / 'outputs'}")
    print(f"Rows analysed: {len(df)}")
    print(f"Unique CVE: {df['cve'].nunique()}")


if __name__ == "__main__":
    main()
