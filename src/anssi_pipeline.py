from __future__ import annotations

import argparse
import json
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

import pandas as pd


CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,7}")
CVSS_KEYS = ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0")
PROJECT_ROOT = Path(__file__).resolve().parents[1]


@dataclass
class JsonStore:
    """Read JSON files from the project zip archive, with an extracted-data fallback."""

    root: Path
    zip_path: Path

    def __post_init__(self) -> None:
        if not self.zip_path.exists():
            raise FileNotFoundError(f"Missing archive: {self.zip_path}")
        self.archive = zipfile.ZipFile(self.zip_path)
        self.infos = self.archive.infolist()
        self.names = {info.filename for info in self.infos}

    def close(self) -> None:
        self.archive.close()

    def list_files(self, rel_dir: str) -> list[str]:
        prefix = rel_dir.rstrip("/") + "/"
        files = []
        for name in self.names:
            if not name.startswith(prefix) or name.endswith("/"):
                continue
            child = name[len(prefix) :]
            if "/" not in child:
                files.append(child)
        return sorted(files)

    def read_json(self, rel_path: str) -> dict[str, Any] | None:
        rel_path = rel_path.replace("\\", "/")
        if rel_path in self.names:
            return json.loads(self.archive.read(rel_path).decode("utf-8"))

        path = self.root / rel_path
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
        return None

    def read_json_info(self, info: zipfile.ZipInfo) -> dict[str, Any]:
        return json.loads(self.archive.read(info).decode("utf-8"))


def first_revision_date(bulletin: dict[str, Any]) -> str | None:
    revisions = bulletin.get("revisions") or []
    dates = [item.get("revision_date") for item in revisions if item.get("revision_date")]
    return min(dates) if dates else None


def last_revision_date(bulletin: dict[str, Any]) -> str | None:
    revisions = bulletin.get("revisions") or []
    dates = [item.get("revision_date") for item in revisions if item.get("revision_date")]
    return max(dates) if dates else None


def unique_join(values: Iterable[str | None]) -> str | None:
    clean = sorted({value.strip() for value in values if value and value.strip() and value != "n/a"})
    return ", ".join(clean) if clean else None


def extract_cves_from_bulletin(bulletin: dict[str, Any]) -> list[str]:
    cves_from_key = [
        item.get("name")
        for item in bulletin.get("cves", [])
        if isinstance(item, dict) and item.get("name")
    ]
    cves_from_regex = CVE_PATTERN.findall(json.dumps(bulletin, ensure_ascii=False))
    return sorted(set(cves_from_key + cves_from_regex))


def anssi_link(reference: str, bulletin_type: str) -> str:
    slug = "alerte" if bulletin_type == "Alerte" else "avis"
    return f"https://www.cert.ssi.gouv.fr/{slug}/{reference}/"


def parse_affected_systems(bulletin: dict[str, Any]) -> dict[str, str | None]:
    systems = bulletin.get("affected_systems") or []
    vendors: list[str | None] = []
    products: list[str | None] = []
    descriptions: list[str | None] = []

    for system in systems:
        descriptions.append(system.get("description"))
        product = system.get("product") or {}
        products.append(product.get("name"))
        vendor = product.get("vendor") or {}
        vendors.append(vendor.get("name"))

    return {
        "anssi_vendors": unique_join(vendors),
        "anssi_products": unique_join(products),
        "anssi_affected_systems": " | ".join(
            item.strip() for item in descriptions if item and item.strip()
        )
        or None,
    }


def iter_cve_sections(cve_record: dict[str, Any]) -> Iterable[dict[str, Any]]:
    containers = cve_record.get("containers") or {}
    cna = containers.get("cna")
    if isinstance(cna, dict):
        yield cna
    for adp in containers.get("adp") or []:
        if isinstance(adp, dict):
            yield adp


def severity_from_score(score: float | None) -> str | None:
    if score is None:
        return None
    if score >= 9:
        return "CRITICAL"
    if score >= 7:
        return "HIGH"
    if score >= 4:
        return "MEDIUM"
    return "LOW"


def parse_mitre(cve_id: str, record: dict[str, Any] | None) -> dict[str, Any]:
    empty = {
        "cve": cve_id,
        "description": None,
        "cvss_score": None,
        "base_severity": None,
        "cvss_version": None,
        "cwe": None,
        "cwe_description": None,
        "vendor": None,
        "produit": None,
        "versions_affectees": None,
    }
    if record is None:
        return empty

    description = None
    cvss_score = None
    base_severity = None
    cvss_version = None
    cwe = None
    cwe_description = None

    vendors: list[str | None] = []
    products: list[str | None] = []
    affected_versions: list[str] = []

    for section in iter_cve_sections(record):
        if description is None:
            descriptions = section.get("descriptions") or []
            if descriptions:
                description = descriptions[0].get("value")

        if cvss_score is None:
            for metric in section.get("metrics") or []:
                for key in CVSS_KEYS:
                    if key not in metric:
                        continue
                    cvss = metric[key]
                    cvss_score = cvss.get("baseScore")
                    base_severity = cvss.get("baseSeverity")
                    cvss_version = cvss.get("version") or key.replace("cvssV", "")
                    break
                if cvss_score is not None:
                    break

        if cwe is None:
            for problem_type in section.get("problemTypes") or []:
                for desc in problem_type.get("descriptions") or []:
                    candidate = desc.get("cweId")
                    if candidate and candidate not in {"n/a", "NVD-CWE-noinfo", "NVD-CWE-Other"}:
                        cwe = candidate
                        cwe_description = desc.get("description")
                        break
                if cwe is not None:
                    break

    cna = (record.get("containers") or {}).get("cna") or {}
    for item in cna.get("affected") or []:
        vendor = item.get("vendor")
        product = item.get("product")
        vendors.append(vendor)
        products.append(product)

        versions = [
            version.get("version")
            for version in item.get("versions") or []
            if version.get("status") == "affected"
            and version.get("version")
            and version.get("version") != "n/a"
        ]
        if versions:
            label = product or "unknown product"
            affected_versions.append(f"{label}: {', '.join(versions)}")

    try:
        cvss_score = float(cvss_score) if cvss_score is not None else None
    except (TypeError, ValueError):
        cvss_score = None

    return {
        "cve": cve_id,
        "description": description,
        "cvss_score": cvss_score,
        "base_severity": base_severity or severity_from_score(cvss_score),
        "cvss_version": cvss_version,
        "cwe": cwe,
        "cwe_description": None if cwe_description == "n/a" else cwe_description,
        "vendor": unique_join(vendors),
        "produit": unique_join(products),
        "versions_affectees": " | ".join(affected_versions) if affected_versions else None,
    }


def parse_first(cve_id: str, record: dict[str, Any] | None) -> dict[str, Any]:
    if not record:
        return {"cve": cve_id, "epss_score": None, "epss_percentile": None, "epss_date": None}
    rows = record.get("data") or []
    if not rows:
        return {"cve": cve_id, "epss_score": None, "epss_percentile": None, "epss_date": None}
    row = rows[0]

    def to_float(value: Any) -> float | None:
        try:
            return float(value)
        except (TypeError, ValueError):
            return None

    return {
        "cve": cve_id,
        "epss_score": to_float(row.get("epss")),
        "epss_percentile": to_float(row.get("percentile")),
        "epss_date": row.get("date"),
    }


def build_dataset(root: Path, limit_per_type: int | None = None) -> pd.DataFrame:
    zip_candidates = [root / "data.zip", root / "data_archive" / "data.zip"]
    zip_path = next((path for path in zip_candidates if path.exists()), zip_candidates[0])
    store = JsonStore(root=root, zip_path=zip_path)
    try:
        rows: list[dict[str, Any]] = []
        counts = {"Alerte": 0, "Avis": 0}
        bulletin_prefixes = {
            "data/alertes/": "Alerte",
            "data/Avis/": "Avis",
        }

        # Read bulletins in archive order. This is much faster than thousands of
        # random zip reads on synced folders.
        for info in store.infos:
            if info.is_dir():
                continue
            bulletin_type = None
            for prefix, candidate_type in bulletin_prefixes.items():
                if info.filename.startswith(prefix):
                    child = info.filename[len(prefix) :]
                    if "/" not in child:
                        bulletin_type = candidate_type
                    break
            if bulletin_type is None:
                continue
            if limit_per_type is not None and counts[bulletin_type] >= limit_per_type:
                continue

            bulletin = store.read_json_info(info)
            counts[bulletin_type] += 1
            bulletin_id = Path(info.filename).name
            reference = bulletin.get("reference") or bulletin_id
            cves = extract_cves_from_bulletin(bulletin)
            affected = parse_affected_systems(bulletin)
            for cve in cves:
                rows.append(
                    {
                        "id_anssi": reference,
                        "titre_anssi": bulletin.get("title"),
                        "type_bulletin": bulletin_type,
                        "date_publication": first_revision_date(bulletin),
                        "date_derniere_revision": last_revision_date(bulletin),
                        "lien_bulletin": anssi_link(reference, bulletin_type),
                        "json_url": anssi_link(reference, bulletin_type) + "json/",
                        "cve": cve,
                        "summary_anssi": bulletin.get("summary"),
                        **affected,
                    }
                )

        df_cves = pd.DataFrame(rows)
        if df_cves.empty:
            return df_cves

        unique_cves = sorted(df_cves["cve"].dropna().unique())
        needed_mitre = {f"data/mitre/{cve_id}": cve_id for cve_id in unique_cves}
        needed_first = {f"data/first/{cve_id}": cve_id for cve_id in unique_cves}
        mitre_records: dict[str, dict[str, Any]] = {}
        first_records: dict[str, dict[str, Any]] = {}

        # Load only useful MITRE/FIRST files while scanning the zip once. This keeps
        # the project usable without extracting 78k JSON files.
        for info in store.infos:
            if info.is_dir():
                continue
            cve_id = needed_mitre.get(info.filename)
            if cve_id is not None:
                mitre_records[cve_id] = store.read_json_info(info)
                continue
            cve_id = needed_first.get(info.filename)
            if cve_id is not None:
                first_records[cve_id] = store.read_json_info(info)
                continue
            if len(mitre_records) == len(unique_cves) and len(first_records) == len(unique_cves):
                break

        enriched_rows = []
        for cve_id in unique_cves:
            mitre = parse_mitre(cve_id, mitre_records.get(cve_id))
            epss = parse_first(cve_id, first_records.get(cve_id))
            enriched_rows.append({**mitre, **epss})

        df_enriched = pd.DataFrame(enriched_rows)
        df_final = df_cves.merge(df_enriched, on="cve", how="left")

        for column in ("date_publication", "date_derniere_revision"):
            df_final[column] = pd.to_datetime(df_final[column], errors="coerce")
        df_final["cvss_score"] = pd.to_numeric(df_final["cvss_score"], errors="coerce")
        df_final["epss_score"] = pd.to_numeric(df_final["epss_score"], errors="coerce")
        df_final["epss_percentile"] = pd.to_numeric(df_final["epss_percentile"], errors="coerce")

        ordered_columns = [
            "id_anssi",
            "titre_anssi",
            "type_bulletin",
            "date_publication",
            "date_derniere_revision",
            "lien_bulletin",
            "json_url",
            "cve",
            "cvss_score",
            "base_severity",
            "cvss_version",
            "cwe",
            "cwe_description",
            "epss_score",
            "epss_percentile",
            "epss_date",
            "description",
            "vendor",
            "produit",
            "versions_affectees",
            "anssi_vendors",
            "anssi_products",
            "anssi_affected_systems",
            "summary_anssi",
        ]
        return df_final[ordered_columns].drop_duplicates().reset_index(drop=True)
    finally:
        store.close()


def write_summary(df: pd.DataFrame, output_path: Path) -> None:
    summary = {
        "rows": int(len(df)),
        "unique_cves": int(df["cve"].nunique()) if "cve" in df else 0,
        "unique_bulletins": int(df["id_anssi"].nunique()) if "id_anssi" in df else 0,
        "cvss_present": int(df["cvss_score"].notna().sum()) if "cvss_score" in df else 0,
        "epss_present": int(df["epss_score"].notna().sum()) if "epss_score" in df else 0,
        "cwe_present": int(df["cwe"].notna().sum()) if "cwe" in df else 0,
        "by_type": df["type_bulletin"].value_counts(dropna=False).to_dict()
        if "type_bulletin" in df
        else {},
        "by_severity": df["base_severity"].value_counts(dropna=False).to_dict()
        if "base_severity" in df
        else {},
    }
    output_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Build the enriched ANSSI/CVE dataset.")
    parser.add_argument("--root", type=Path, default=PROJECT_ROOT, help="Project root directory.")
    parser.add_argument("--output", type=Path, default=None, help="Output CSV path.")
    parser.add_argument("--limit-per-type", type=int, default=None, help="Small debug run limit.")
    args = parser.parse_args()

    root = args.root.resolve()
    output = args.output or root / "outputs" / "anssi_cve_enriched.csv"
    output.parent.mkdir(parents=True, exist_ok=True)

    df = build_dataset(root=root, limit_per_type=args.limit_per_type)
    df.to_csv(output, index=False, encoding="utf-8")
    write_summary(df, output.parent / "build_summary.json")

    print(f"CSV written: {output}")
    print(f"Rows: {len(df)}")
    print(f"Unique bulletins: {df['id_anssi'].nunique() if not df.empty else 0}")
    print(f"Unique CVE: {df['cve'].nunique() if not df.empty else 0}")


if __name__ == "__main__":
    main()
