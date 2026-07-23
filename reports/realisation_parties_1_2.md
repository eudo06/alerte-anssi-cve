# Réalisation des parties 1 et 2

## Partie 1 - Notebook final à partir du CSV

Fichier cree :

```text
notebooks/ANSSI_CVE_Analyse_EDA.ipynb
```

Le notebook repart du fichier consolidé :

```text
outputs/anssi_cve_enriched.csv
```

Le fichier contient 125 936 lignes et 24 colonnes dans le CSV
généré par notre pipeline. L'EDA finale reste donc basée sur `outputs/anssi_cve_enriched.csv`.

Il charge le CSV, régénère les tables et figures EDA, puis documente les premiers
enseignements. Le notebook est séparé du notebook initial fourni par l'équipe afin de
garder une version finale propre.

## Partie 2 - Analyse exploratoire et visualisations

Assets générés :

```text
outputs/eda_summary.json
outputs/eda_tables/
outputs/figures/
```

Visualisations produites :

- taux de couverture des champs clefs ;
- volume par type de bulletin ;
- répartition par sévérité CVSS ;
- histogramme CVSS ;
- histogramme EPSS ;
- nuage de points CVSS/EPSS ;
- top CWE ;
- top vendors ;
- top produits ;
- Évolution temporelle mensuelle ;
- sévérité par type de bulletin ;
- dispersion CVSS par vendor.

Une interprétation courte de chaque graphe a été ajoutée dans :

```text
reports/interpretation_graphes_eda.md
```

## Validation

Le notebook intégre 12 sorties SVG directement dans les cellules de code.
Il ne dépend donc pas uniquement de liens Markdown vers les figures. Si Jupyter masque
les sorties, utiliser `Trust notebook` ou exécuter toutes les cellules.

Les fichiers SVG restent aussi disponibles dans :

```text
outputs/figures/
```

Résumé EDA :

- 125936 lignes analysées ;
- 37287 CVE uniques ;
- 3915 bulletins uniques ;
- période couverte : 2021-02-02 à 2026-06-09 ;
- couverture CVSS : 38.28 % ;
- couverture EPSS : 99.12 % ;
- couverture CWE : 34.75 % ;
- 1583 CVE uniques critiques ;
- 292 CVE uniques avec EPSS >= 0.8 ;
- 120 CVE uniques à la fois critiques et avec EPSS >= 0.8.

## Suite

La suite logique est la partie 3 :

- modèle non supervisé ;
- modèle supervisé ;
- validation des modèles ;
- visualisations associées au ML.
