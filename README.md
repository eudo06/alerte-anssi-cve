# Alerte ANSSI - Analyse et Priorisation de CVE

Projet Python de veille cybersécurité autour des avis et alertes ANSSI.

L'objectif est d'extraire les CVE depuis les bulletins ANSSI, d'enrichir les
données avec des informations MITRE/FIRST EPSS, puis de produire des analyses,
des visualisations, des modèles de priorisation et des alertes personnalisées.

Ce dépôt est une version portfolio : le code, les notebooks, les rapports et
les résultats légers sont inclus. Les fichiers de données volumineux ne sont pas
versionnés.

## Structure

```text
Alerte_ANSSI/
  config/                            # configuration des alertes simulées
  data/                              # note sur les données non versionnées
  docs/                              # document de consigne/projet
  notebooks/                         # notebooks d'extraction, EDA, ML et alertes
  outputs/                           # figures, résumés JSON et exports légers
  reports/                           # notes de réalisation et interprétations
  src/                               # scripts Python réutilisables
  requirements.txt                   # dépendances Python
```

## Installation

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Sur Windows :

```powershell
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
```

## Données

Le pipeline d'origine lit une archive `data.zip` contenant les données locales
du projet. Cette archive n'est pas incluse dans ce dépôt public, car elle est
volumineuse.

Le CSV consolidé complet n'est pas versionné non plus :

```text
outputs/anssi_cve_enriched.csv
```

Dans l'exécution originale, ce fichier contenait :

- 125 936 lignes
- 37 287 CVE uniques
- 24 colonnes

Pour régénérer les données, placer l'archive attendue à la racine du projet :

```powershell
python .\src\anssi_pipeline.py
```

Pour tester rapidement sur quelques bulletins :

```powershell
python .\src\anssi_pipeline.py --limit-per-type 3
```


## Notebook EDA

Les parties 1 et 2 demandées ont été réalisées dans :

```text
notebooks/ANSSI_CVE_Analyse_EDA.ipynb
outputs/figures/
outputs/eda_tables/
outputs/eda_summary.json
```

Si les graphiques ne s'affichent pas dans Jupyter, ouvrir le notebook puis utiliser
`Trust notebook` ou `Run All`. Les figures sont aussi intégrées comme sorties SVG dans
le fichier `.ipynb`.

## Livrable final consolidé

Le notebook final et son export HTML sont disponibles dans :

```text
notebooks/ANSSI_CVE_NOTEBOOK_FINAL.ipynb
outputs/ANSSI_CVE_NOTEBOOK_FINAL.html
```

Ce livrable regroupe le chargement du CSV, l'EDA, les visualisations, le Machine Learning,
la validation des modèles et les alertes personnalisées.

## Résultats principaux

Résumé de l'exécution complète :

- 3 915 bulletins analysés
- 125 936 lignes consolidées
- 37 287 CVE uniques
- 4 356 alertes personnalisées générées
- 2 172 CVE uniques détectées dans les alertes
- modèle supervisé scikit-learn : environ 81,8 % d'accuracy et 81,9 % de balanced accuracy

## Technologies

- Python
- Pandas
- Requests
- Feedparser
- Matplotlib
- Seaborn
- Scikit-learn
- Jupyter Notebook

## Notebook ML

La partie Machine Learning est réalisée dans :

```text
notebooks/ANSSI_CVE_ML.ipynb
outputs/ml_figures/
outputs/ml_tables/
outputs/ml_summary.json
```

Elle contient un clustering non supervisé et un modèle supervisé avec validation.

Une version améliorée avec scikit-learn est aussi disponible :

```text
notebooks/ANSSI_CVE_ML_SKLEARN.ipynb
src/sklearn_ml_assets.py
```

Elle doit être exécutée avec le kernel Jupyter où `scikit-learn` est installé.

## Notebook Alertes

La génération d'alertes personnalisées et d'emails simulés est réalisée dans :

```text
notebooks/ANSSI_CVE_ALERTES.ipynb
config/alert_config.json
outputs/alert_tables/
outputs/alert_figures/
outputs/alert_emails/
outputs/alert_summary.json
```

L'envoi email réel est volontairement désactivé ; le sujet et le corps des emails sont
générés pour répondre au cahier des charges.
