# Réalisation de la partie 3 - Machine Learning

## Objectif

Le cahier des charges demande au moins :

- un modèle non supervisé ;
- un modèle supervisé ;
- une validation des modèles ;
- des visualisations liées à cette partie.

Cette partie a été réalisée dans :

```text
notebooks/ANSSI_CVE_ML.ipynb
src/ml_assets.py
src/create_ml_notebook.py
outputs/ml_tables/
outputs/ml_figures/
outputs/ml_summary.json
```

## Données utilisées

Le ML repart du CSV consolidé :

```text
outputs/anssi_cve_enriched.csv
```

La granularité a été changée pour le ML : une ligne par CVE unique, afin d'éviter qu'une
CVE répétée dans plusieurs bulletins biaise l'apprentissage.

Résumé :

- 37 287 CVE uniques analysées ;
- 23 985 CVE avec CVSS disponible pour le modèle supervisé ;
- cible supervisée : `CVSS >= 7`, soit vulnérabilité HIGH ou CRITICAL.

## Modèle non supervisé

Approche :

- transformation textuelle TF-IDF ;
- clustering k-means ;
- 6 clusters ;
- échantillon de 12 000 CVE uniques pour garder un temps d'exécution raisonnable.

Sorties :

```text
outputs/ml_tables/cluster_summary.csv
outputs/ml_tables/cluster_terms.csv
outputs/ml_figures/cluster_sizes.svg
outputs/ml_figures/cluster_risk.svg
```

Interprétation :

- les clusters donnent des familles thématiques de vulnérabilités ;
- les termes dominants permettent de nommer les groupes ;
- le graphe de risque compare les clusters selon CVSS moyen et EPSS moyen.

## Modèle supervisé

Approche :

- modèle : comparaison de variantes Naive Bayes implémentées avec pandas/numpy ;
- cible : prédire `High/Critical` (`CVSS >= 7`) ;
- variables : texte et métadonnées (description, CWE, vendor, produit), avec enrichissement
  par bigrammes et indicateurs EPSS/alerte pour la meilleure variante ;
- validation : séparation train/test stratifiée.

Modèles comparés :

- Multinomial NB texte simple ;
- Multinomial NB enrichi ;
- Complement NB enrichi ;
- baseline classe majoritaire.

Modèle retenu : `Multinomial NB enrichi`, choisi sur la balanced accuracy afin de ne pas
favoriser artificiellement la classe majoritaire.

Résultats du modèle retenu :

- accuracy : 0.702 ;
- balanced accuracy : 0.703 ;
- precision : 0.728 ;
- recall : 0.676 ;
- F1-score : 0.701 ;
- baseline classe majoritaire accuracy : 0.516.
- baseline balanced accuracy : 0.500.

Interprétation :

Le modèle enrichi bat nettement la baseline en accuracy et balanced accuracy. La variante
`Complement NB enrichi` obtient un meilleur rappel et un meilleur F1-score, mais au prix
d'une spécificité plus faible et donc de plus nombreux faux positifs. Le modèle retenu
est donc le meilleur compromis général pour une validation académique. Pour un usage
cyber très prudent, on pourrait préférer Complement NB afin de manquer moins de CVE
High/Critical.

Sorties :

```text
outputs/ml_tables/supervised_metrics.csv
outputs/ml_tables/supervised_confusion_matrix.csv
outputs/ml_tables/supervised_terms.csv
outputs/ml_figures/supervised_metrics.svg
outputs/ml_figures/supervised_confusion_matrix.svg
outputs/ml_figures/supervised_terms.svg
```

## Limites

- Le modèle supervisé dépend des CVSS disponibles, donc il ne couvre pas toutes les CVE.
- Les features textuelles restent simples, sans modèle de langage avancé.
- Le clustering est exploratoire : il aide à structurer les données, mais ne remplace pas
  une expertise cyber.

## Amélioration possible avec scikit-learn

Une version scikit-learn a été ajoutée dans :

```text
notebooks/ANSSI_CVE_ML_SKLEARN.ipynb
src/sklearn_ml_assets.py
```

Elle compare :

- Logistic Regression avec classes équilibrées ;
- LinearSVC avec classes équilibrées ;
- SGDClassifier ;
- ComplementNB ;
- baseline classe majoritaire.

Cette version doit être exécutée dans le kernel Jupyter où `scikit-learn` est installé.

## Suite

La prochaine partie logique est la génération d'alertes personnalisées :

- filtrer par vendor/produit ;
- combiner CVSS, EPSS, type de bulletin et éventuellement cluster ;
- générer un sujet et un corps de mail ;
- garder l'envoi effectif optionnel.
