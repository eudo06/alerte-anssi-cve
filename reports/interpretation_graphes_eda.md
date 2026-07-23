# Interprétation des graphes EDA

## 1. Couverture des données enrichies

EPSS est renseigné sur environ 99,1 % des lignes, ce qui en fait un indicateur fiable
pour la priorisation. CVSS et CWE sont moins couverts, avec environ 38,3 % et 34,7 %.
Les analyses fondées sur CVSS/CWE doivent donc être présentées comme des analyses sur
le sous-ensemble enrichi.

## 2. Volume par type de bulletin

Le dataset est très déséquilibré : 125 769 lignes pour les avis contre 167 pour les
alertes. En bulletins uniques, cela donne 3 840 avis contre 75 alertes. Cette distribution
est conforme au fonctionnement ANSSI : les avis sont fréquents, les alertes sont rares
et réservées aux situations urgentes.

## 3. Sévérité CVSS

La majorité des lignes n'a pas de sévérité CVSS renseignée. Sur les CVSS disponibles,
les niveaux HIGH et CRITICAL représentent environ 50,8 % des scores connus. Il existe
donc un volume significatif de vulnérabilités fortement prioritaires.

## 4. Distribution CVSS

La médiane CVSS est proche de 7,0 et le troisième quartile proche de 7,8. Les CVE scorées
sont donc souvent dans la zone de gravité élevée. Le 95e percentile proche de 9,1 confirme
la présence d'un noyau critique.

## 5. Distribution EPSS

L'EPSS est très asymétrique : beaucoup de CVE ont un score faible, tandis qu'une minorité
concentre le risque d'exploitation. Les 292 CVE uniques avec EPSS >= 0,8 sont de bons
candidats pour les alertes personnalisées.

## 6. Relation CVSS / EPSS

CVSS mesure la gravité théorique, EPSS mesure la probabilité d'exploitation. Les CVE les
plus urgentes combinent un CVSS critique et un EPSS élevé. Le dataset contient 120 CVE
uniques avec sévérité critique et EPSS >= 0,8.

## 7. Top CWE

Les familles les plus fréquentes sont notamment CWE-416, CWE-20, CWE-125 et CWE-79.
Cela montre une forte présence de problèmes de gestion mémoire et de validation d'entrées.
Cette lecture est utile pour passer d'une liste de CVE à des familles techniques.

## 8. Top vendors et produits

Linux domine largement les vendors et produits, suivi par Microsoft et Google. Ce n'est
pas un classement de dangerosité des éditeurs : il reflète aussi la popularité, la
granularité des bulletins et la disponibilité des données. Pour l'alerting, ces graphes
doivent être croisés avec le parc logiciel réel.

## 9. Évolution temporelle

Le pic principal est observé en mars 2026 avec 10 389 lignes, 4 985 CVE uniques et
147 bulletins. La courbe représente l'activité de publication dans le dataset, pas
directement le niveau mondial de menace.

## 10. Sévérité par type de bulletin

Les alertes ont une part beaucoup plus importante de vulnérabilités critiques et HIGH :
environ 36,5 % CRITICAL et 24,6 % HIGH. Les avis dominent en volume, mais les alertes
portent un signal d'urgence plus fort.

## 11. Dispersion CVSS par vendor

Les médianes CVSS varient selon les vendors. Google, Linux et Microsoft présentent des
médianes élevées dans le sous-ensemble scoré, tandis qu'Oracle est plus bas. Cette
comparaison doit rester prudente, car elle dépend des volumes, des produits et de la
qualité des données publiées.
