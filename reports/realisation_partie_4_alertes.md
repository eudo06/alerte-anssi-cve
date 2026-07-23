# Réalisation de la partie 4 - Alertes personnalisées et emails

## Objectif

Le cahier des charges demande de générer des alertes personnalisées pour les produits
affectés et de préparer des notifications email. L'envoi réel est optionnel, mais le
sujet et le corps du mail doivent être construits.

Cette partie est réalisée dans :

```text
notebooks/ANSSI_CVE_ALERTES.ipynb
config/alert_config.json
src/alerts_assets.py
src/create_alerts_notebook.py
outputs/alert_tables/
outputs/alert_figures/
outputs/alert_emails/
outputs/alert_summary.json
```

## Configuration

La configuration contient :

- une watchlist de produits/vendors : Microsoft, Linux, Google Chrome, VMware, Ivanti,
  Apache / OpenSSL ;
- des seuils CVSS et EPSS ;
- une fenêtre temporelle de 90 jours sur la dernière date disponible du dataset ;
- un abonné de démonstration ;
- un nombre maximal de CVE affichées par email.

## Règles d'alerte

Une ligne est retenue si :

1. elle correspond à un label de la watchlist ;
2. elle respecte au moins un critère :
   - bulletin de type `Alerte` ;
   - CVSS >= 7 ;
   - EPSS >= 0.2.

Un score de priorité combine :

- CVSS ;
- EPSS ;
- type de bulletin ;
- sévérité critique.

## Résultats

Sur la fenêtre récente de 90 jours :

- 4 356 alertes personnalisées ;
- 2 172 CVE uniques ;
- 453 alertes critiques ;
- 3 903 alertes élevées ;
- 6 emails de synthèse générés.

Répartition par périmètre :

- Microsoft : 1 555 ;
- Linux : 1 137 ;
- Google Chrome : 878 ;
- VMware : 446 ;
- Apache / OpenSSL : 328 ;
- Ivanti : 12.

## Emails

Les emails sont générés en Markdown dans :

```text
outputs/alert_emails/
```

Chaque email contient :

- destinataire ;
- sujet ;
- nombre d'alertes ;
- nombre de critiques ;
- CVE prioritaires ;
- CVSS et EPSS ;
- produit/vendor affecté ;
- résumé ;
- lien ANSSI ;
- actions recommandées.

L'envoi SMTP réel est volontairement désactivé pour éviter tout envoi accidentel.

## Validation

Cette partie valide l'étape 7 du sujet :

- alertes personnalisées : oui ;
- produits/vendors surveillés : oui ;
- score de priorité : oui ;
- sujet et corps de mail : oui ;
- envoi réel optionnel : non activé, conforme au sujet.
