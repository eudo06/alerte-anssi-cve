# [ANSSI/CVE] Apache / OpenSSL - 328 alerte(s), 57 critique(s), top CVE-2025-24813

**Destinataire :** Équipe SSI <equipe.ssi@example.com>

```text
Bonjour Équipe SSI,

Voici la synthèse des vulnérabilités prioritaires détectées pour le périmètre : Apache / OpenSSL.

Nombre total d'alertes : 328
Critiques : 57
Elevees : 271

Vulnerabilites prioritaires :

- CVE-2025-24813 | Priorite Critique | score 95.05
  Bulletin : CERTFR-2026-AVI-0395 (Avis)
  CVSS : 9.8 | EPSS : 0.941
  Produit/Vendor : Apache Software Foundation / Apache Tomcat
  Résumé : Path Equivalence: 'file.Name' (Internal Dot) leading to Remote Code Execution and/or Information disclosure and/or malicious content added to uploaded files via write enabled Default Servlet in Apache Tomcat. This issue affects Apache Tomcat: from 11.0.0-M1 t...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0395/

- CVE-2017-17485 | Priorite Critique | score 91.83
  Bulletin : CERTFR-2026-AVI-0627 (Avis)
  CVSS : 9.8 | EPSS : 0.849
  Produit/Vendor : Splunk / N/A, Splunk, Splunk AppDynamics Analytics Agent, Splunk AppDynamics Database Agent, Splunk AppDynamics Java Agent, Splunk AppDynamics Machine Agent, Splunk App...
  Résumé : FasterXML jackson-databind through 2.8.10 and 2.9.x through 2.9.3 allows unauthenticated remote code execution because of an incomplete fix for the CVE-2017-7525 deserialization flaw. This is exploitable by sending maliciously crafted JSON input to the readVa...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0627/

- CVE-2024-50379 | Priorite Critique | score 91.71
  Bulletin : CERTFR-2026-AVI-0395 (Avis)
  CVSS : 9.8 | EPSS : 0.846
  Produit/Vendor : Apache Software Foundation / Apache Tomcat
  Résumé : Time-of-check Time-of-use (TOCTOU) Race Condition vulnerability during JSP compilation in Apache Tomcat permits an RCE on case insensitive file systems when the default servlet is enabled for write (non-default configuration). This issue affects Apache Tomcat...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0395/

- CVE-2026-34197 | Priorite Critique | score 76.81
  Bulletin : CERTFR-2026-AVI-0667 (Avis)
  CVSS : 8.8 | EPSS : 0.835
  Produit/Vendor : Apache Software Foundation / Apache ActiveMQ, Apache ActiveMQ All, Apache ActiveMQ Broker
  Résumé : Improper Input Validation, Improper Control of Generation of Code ('Code Injection') vulnerability in Apache ActiveMQ Broker, Apache ActiveMQ. Apache ActiveMQ Classic exposes the Jolokia JMX-HTTP bridge at /api/jolokia/ on the web console. The default Jolokia...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0667/

- CVE-2019-17558 | Priorite Critique | score 74.81
  Bulletin : CERTFR-2026-AVI-0556 (Avis)
  CVSS : 7.5 | EPSS : 0.945
  Produit/Vendor : VMware / Apache Solr
  Résumé : Apache Solr 5.0.0 to Apache Solr 8.3.1 are vulnerable to a Remote Code Execution through the VelocityResponseWriter. A Velocity template can be provided through Velocity templates in a configset `velocity/` directory or as a parameter. A user defined configse...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0556/

- CVE-2023-44487 | Priorite Critique | score 74.79
  Bulletin : CERTFR-2026-AVI-0627 (Avis)
  CVSS : 7.5 | EPSS : 0.944
  Produit/Vendor : Splunk / N/A, Splunk, Splunk AppDynamics Analytics Agent, Splunk AppDynamics Database Agent, Splunk AppDynamics Java Agent, Splunk AppDynamics Machine Agent, Splunk App...
  Résumé : The HTTP/2 protocol allows a denial of service (server resource consumption) because request cancellation can reset many streams quickly, as exploited in the wild in August through October 2023.
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0627/

- CVE-2019-0193 | Priorite Critique | score 72.97
  Bulletin : CERTFR-2026-AVI-0556 (Avis)
  CVSS : 7.2 | EPSS : 0.931
  Produit/Vendor : Apache / Apache Solr
  Résumé : In Apache Solr, the DataImportHandler, an optional but popular module to pull in data from databases and other sources, has a feature in which the whole DIH configuration can come from a request's "dataConfig" parameter. The debug mode of the DIH admin screen...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0556/

- CVE-2024-23334 | Priorite Critique | score 67.31
  Bulletin : CERTFR-2026-AVI-0627 (Avis)
  CVSS : 5.9 | EPSS : 0.936
  Produit/Vendor : aio-libs / aiohttp
  Résumé : aiohttp is an asynchronous HTTP client/server framework for asyncio and Python. When using aiohttp as a web server and configuring static routes, it is necessary to specify the root path for static files. Additionally, the option 'follow_symlinks' can be used...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0627/

Actions recommandees :
- verifier si les produits/versions cites sont presents dans le parc ;
- prioriser les CVE critiques ou avec EPSS élevé ;
- consulter les bulletins éditeur et ANSSI avant remédiation ;
- documenter les decisions de patch, contournement ou acceptation du risque.

Cordialement,
Équipe de veille cyber
```
