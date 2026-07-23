# [ANSSI/CVE] VMware - 446 alerte(s), 46 critique(s), top CVE-2017-17485

**Destinataire :** Équipe SSI <equipe.ssi@example.com>

```text
Bonjour Équipe SSI,

Voici la synthèse des vulnérabilités prioritaires détectées pour le périmètre : VMware.

Nombre total d'alertes : 446
Critiques : 46
Elevees : 400

Vulnerabilites prioritaires :

- CVE-2017-17485 | Priorite Critique | score 91.83
  Bulletin : CERTFR-2026-AVI-0556 (Avis)
  CVSS : 9.8 | EPSS : 0.849
  Produit/Vendor : VMware / Tanzu, Tanzu Gemfire, Tanzu Greenplum
  Résumé : FasterXML jackson-databind through 2.8.10 and 2.9.x through 2.9.3 allows unauthenticated remote code execution because of an incomplete fix for the CVE-2017-7525 deserialization flaw. This is exploitable by sending maliciously crafted JSON input to the readVa...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0556/

- CVE-2022-1471 | Priorite Critique | score 78.2
  Bulletin : CERTFR-2026-AVI-0556 (Avis)
  CVSS : 8.3 | EPSS : 0.938
  Produit/Vendor : SnakeYAML / SnakeYAML
  Résumé : SnakeYaml's Constructor() class does not restrict types which can be instantiated during deserialization. Deserializing yaml content provided by an attacker can lead to remote code execution. We recommend using SnakeYaml's SafeConsturctor when parsing untrust...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0556/

- CVE-2019-17558 | Priorite Critique | score 74.81
  Bulletin : CERTFR-2026-AVI-0556 (Avis)
  CVSS : 7.5 | EPSS : 0.945
  Produit/Vendor : VMware / Apache Solr
  Résumé : Apache Solr 5.0.0 to Apache Solr 8.3.1 are vulnerable to a Remote Code Execution through the VelocityResponseWriter. A Velocity template can be provided through Velocity templates in a configset `velocity/` directory or as a parameter. A user defined configse...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0556/

- CVE-2023-44487 | Priorite Critique | score 74.79
  Bulletin : CERTFR-2026-AVI-0339 (Avis)
  CVSS : 7.5 | EPSS : 0.944
  Produit/Vendor : VMware / Platform Services, Tanzu, Tanzu Gemfire, Tanzu Kubernetes Runtime
  Résumé : The HTTP/2 protocol allows a denial of service (server resource consumption) because request cancellation can reset many streams quickly, as exploited in the wild in August through October 2023.
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0339/

- CVE-2025-1094 | Priorite Critique | score 73.28
  Bulletin : CERTFR-2026-AVI-0556 (Avis)
  CVSS : 8.1 | EPSS : 0.824
  Produit/Vendor : VMware / PostgreSQL
  Résumé : Improper neutralization of quoting syntax in PostgreSQL libpq functions PQescapeLiteral(), PQescapeIdentifier(), PQescapeString(), and PQescapeStringConn() allows a database input provider to achieve SQL injection in certain usage patterns. Specifically, SQL ...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0556/

- CVE-2019-0193 | Priorite Critique | score 72.97
  Bulletin : CERTFR-2026-AVI-0556 (Avis)
  CVSS : 7.2 | EPSS : 0.931
  Produit/Vendor : Apache / Apache Solr
  Résumé : In Apache Solr, the DataImportHandler, an optional but popular module to pull in data from databases and other sources, has a feature in which the whole DIH configuration can come from a request's "dataConfig" parameter. The debug mode of the DIH admin screen...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0556/

- CVE-2024-45337 | Priorite Critique | score 64.47
  Bulletin : CERTFR-2026-AVI-0339 (Avis)
  CVSS : 9.1 | EPSS : 0.386
  Produit/Vendor : golang.org/x/crypto / golang.org/x/crypto/ssh
  Résumé : Applications and libraries which misuse connection.serverAuthenticate (via callback field ServerConfig.PublicKeyCallback) may be susceptible to an authorization bypass. The documentation for ServerConfig.PublicKeyCallback says that "A call to this function do...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0339/

- CVE-2024-27983 | Priorite Elevee | score 63.48
  Bulletin : CERTFR-2026-AVI-0326 (Avis)
  CVSS : 8.2 | EPSS : 0.759
  Produit/Vendor : Node.js / Node
  Résumé : An attacker can make the Node.js HTTP/2 server completely unavailable by sending a small amount of HTTP/2 frames packets with a few HTTP/2 frames inside. It is possible to leave some data in nghttp2 memory after reset when headers with HTTP/2 CONTINUATION fra...
  Lien : https://www.cert.ssi.gouv.fr/avis/CERTFR-2026-AVI-0326/

Actions recommandees :
- verifier si les produits/versions cites sont presents dans le parc ;
- prioriser les CVE critiques ou avec EPSS élevé ;
- consulter les bulletins éditeur et ANSSI avant remédiation ;
- documenter les decisions de patch, contournement ou acceptation du risque.

Cordialement,
Équipe de veille cyber
```
