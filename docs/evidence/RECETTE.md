# Recette du 04/12/2026 22:57 UTC

11/18 étapes réussies.

| Étape | Résultat | Durée |
|---|---|---|
| Tests automatisés (pytest, couverture) | réussie | 274 s |
| Construction et démarrage de la stack | réussie | 315 s |
| Services principaux sains | réussie |  |
| Profil temps réel (Kafka, Filebeat) | réussie | 22 s |
| Kafka et Filebeat démarrés | échec  |  |
| Mot de passe du compte admin | réussie | 3 s |
| Mot de passe du compte analyste | réussie | 3 s |
| Mot de passe du compte auditeur | réussie | 2 s |
| verify_core (socle ELK, MongoDB, Redis, Flask) | échec  | 302 s |
| verify_s2 (upload → Logstash → recherche → export) | réussie | 18 s |
| verify_s3 (Kibana, centre de pilotage) | échec  | 3 s |
| verify_s4 (alertes, e-mail, webhook, blocage) | échec  | 43 s |
| verify_s5 (temps réel, WebSocket, latence, rapport) | échec  | 10 s |
| Tests de sécurité | réussie | 33 s |
| Tests de reprise (Redis, worker, Elasticsearch, Kafka) | échec  | 3 s |
| Webapp sans limiteur de débit (test de charge) | réussie | 5 s |
| Test de charge Locust (100 utilisateurs, 3 min) | échec  | 182 s |
| Webapp avec limiteur rétabli | réussie | 4 s |

Preuves détaillées : fichiers JSON de ce dossier ; couverture : `coverage/index.html`.
