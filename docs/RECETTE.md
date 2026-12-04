# Recette finale — exigences du sujet et preuve associée

La partie automatique est exécutée par `python scripts/run_all.py` (résultat dans `docs/evidence/RECETTE.md`).
Les lignes « à la main » se vérifient en 15 minutes dans le navigateur.

## Socle obligatoire

| Exigence | Où | Preuve |
|---|---|---|
| Stack Docker ELK + MongoDB + Redis + Flask | `docker-compose.yml` | `verify_core` |
| Upload CSV / JSON / TXT, aperçu, validation, statut d'ingestion | page « Importer » | `verify_s2` |
| Recherche multicritère, texte libre, Lucene, Query DSL, pagination, export CSV | page « Explorateur » | `verify_s2`, tests |
| Authentification, 3 rôles, sessions Redis, limitation de débit | connexion | `security_check` |
| Statistiques globales et graphiques sur l'accueil | page d'accueil | `verify_s3` |
| Dashboards Kibana exportés et intégrés | page « Kibana », `ingestion/kibana/` | `verify_s3` |
| API REST documentée (OpenAPI) | `/api/docs` | tests |

## Modules avancés

| Exigence | Où | Preuve |
|---|---|---|
| G — règles, worker, e-mail, webhook, anti-bruit, incidents, MTTR | pages « Alertes », « Règles » | `verify_s4` |
| G — escalade, mise en veille, commentaires | page « Alertes » | `verify_s5`, tests |
| H — flux continu Kafka, WebSocket, live tail, KPI live, latence | « Flux en direct », « Sources & chaîne » | `verify_s5` |
| Rapport mensuel de conformité (PDF) | page « Rapport de conformité » | `verify_s5` |
| I — détection d'anomalies, regroupement NLP | règle « Comportement SSH anormal », `docs/experiments/` | expériences S6 |
| K — tests, couverture > 70 %, CI, charge, sécurité, reprise | `.github/workflows/ci.yml`, `tests/` | CI, `security_check`, `recovery_check`, Locust |

## À la main

- [ ] Chrome et Firefox : connexion, accueil, explorateur, alertes, flux en direct (la page se met à jour seule).
- [ ] Mobile (outils de développement, 390 px) : navigation, accueil, alertes lisibles.
- [ ] Thème clair par défaut, thème sombre au bouton « Thème ».
- [ ] Kibana : les 3 tableaux de bord s'affichent, le panneau « Pays » est rempli après un rejeu du journal réel.
- [ ] Mailpit : un e-mail d'alerte avec son graphique ; un e-mail « [ESCALADE N2] » après 15 min sans prise en compte.
- [ ] Rapport PDF du mois : s'ouvre, contrôles et graphiques lisibles.
- [ ] Installation depuis GitHub sur une autre machine (`INSTALLATION.md`).
