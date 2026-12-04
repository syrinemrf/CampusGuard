# Démonstration à M. Issaoui (15 minutes)

## La veille ou une heure avant

```powershell
cd D:\campusguard-sentinel
git pull                                   # ou rien si déjà à jour
docker compose up -d --build               # socle : ES, Logstash, Kibana, Mongo, Redis, app, worker, Mailpit
docker compose --profile stream up -d      # Kafka + Filebeat (flux continu)
docker compose ps                          # tout doit être "healthy" / "running" (Kibana met 2-3 min)
python scripts/run_all.py --password "123456789000"
```

`run_all.py` vérifie tout de bout en bout et écrit le résultat dans `docs/evidence/RECETTE.md`
(journal de chaque étape dans `docs/evidence/logs/`). Si une étape échoue, ouvrir son journal.
À la fin, il lève les blocages créés par les tests de sécurité.

Ouvrir à l'avance, chacun dans un onglet :

| Onglet | Adresse |
|---|---|
| Application | http://localhost:8000 (admin / 123456789000) |
| Kibana | http://localhost:5601 |
| Boîte mail de labo | http://localhost:8025 |
| Terminal VS Code | dans `D:\campusguard-sentinel`, venv activé |

## Déroulé

1. **Le problème (1 min).** Un campus expose SSH, ENT, VPN ; les robots essaient des mots de passe en continu.
   Les journaux contiennent tout, mais dispersés et illisibles. Scénario C choisi.

2. **Architecture (1 min).** Montrer la figure 2.1 du rapport ou la page *Sources & chaîne* :
   journal → Filebeat → Kafka → Logstash → Elasticsearch → Redis → WebSocket. MongoDB pour l'état de l'appli.

3. **Données réelles (2 min).** Ouvrir *Flux en direct*, puis dans le terminal :
   ```powershell
   python scripts/replay_openssh.py --campus
   ```
   Les lignes du vrai serveur sshd (Loghub, IP pseudonymisées) arrivent en direct, avec la latence de bout en bout.
   Dire : « une tentative SSH produit 3 lignes, une seule compte comme échec ».

4. **Centre de pilotage (2 min).** Accueil : indicateurs comparés à la période précédente, IP à examiner en
   priorité (cliquer → explorateur filtré), origine des échecs par pays, détections comportementales.
   En bas : santé mesurée des pipelines.

5. **Explorateur (1 min).** Filtrer `event.outcome: failure`, puis une requête avancée ; montrer qu'une requête
   avec `script` est refusée. Export CSV.

6. **Attaque et réponse (3 min).** Dans le terminal :
   ```powershell
   python scripts/simulate_attack.py --only brute-force
   ```
   Dans les 30 s : alerte dans *Alertes & incidents*, e-mail dans Mailpit (avec graphique), IP bloquée 15 min.
   Prendre en compte l'alerte, ajouter un commentaire, résoudre. Expliquer l'escalade N2 à 15 min / N3 à 1 h
   et la mise en veille. Montrer *Règles de détection* → bouton **Tester** sur une règle.

7. **Kibana (2 min).** Onglets : *Menaces* (carte de chaleur heure × jour : une tache la nuit = robot),
   *Attaques SSH en direct* (carte des origines).

8. **Apprentissage automatique (2 min).** C'est le point fort : sur le journal réel, 19 attaquants sur 29 restent
   sous le seuil « 5 échecs en 5 min ». Quatre familles comparées (règles, Isolation Forest, transitions type
   DeepLog, plus proche séquence type RAPID). Le modèle de transitions gagne : 25/29 trouvés, 1 fausse alerte,
   alerte au 2ᵉ événement, coût négligeable → intégré comme règle *Séquence SSH inhabituelle*, et
   Isolation Forest retiré (système plus léger). Montrer la figure 5.1 et une explication d'alerte.

9. **Qualité (1 min).** Tests automatisés + CI GitHub (badge vert), test de sécurité (a trouvé et fait corriger
   une injection NoSQL), reprise après incident (Kafka garde les lignes si Logstash tombe), rapport PDF mensuel
   de conformité (page *Rapport de conformité* → Télécharger).

## Questions probables

- **Pourquoi pas le ML d'Elasticsearch ?** Licence Platinum ou essai de 30 jours.
- **Pourquoi pas Isolation Forest ?** Mesuré : 35 fausses alertes sur 92 utilisateurs en flux continu, 10 ms par
  événement ; les transitions font mieux avec 13 transitions apprises.
- **Pourquoi Kafka ?** Tampon : si Logstash s'arrête, rien n'est perdu (démontré par `recovery_check.py`).
  En profil séparé pour économiser la mémoire.
- **Pourquoi MongoDB ?** Alertes avec historique et commentaires de taille variable : un document par alerte.
- **Et un LLM ?** ~1 s et un coût par prédiction (benchmark Patel 2026) ; inadapté à un worker de 192 Mo
  qui relit tout toutes les 30 s.

## Si quelque chose ne marche pas

- Écran *Flux en direct* vide → page *Sources & chaîne* : le premier maillon pas vert indique où chercher.
  Sans Kafka : `python scripts/replay_openssh.py --campus --to tcp`.
- Mon IP est bloquée (403) → `docker compose exec webapp flask --app app.main unblock-ip --all`.
- Mongo « unhealthy » au démarrage → attendre 1 min puis `docker compose up -d`.
