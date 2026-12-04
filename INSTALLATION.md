# Installation sur une nouvelle machine

Testé sur Windows 11 + Docker Desktop (WSL 2). Fonctionne aussi sous Linux et macOS (remplacer les commandes PowerShell).

## Prérequis

| Outil | Version | Vérification |
|---|---|---|
| Docker Desktop | 4.x, moteur démarré, **8 Go de RAM** alloués à WSL / Docker | `docker info` |
| Git | 2.x | `git --version` |
| Python | 3.10 à 3.13 | `python --version` |

Ports libres en local : 8000 (application), 5601 (Kibana), 9200 (Elasticsearch, modifiable par `ELASTICSEARCH_PORT`),
8025 (Mailpit), 5000, 5140, 8088 (entrées Logstash), 27017, 6379, 29092.

## Étapes

```powershell
git clone https://github.com/syrinemrf/CampusGuard.git
cd CampusGuard
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
copy .env.example .env          # puis remplacer FLASK_SECRET_KEY par une valeur aléatoire
python scripts/run_all.py --password "<mot de passe d'au moins 12 caractères>"
```

`run_all.py` construit les images, démarre la stack (profil temps réel compris), donne le mot de passe choisi aux
comptes `admin`, `analyste` et `auditeur`, puis lance toutes les vérifications. Le premier lancement télécharge environ
3 Go d'images (15 à 30 minutes selon la connexion).

Ensuite :

- application : <http://localhost:8000> ;
- Kibana : <http://localhost:5601> ;
- e-mails d'alerte : <http://localhost:8025> ;
- documentation de l'API : <http://localhost:8000/api/docs>.

## Démonstration rapide

```powershell
python scripts/replay_openssh.py --download     # journal sshd réel rejoué en direct (page « Flux en direct »)
python scripts/simulate_attack.py               # scénario d'attaque complet (alertes, e-mail, blocage)
```

## Problèmes connus

| Symptôme | Cause | Solution |
|---|---|---|
| `dockerDesktopLinuxEngine … cannot find the file` | Docker Desktop n'est pas démarré | l'ouvrir, attendre « Engine running » |
| `lookup registry-1.docker.io: no such host` | DNS de Docker | Docker Desktop → Settings → Docker Engine : `"dns": ["8.8.8.8", "1.1.1.1"]` |
| un service reste « unhealthy » | machine chargée au premier démarrage | `docker compose up -d` une seconde fois |
| `Fatal error in launcher` avec `pip` | environnement virtuel déplacé | utiliser `python -m pip …` ou recréer `.venv` |
| port 9200 occupé | autre Elasticsearch | `ELASTICSEARCH_PORT=9201` dans `.env` |

## Arrêt et nettoyage

```powershell
docker compose --profile stream down          # arrête tout, garde les données
docker compose --profile stream down -v       # arrête tout et efface les données (index, base, files Kafka)
```
