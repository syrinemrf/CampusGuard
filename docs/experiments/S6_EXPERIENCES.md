# S6 — Expériences : détecter les attaques SSH et regrouper les messages

Reproduire : `pip install -r requirements-ml.txt` puis `python experiments/run_s6.py`
(résultats bruts : `s6_results.json`, figures : `s6_sequences.png`, `s6_anomaly.png`, `s6_templates.png`).

## Données

- **Attaques réelles** : journal sshd du serveur LabSZ (Loghub OpenSSH_2k, 2 000 lignes, 10 décembre 2015, 4 h 08).
  29 adresses attaquantes. Une seule session légitime (119.137.62.142, compte qui s'est réellement connecté).
- **Trafic légitime** : 92 adresses d'un campus simulé (`experiments/campus_benign.py`, graine fixe) sur la même plage
  horaire et au même format : connexions normales, fautes de frappe, mots de passe oubliés (jusqu'à 6 échecs),
  et un serveur de sauvegarde qui se connecte toutes les 2 minutes.
- Le journal Loghub ne contient presque que des attaques ; sans trafic légitime on ne pourrait pas compter les fausses alertes.

## 1. Règles du worker vs Isolation Forest

Unité : une adresse IP sur une fenêtre de 5 minutes (442 fenêtres, dont 50 d'attaque). Neuf caractéristiques par
fenêtre : volume, échecs, réussites, comptes inexistants, comptes distincts, tentatives sur root, part d'échecs,
coupures avant authentification, présence répétée. Isolation Forest apprend sur **une autre journée** de trafic
normal, puis surveille : c'est l'usage réel (apprendre l'habituel, signaler l'inhabituel).

| Méthode | Précision | Rappel | F1 | IP attaquantes trouvées | IP légitimes signalées |
|---|---|---|---|---|---|
| Règles (5 échecs ou 5 comptes en 5 min) | 0,80 | 0,32 | 0,46 | 10 / 29 | 4 / 92 |
| Isolation Forest (seuil 1 %) | 0,77 | 0,78 | 0,77 | 24 / 29 | 11 / 92 |

Précision moyenne d'Isolation Forest sur toute la courbe (AP) : 0,66.

**Ce que les règles ne voient pas.** 19 des 29 adresses attaquantes ne dépassent jamais 5 échecs en 5 minutes :
une ou deux tentatives par passage, parfois réparties sur plusieurs fenêtres (52.80.34.196 : 5 échecs étalés sur
5 fenêtres), ou des sondages sans mot de passe. Isolation Forest les isole par leur profil — un compte inexistant,
une coupure avant authentification, aucune réussite — et l'explique, par exemple pour 173.234.31.186 :
« coupures avant authentification (2), mots de passe refusés (1), part d'échecs (1) ».

**Ce qui le trompe.** Les étudiants qui oublient leur mot de passe (4 à 6 échecs d'affilée) : leur profil ressemble
à une petite force brute. La règle de seuil se trompe aussi sur les 6 échecs.

**Première décision, revue ensuite.** Isolation Forest avait d'abord été intégré au worker (règle de type `anomaly`,
toujours disponible avec `requirements-ml.txt`). L'expérience suivante l'a remplacé par un modèle plus juste et plus léger.

## 1 bis. Quatre familles de détection, jugées comme en exploitation

Isolation Forest est la méthode la plus répandue dans les travaux sur la force brute ; elle sert ici de point de
comparaison. La littérature récente sur les logs suit deux autres pistes : apprendre l'**ordre normal des événements**
(DeepLog, LogBERT, LogLLM) et comparer chaque séquence aux **séquences normales connues sans entraînement** (RAPID,
RAGLog). Nous avons retenu de chacune la version la plus légère, compatible avec un worker de 192 Mo, puis mesuré ce qui
compte dans un SOC : qui est trouvé, à quel moment, et à quel coût. Chaque méthode lit les événements d'une IP un par un,
dans l'ordre, comme en production. Un événement est typé par l'action classée par Logstash (compte inexistant, échec,
coupure avant authentification, déconnexion normale…).

| Méthode | IP attaquantes trouvées | IP légitimes signalées | Alerte après (médiane) | Coût par événement | Taille du modèle |
|---|---|---|---|---|---|
| Règles (5 échecs ou 5 comptes) | 11 / 29 | 4 / 92 | 14 événements | 1,5 µs | 2 seuils |
| Isolation Forest (compteurs) | 24 / 29 | 35 / 92 | 4 événements | 10 ms | 150 arbres |
| **Transitions entre événements** (esprit DeepLog) | **25 / 29** | **1 / 92** | **2 événements** | **0,6 µs** | **13 transitions** |
| Plus proche séquence normale (esprit RAPID) | 29 / 29 | 8 / 92 | 1 événement | 0,45 ms | 239 séquences |

- **Le modèle de transitions l'emporte** : presque autant d'attaquants que la recherche de voisins, une seule fausse
  alerte, alerte au 2ᵉ événement là où les règles attendent le 14ᵉ, et un modèle de quelques kilo-octets sans
  bibliothèque d'apprentissage. Son explication est directement lisible : « nom d'hôte falsifié suivi de compte
  inexistant (jamais vu dans le trafic normal) ».
- **Isolation Forest perd en flux continu** : jugé à la fin de chaque fenêtre il signalait 11 IP légitimes, jugé à
  chaque événement (fenêtre incomplète) il en signale 35. Les compteurs d'une fenêtre qui commence ressemblent à une anomalie.
- **La recherche du plus proche voisin trouve tout**, sans aucun apprentissage, mais signale 8 utilisateurs légitimes et
  coûte 700 fois plus de calcul que les transitions. C'est la bonne piste quand on n'a aucun historique normal.
- **La seule fausse alerte des transitions** : un utilisateur connecté qui se trompe ensuite deux fois de mot de passe
  depuis la même adresse. Les 4 attaquants manqués n'ont produit que des suites qu'on voit aussi chez des utilisateurs
  normaux (un échec puis une déconnexion).

**Décision.** La règle « Séquence SSH inhabituelle » (modèle de transitions) remplace Isolation Forest dans le worker :
gravité moyenne, explication en clair, pas de blocage automatique. Les règles à seuil restent la réponse immédiate.
Le modèle livré a été appris sur une journée normale simulée ; `flask --app app.main train-sequence-model` le complète
avec les sessions réelles des IP de confiance (connexion réussie, jamais alertées). scikit-learn et numpy sortent de
l'image de l'application : le système est plus léger qu'avant cette expérience.

**Limite.** Le trafic normal est simulé et peu varié : sur un vrai campus, plus de suites différentes seraient
« habituelles » et le modèle devrait être réappris (c'est le rôle de la commande ci-dessus). Les chiffres valent pour
ce jeu de données et indiquent un ordre de grandeur, pas une performance garantie.

## 2. Regrouper les messages par type : TF-IDF vs MiniLM

Vérité terrain : les types d'événements annotés par Loghub (`OpenSSH_2k.log_structured.csv`). Le seuil de distance
est réglé sur les 1 000 premiers messages et appliqué tel quel aux 1 000 suivants (14 types présents).

| Méthode | GA | ARI | NMI | Groupes | Temps (1 000 messages) |
|---|---|---|---|---|---|
| TF-IDF, message brut | 0,34 | 0,95 | 0,90 | 41 | 0,02 s |
| TF-IDF, message masqué | 0,69 | 0,96 | 0,97 | 14 | 0,02 s |
| MiniLM, message brut | 0,34 | 0,96 | 0,92 | 54 | 12 s |
| MiniLM, message masqué | 0,69 | 0,96 | 0,97 | 13 | 13 s |
| Drain3 (analyseur de logs de référence) | 1,00 | 1,00 | 1,00 | 14 | 0,01 s |

GA (grouping accuracy, mesure du benchmark Loghub) : part des messages dont le groupe est exactement un type réel.
« Masqué » : IP, ports, nombres, noms d'hôtes et comptes remplacés par un jeton avant de comparer.

- **Le masquage compte plus que le modèle** : il double la GA pour les deux représentations.
- **MiniLM n'apporte rien sur des logs sshd** : messages très codifiés, peu de vocabulaire ; il demande plus de 500 fois plus
  de temps et un modèle de 87 Mo. Il serait utile sur des messages rédigés librement (applications métier).
- L'écart restant (GA 0,69) vient d'un seul cas : « authentication failure … rhost=<IP> » et la même ligne suivie
  de « user=root » sont deux types pour Loghub, un seul pour un regroupement par similarité.
- **Drain3**, algorithme d'analyse de logs fondé sur la structure des messages, retrouve exactement les 14 types.

**Nouveaux types de messages** (10 tirages, 3 types retirés de l'apprentissage à chaque fois) : TF-IDF masqué
précision 0,98, rappel 0,59 ; MiniLM masqué précision 0,97, rappel 0,53. Quand un message est signalé « nouveau »,
c'est presque toujours vrai ; environ 4 sur 10 passent inaperçus parce qu'ils ressemblent à un type connu.

**Décision retenue.** Masquage + TF-IDF (ou Drain3) pour compter les types de messages et signaler les nouveaux ;
MiniLM n'est pas intégré à l'application.

## Limites

- Le trafic légitime est simulé : les taux de fausses alertes dépendent de ce profil de campus.
- Un seul serveur, quatre heures : les résultats indiquent des tendances, pas des performances garanties.
- MiniLM : modèle all-MiniLM-L6-v2 exporté en ONNX (Xenova), empreinte SHA-256 vérifiée
  `759c3cd2b7fe7e93933ad23c4c9181b7396442a2ed746ec7c1d46192c469c46e`, exécuté sans PyTorch.
