# Projet Python : moteur d'analyse de journaux

Projet final de Python, ING3.

## Membres du groupe

Naila BENZIDOUN 
Lisa AMIROUCHE  
Jade MOUASSI 

## Présentation

Notre programme analyse des fichiers de journaux (logs) d'un serveur. Il lit les fichiers ligne par ligne, supprime les lignes vides ou corrompues, nettoie les données, calcule des statistiques et détecte les comportements suspects, comme les attaques par force brute (plusieurs échecs de connexion d'affilée depuis la même adresse IP).

Les fichiers ne sont jamais chargés entièrement en mémoire : la lecture se fait avec des générateurs.

## Prérequis

- Python 3.10 ou plus récent
- Le moteur utilise uniquement la bibliothèque standard de Python
- `ipykernel` est nécessaire seulement pour ouvrir le rapport (notebook)

## Installation

Dans un terminal, à la racine du projet :

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Si PowerShell bloque l'activation du venv :

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

## Utilisation

Lancer toute l'analyse :

```powershell
python main.py
```

Ouvrir le menu pour lancer chaque partie séparément :

```powershell
python main.py --menu
```

```
========== MENU ==========
1. Lecture et nettoyage (modules 1 et 2)
2. Agrégation et détection (module 3)
3. Règles de sécurité (module 4)
4. Audit globals / locals (module 4)
5. Tout exécuter
6. Afficher les premières lignes des journaux
0. Quitter
```

Autres options :

| Commande | Effet |
| --- | --- |
| `python main.py --generer` | recrée les fichiers de test puis lance l'analyse |
| `python main.py --seuil 6` | une attaque = 6 échecs d'affilée au lieu de 5 |
| `python main.py --ecart-maximal 30` | 30 secondes maximum entre deux échecs au lieu de 10 |
| `python main.py data/server_1.log` | analyse un seul fichier |
| `python main.py --help` | affiche l'aide |

Le rapport d'audit est créé dans `reports/audit.txt`.

## Tests

```powershell
python -m unittest discover -s tests
```

## Rapport

Le rapport est le notebook `reports/rapport_final.ipynb`. Pour l'ouvrir dans VS Code, choisir le kernel `.venv` puis cliquer sur « Run All ».

## Organisation du projet

```
projet_logs/
├── main.py
├── requirements.txt
├── README.md
├── data/
│   ├── server_1.log
│   └── server_2.log
├── logengine/
│   ├── __init__.py
│   ├── generator.py
│   ├── ingestion.py
│   ├── pipeline.py
│   ├── analysis.py
│   ├── rules.py
│   └── audit.py
├── reports/
│   └── rapport_final.ipynb
└── tests/
    ├── test_generator.py
    └── test_rules.py
```

| Fichier | Rôle | Notions utilisées |
| --- | --- | --- |
| `generator.py` | crée les journaux de test | `random`, graine fixe |
| `ingestion.py` | module 1 : lecture et découpage des lignes | `yield`, `yield from`, dictionnaires, tuples |
| `pipeline.py` | module 2 : filtrage, nettoyage et classement | `map`, `filter`, `lambda`, `match-case` |
| `analysis.py` | module 3 : statistiques et détection de force brute | `set`, `frozenset`, `defaultdict`, `while`, `for`, `break`, `continue`, `else` de boucle |
| `rules.py` | module 4 : moteur de règles de sécurité | `*args`, `**kwargs`, fonctions passées en paramètre |
| `audit.py` | module 4 : rapport sur les variables en mémoire | `globals()`, `locals()` |
| `main.py` | point d'entrée et menu | `argparse`, `match-case`, gestion des erreurs |

## Où trouver chaque exigence

| Exigence de l'énoncé | Fonction |
| --- | --- |
| Lecture ligne par ligne avec `yield` | `lire_fichier_journal` (`ingestion.py`) |
| Plusieurs fichiers avec `yield from` | `lire_plusieurs_fichiers` (`ingestion.py`) |
| Ligne transformée en dictionnaire | `analyser_ligne` (`ingestion.py`) |
| `filter`, `map` et `lambda` | `construire_chaine_traitement` (`pipeline.py`) |
| `match-case` | `classer_evenement` (`pipeline.py`) |
| `set`, `frozenset` et opérations d'ensembles | `adresses_ip_actives`, `LISTE_NOIRE`, `comparer_liste_noire` (`analysis.py`) |
| `defaultdict` | `compter_par_champ`, `grouper_tentatives_connexion` (`analysis.py`) |
| Force brute avec `while`, `for`, `break`, `continue`, `else` | `trouver_series_echecs` (`analysis.py`) |
| `apply_security_rules(*args, **kwargs)` | `apply_security_rules` (`rules.py`) |
| `globals()` et `locals()` | `exporter_rapport_audit` (`audit.py`) |
