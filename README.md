# Projet Python - Analyse de logs

Projet final de Python (ING3), fait en trinôme.

## Groupe

Naila BENZIDOUN 
Lisa AMIROUCHE 
JADE MOUASSI 

## Le projet

Le programme lit des fichiers de logs de serveur et les analyse. Il enlève les lignes vides ou cassées, remet les données au propre, fait des statistiques sur les IP et les niveaux d'erreur, et repère les attaques par force brute (plein d'échecs de connexion à la suite depuis la même IP). Il applique aussi des règles de sécurité et génère un petit rapport d'audit sur les variables en mémoire.

Les fichiers sont lus ligne par ligne avec des générateurs, donc on ne charge jamais tout le fichier en RAM.

Les fichiers de test sont dans `data/`. On les a créés nous-mêmes avec `logengine/generator.py` : ce sont de faux logs dans lesquels on a mis exprès des lignes vides, des lignes corrompues et quelques attaques, pour vérifier que tout est bien détecté.

## Installation

Il faut Python 3.10 minimum. Dans un terminal, à la racine du projet :

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Si Windows refuse d'activer le venv, lancer d'abord :

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

Le programme n'utilise que la bibliothèque standard. Le `requirements.txt` sert surtout pour `ipykernel`, qui permet d'ouvrir le notebook.

## Lancer le programme

Pour tout lancer d'un coup :

```powershell
python main.py
```

Pour avoir le menu et lancer les modules un par un :

```powershell
python main.py --menu
```

```
 MENU PROJET 
1. Lecture et nettoyage (modules 1 et 2)
2. Agrégation et détection (module 3)
3. Règles de sécurité (module 4)
4. Audit globals / locals (module 4)
5. Tout exécuter
6. Afficher les premières lignes des journaux
7. Générer les fichiers de journaux de test

0. Quitter
```

Pour les choix 1 à 4, on a d'abord un résumé puis le détail :

- 1 : les logs lus et nettoyés, champ par champ, puis les lignes supprimées avec la raison
- 2 : les IP trouvées, les comparaisons avec la liste noire et les échecs de connexion des IP suspectes
- 3 : les alertes une par une
- 4 : un résumé de l'audit, le rapport complet est enregistré dans `reports/audit.txt`

Le programme demande combien de lignes afficher. On peut taper un nombre, `tout`, ou juste Entrée (10 par défaut).

Le choix 6 montre les lignes brutes des fichiers, sans traitement. C'est pratique pour comparer avec le choix 1.

Quelques options en plus :

```powershell
python main.py --generer            # recrée les fichiers de test
python main.py --seuil 6            # 6 échecs à la suite pour parler d'attaque (5 par défaut)
python main.py --ecart-maximal 30   # 30 s max entre deux échecs (10 par défaut)
python main.py data/server_1.log    # analyser un seul fichier
python main.py --help
```

## Tests

```powershell
python -m unittest discover -s tests
```

## Rapport

Le rapport est dans `reports/rapport_final.ipynb`. Dans VS Code, choisir le kernel `.venv` puis faire « Run All ».

## Organisation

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
│   ├── module1/
│   │   ├── generator.py
│   │   └── ingestion.py
│   ├── module2/
│   │   └── pipeline.py
│   ├── module3/
│   │   └── analysis.py
│   └── module4/
│       ├── audit.py
│       └── rules.py
├── reports/
│   ├── audit.txt
│   └── rapport_final.ipynb
└── tests/
    ├── test_generator.py
    └── test_rules.py
```

- `generator.py` : crée les logs de test (module 1)
- `ingestion.py` (module 1) : lecture des fichiers avec `yield` et `yield from`, chaque ligne devient un dictionnaire, la connexion est un tuple (IP, port, protocole)
- `pipeline.py` (module 2) : nettoyage avec `map`, `filter` et `lambda`, classement des logs avec `match-case`
- `analysis.py` (module 3) : IP avec `set` et `frozenset`, comptages avec `defaultdict`, détection de force brute avec `while`, `for`, `break`, `continue` et le `else` de boucle
- `rules.py` (module 4) : `apply_security_rules(*args, **kwargs)`, les règles sont des fonctions passées en paramètre
- `audit.py` (module 4) : rapport sur les variables avec `globals()` et `locals()`
- `main.py` : point d'entrée, options en ligne de commande et menu

## Résultats sur nos fichiers de test

Sur les 1500 lignes, 1409 logs sont gardés et 91 lignes sont supprimées (61 vides, 30 corrompues). Le programme trouve 31 IP actives et 3 IP qui font des attaques : 203.0.113.13, 10.0.0.66 et 198.51.100.7. La dernière n'était pas dans la liste noire, elle est ajoutée avant de passer les règles de sécurité.
