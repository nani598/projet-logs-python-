import json
import random
from datetime import datetime, timedelta
from pathlib import Path

NIVEAUX: tuple[str, ...] = ("INFO", "WARNING", "ERROR", "CRITICAL")
POIDS_NIVEAUX: tuple[int, ...] = (60, 20, 15, 5)

UTILISATEURS: tuple[str, ...] = (
    "alice", "bob", "charlie", "david", "eve", "admin")
PORTS_RESEAU: tuple[tuple[int, str], ...] = (
    (22, "TCP"), (80, "TCP"), (443, "TCP"), (53, "UDP"))

ADRESSES_IP: tuple[str, ...] = tuple(
    f"192.168.1.{indice}" for indice in range(2, 30))
ADRESSES_IP_ATTAQUANTES: tuple[str, ...] = (
    "10.0.0.66", "203.0.113.13", "198.51.100.7")

MESSAGES_TEXTE: tuple[str, ...] = (
    "Service démarré",
    "Espace disque utilisé à 85 %",
    "Délai de connexion dépassé",
    "Configuration rechargée",
    "Fuite mémoire suspectée",
)

# format commun aux logs générés et attendu pour le parsing
def _formater_ligne(
        horodatage: datetime,
        niveau: str,
        adresse_ip: str,
        port: int,
        protocole: str,
        utilisateur: str,
        charge_utile: str,
) -> str:
    texte_horodatage = horodatage.strftime("%Y-%m-%d %H:%M:%S")
    return (
        f"{texte_horodatage} | {niveau} | "
        f"{adresse_ip}:{port}/{protocole} | "
        f"{utilisateur} | {charge_utile}"
    )


def _charge_utile_aleatoire(niveau: str) -> str:
    if random.random() < 0.5:
        return random.choice(MESSAGES_TEXTE)
    echec = niveau in ("ERROR", "CRITICAL")
    donnees = {
        "action": random.choice(
            ["login", "logout", "download", "upload"]),
        "status": "failed" if echec else "success",
        "code": random.choice([401, 403, 404, 500]) if echec else 200,
    }
    return json.dumps(donnees)

# rafale de connexions échouées rapprochées 
def _rafale_force_brute(
        horodatage: datetime,
        nombre_tentatives: int,
) -> list[str]:
    adresse_ip = random.choice(ADRESSES_IP_ATTAQUANTES)
    utilisateur = random.choice(("admin", "root"))
    charge_utile = json.dumps(
        {"action": "login", "status": "failed", "code": 401})
    return [
        _formater_ligne(
            horodatage + timedelta(seconds=indice),
            "ERROR",
            adresse_ip,
            22,
            "TCP",
            utilisateur,
            charge_utile,
        )
        for indice in range(nombre_tentatives)
    ]


def generer_fichier_journaux(
        chemin: str | Path,
        nombre_lignes: int = 1000,
        graine: int | None = 42,
) -> int:
    if graine is not None:
     # même graine : mêmes tirages et mêmes logs
        random.seed(graine)
    # prépare le dossier; initialisation le compteur de lignes

    chemin = Path(chemin)
    chemin.parent.mkdir(parents=True, exist_ok=True)
    horodatage = datetime(2026, 11, 26, 8, 0, 0)
    lignes_ecrites = 0
    #génère + écrit  événements ligne par ligne

    with chemin.open("w", encoding="utf-8") as fichier:
        while lignes_ecrites < nombre_lignes:
            horodatage += timedelta(seconds=random.randint(1, 30))
            tirage = random.random()
 # ces seuils choisissent le type d'événement à chaque tirage
            # une rafale ajoute plusieurs lignes, donc les proportions finales diffèrent
            if tirage < 0.03:
                lignes = [""]
            elif tirage < 0.06:
                lignes_mal_formees = [
                    "### entrée corrompue ###",
                    "ERROR champs manquants",
                    "   ",
                ]
                lignes = [random.choice(lignes_mal_formees)]
            elif tirage < 0.08:
                lignes = _rafale_force_brute(
                    horodatage, random.randint(5, 8))
            else:
                niveau = random.choices(
                    NIVEAUX, weights=POIDS_NIVEAUX)[0]
                port, protocole = random.choice(PORTS_RESEAU)
                lignes = [
                    _formater_ligne(
                        horodatage,
                        niveau,
                        random.choice(ADRESSES_IP),
                        port,
                        protocole,
                        random.choice(UTILISATEURS),
                        _charge_utile_aleatoire(niveau),
                    )
                ]

            for ligne in lignes[:nombre_lignes - lignes_ecrites]:
                #limite une rafale au nombre de lignes restantes.
                fichier.write(ligne + "\n")
                lignes_ecrites += 1

    return lignes_ecrites


if __name__ == "__main__":
        # génère deux fichiers de démonstration avec  graines fixes
    for nom_fichier, taille in (
            ("server_1.log", 1000), ("server_2.log", 500)):
        nombre_genere = generer_fichier_journaux(
            Path("data") / nom_fichier,
            nombre_lignes=taille,
            graine=len(nom_fichier) + taille,
        )
        chemin = Path("data") / nom_fichier
        print(f"{chemin} : {nombre_genere:,} lignes")
