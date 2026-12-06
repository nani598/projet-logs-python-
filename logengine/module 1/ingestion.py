import json
from collections.abc import Iterable, Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

EnregistrementJournal = dict[str, Any]

Connexion = tuple[str, int, str]

SEPARATEUR = " | "
NOMBRE_CHAMPS = 5
FORMAT_HORODATAGE = "%Y-%m-%d %H:%M:%S"

# lecture en flux  yield transmet les lignes une par une.
def lire_fichier_journal(chemin: str | Path) -> Iterator[str]:
    with open(chemin, encoding="utf-8") as fichier:
        for ligne in fichier:
            yield ligne.rstrip("\n")


def lire_plusieurs_fichiers(
        chemins: Iterable[str | Path],
) -> Iterator[str]:
    for chemin in chemins:
        try:
            # enchaîne  fichiers sans créer de liste intermédiaire
            yield from lire_fichier_journal(chemin)
        except FileNotFoundError:
            print(
                f"[AVERTISSEMENT] Fichier introuvable, ignoré : {chemin}"
            )


def analyser_connexion(brut: str) -> Connexion:
    adresse, protocole = brut.split("/")
    adresse_ip, port = adresse.rsplit(":", 1)
    return (adresse_ip, int(port), protocole)


def analyser_charge_utile(brut: str) -> dict[str, Any] | str:
    try:
        donnees = json.loads(brut)
    except json.JSONDecodeError:
        return brut
    return donnees if isinstance(donnees, dict) else brut

# parsing : transforme  ligne brute en enregistrement structuré
def analyser_ligne(ligne: str) -> EnregistrementJournal | None:
    champs = ligne.split(SEPARATEUR)
    if len(champs) != NOMBRE_CHAMPS:
        return None

    horodatage, niveau, connexion, utilisateur, charge_utile = champs

    try:
        return {
            "timestamp": datetime.strptime(
                horodatage, FORMAT_HORODATAGE),
            "level": niveau,
            "connection": analyser_connexion(connexion),
            "user": utilisateur,
            "payload": analyser_charge_utile(charge_utile),
        }
    except ValueError:
        #  pipeline écarte les lignes invalides plus tard
        return None


def analyser_journaux(
        lignes: Iterable[str],
) -> Iterator[EnregistrementJournal | None]:
    for ligne in lignes:
        yield analyser_ligne(ligne)


if __name__ == "__main__":
    fichiers = [
        Path("data") / "server_1.log",
        Path("data") / "server_2.log",
    ]

    enregistrements = analyser_journaux(lire_plusieurs_fichiers(fichiers))

    print("Les trois premiers journaux analysés :")
    for _ in range(3):
        print(next(enregistrements))

    total_lignes = 3 + sum(1 for _ in enregistrements)
    print(
        "\nNombre total de lignes lues sur les deux fichiers : "
        f"{total_lignes}"
    )
