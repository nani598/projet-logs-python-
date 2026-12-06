from collections.abc import Iterable, Iterator
from datetime import datetime

from logengine.module1.ingestion import (
    Connexion,
    EnregistrementJournal,
    analyser_ligne,
)

NIVEAUX_VALIDES: frozenset[str] = frozenset(
    {"INFO", "WARNING", "ERROR", "CRITICAL"})


def normaliser_enregistrement(
        enregistrement: EnregistrementJournal,
) -> EnregistrementJournal:
    niveau = enregistrement["level"].strip().upper()
    utilisateur = enregistrement["user"].strip().lower()
    charge_utile = enregistrement["payload"]
    if isinstance(charge_utile, str):
        charge_utile = charge_utile.strip()

    adresse_ip, port, protocole = enregistrement["connection"]
    connexion: Connexion = (
        adresse_ip.strip(), port, protocole.strip().upper())
    horodatage: datetime = enregistrement["timestamp"]

    return {
        **enregistrement,
        "level": niveau,
        "user": utilisateur,
        "connection": connexion,
        "payload": charge_utile,
        "summary": (
            f"[{horodatage:%H:%M:%S}] {niveau:<8} {utilisateur:<8} "
            f"{connexion[0]}:{connexion[1]}/{connexion[2]}"
        ),
    }


def construire_chaine_traitement(
        lignes: Iterable[str],
) -> Iterator[EnregistrementJournal]:
    analyses = map(analyser_ligne, lignes)
    non_vides = filter(None, analyses)
    normalises = map(normaliser_enregistrement, non_vides)
    valides = filter(
        lambda enregistrement: (
            enregistrement["level"] in NIVEAUX_VALIDES
            and enregistrement["user"] != ""
        ),
        normalises,
    )
    return valides


def classer_evenement(
        entree: EnregistrementJournal | Connexion | str,
) -> str:
    match entree:
        case str() if not entree.strip():
            return "ligne vide"
        case str():
            return "chaîne brute"

        case {"payload": {"action": "login", "status": "failed"}}:
            return "échec de connexion"
        case {
            "level": "ERROR" | "CRITICAL",
            "payload": {"code": int(code_http)},
        }:
            return f"erreur avec code HTTP {code_http}"
        case {"level": "ERROR" | "CRITICAL", "payload": str(message_texte)}:
            return f"erreur texte : {message_texte}"
        case {"payload": dict()}:
            return "événement JSON"
        case {"payload": str()}:
            return "message texte"

        case (str(adresse_ip), 22, "TCP"):
            return f"connexion SSH depuis {adresse_ip}"
        case (
            str(adresse_ip),
            int(port),
            "TCP" | "UDP" as protocole,
        ):
            return (
                f"connexion {protocole} sur le port {port} "
                f"depuis {adresse_ip}"
            )

        case _:
            return "format inconnu"


if __name__ == "__main__":
    from pathlib import Path

    from logengine.module1.ingestion import lire_plusieurs_fichiers

    fichiers = [
        Path("data") / "server_1.log",
        Path("data") / "server_2.log",
    ]

    enregistrement_mal_forme = analyser_ligne(
        "2026-11-26 08:00:00 |  warning  |  10.0.0.1:80/tcp | "
        " Alice  |   Disque plein   "
    )
    print("=== Normalisation (map) ===")
    print("avant :", enregistrement_mal_forme)
    print(
        "après :",
        normaliser_enregistrement(enregistrement_mal_forme),
    )

    print("\n=== Chaîne (filter + map) : cinq premiers journaux valides ===")
    journaux = construire_chaine_traitement(
        lire_plusieurs_fichiers(fichiers)
    )
    for _ in range(5):
        enregistrement = next(journaux)
        print(
            f"{enregistrement['summary']}  ->  "
            f"{classer_evenement(enregistrement)}"
        )

    total_lignes = sum(1 for _ in lire_plusieurs_fichiers(fichiers))
    total_valides = sum(
        1 for _ in construire_chaine_traitement(
            lire_plusieurs_fichiers(fichiers)
        )
    )
    print(
        f"\nLignes lues : {total_lignes} | "
        f"journaux valides : {total_valides} | "
        f"lignes éliminées : {total_lignes - total_valides}"
    )

    print("\n=== Routage (match-case) ===")
    exemples = [
        "### entrée corrompue ###",
        "",
        {"level": "ERROR", "payload": {"code": 500}},
        {"level": "INFO", "payload": "Service démarré"},
        ("10.0.0.66", 22, "TCP"),
        ("192.168.1.5", 53, "UDP"),
        42,
    ]
    for exemple in exemples:
        print(f"{exemple!r:50} -> {classer_evenement(exemple)}")
