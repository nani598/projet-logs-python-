
from collections.abc import Iterable, Iterator
from datetime import datetime
 
from logengine.module1.ingestion import (
    Connexion,
    EnregistrementJournal,
    analyser_ligne,
)
 
# niveaux qu'on accepte en sortie du pipeline, tout le reste est écarté
NIVEAUX_VALIDES: frozenset[str] = frozenset(
    {"INFO", "WARNING", "ERROR", "CRITICAL"})
 
 
def normaliser_enregistrement(
        enregistrement: EnregistrementJournal,
) -> EnregistrementJournal:
    """Nettoie un enregistrement : espaces, majuscules/minuscules, résumé."""
    niveau = enregistrement["level"].strip().upper()
    utilisateur = enregistrement["user"].strip().lower()
    charge_utile = enregistrement["payload"]
    # le payload peut être un dict (JSON) ou du texte, on ne nettoie que
    # le texte
    if isinstance(charge_utile, str):
        charge_utile = charge_utile.strip()
 
    # un tuple ne se modifie pas : on le déballe puis on en refait un propre
    adresse_ip, port, protocole = enregistrement["connection"]
    connexion: Connexion = (
        adresse_ip.strip(), port, protocole.strip().upper())
    horodatage: datetime = enregistrement["timestamp"]
 
    # on renvoie une copie, l'enregistrement d'origine n'est pas touché
    return {
        **enregistrement,
        "level": niveau,
        "user": utilisateur,
        "connection": connexion,
        "payload": charge_utile,
        # ligne lisible pour l'affichage, colonnes alignées sur 8 caractères
        "summary": (
            f"[{horodatage:%H:%M:%S}] {niveau:<8} {utilisateur:<8} "
            f"{connexion[0]}:{connexion[1]}/{connexion[2]}"
        ),
    }
 
 
def construire_chaine_traitement(
        lignes: Iterable[str],
) -> Iterator[EnregistrementJournal]:
    """Enchaîne parsing, filtrage et normalisation sur un flux de lignes.
 
    Rien n'est calculé ici : map et filter sont paresseux, chaque ligne
    passe dans la chaîne seulement quand on la demande.
    """
    # ligne brute -> dict, ou None si la ligne est illisible
    analyses = map(analyser_ligne, lignes)
    # filter(None, ...) garde ce qui est "vrai", donc retire les None
    non_vides = filter(None, analyses)
    normalises = map(normaliser_enregistrement, non_vides)
    # dernier tri : niveau connu et utilisateur renseigné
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
    """Donne une catégorie selon la forme de l'entrée (texte, dict, tuple)."""
    # les cas sont testés dans l'ordre : les plus précis doivent être
    # placés avant les plus généraux
    match entree:
        # texte brut : d'abord la ligne vide, sinon elle tomberait dans
        # le cas suivant
        case str() if not entree.strip():
            return "ligne vide"
        case str():
            return "chaîne brute"
 
        # dictionnaires : il suffit que les clés indiquées soient présentes
        case {"payload": {"action": "login", "status": "failed"}}:
            return "échec de connexion"
        case {
            "level": "ERROR" | "CRITICAL",
            # int(code_http) vérifie le type et récupère la valeur
            "payload": {"code": int(code_http)},
        }:
            return f"erreur avec code HTTP {code_http}"
        case {"level": "ERROR" | "CRITICAL", "payload": str(message_texte)}:
            return f"erreur texte : {message_texte}"
        case {"payload": dict()}:
            return "événement JSON"
        case {"payload": str()}:
            return "message texte"
 
        # tuples de connexion (ip, port, protocole), le port 22 = SSH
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
 
        # tout ce qui ne correspond à aucun motif
        case _:
            return "format inconnu"
 
 
# petite démo quand on lance le fichier directement :
# python -m logengine.module2.pipeline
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
 
    # un générateur ne se parcourt qu'une fois, donc on relit les fichiers
    # pour chaque comptage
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