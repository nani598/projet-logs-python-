from collections import defaultdict
from collections.abc import Iterable
from datetime import datetime, timedelta

from logengine.module1.ingestion import EnregistrementJournal

LISTE_NOIRE: frozenset[str] = frozenset({
    "10.0.0.66",
    "203.0.113.13",
    "172.16.0.99",
    "192.168.1.13",
})

TentativeConnexion = tuple[datetime, bool]
SerieEchecs = tuple[datetime, int]


def adresses_ip_avec_erreurs(
        enregistrements: Iterable[EnregistrementJournal],
) -> set[str]:
    adresses_ip_erreur: set[str] = set()
    for enregistrement in enregistrements:
        if enregistrement["level"] in ("ERROR", "CRITICAL"):
            adresses_ip_erreur.add(enregistrement["connection"][0])
    return adresses_ip_erreur


def adresses_ip_actives(
        enregistrements: Iterable[EnregistrementJournal],
) -> set[str]:
    return {
        enregistrement["connection"][0]
        for enregistrement in enregistrements
    }


def comparer_liste_noire(
        adresses_ip: set[str],
        liste_noire: frozenset[str] = LISTE_NOIRE,
) -> dict[str, set[str]]:
    return {
        "union (|)": adresses_ip | liste_noire,
        "intersection (&)": adresses_ip & liste_noire,
        "différence (actives - liste noire)": adresses_ip - liste_noire,
        "différence (liste noire - actives)": liste_noire - adresses_ip,
        "différence symétrique (^)": adresses_ip ^ liste_noire,
    }


def compter_par_champ(
        enregistrements: Iterable[EnregistrementJournal],
        champ: str,
) -> defaultdict[str, int]:
    compteurs: defaultdict[str, int] = defaultdict(int)
    for enregistrement in enregistrements:
        compteurs[enregistrement[champ]] += 1
    return compteurs


def _continue_serie(
        tentatives: list[TentativeConnexion],
        indice: int,
        ecart_maximal: timedelta,
) -> bool:
    if indice >= len(tentatives):
        return False
    horodatage, echec = tentatives[indice]
    if not echec:
        return False
    return (
        indice == 0
        or timedelta(0)
        <= horodatage - tentatives[indice - 1][0]
        <= ecart_maximal
    )


def trouver_series_echecs(
        tentatives: list[TentativeConnexion],
        seuil: int,
        ecart_maximal: timedelta = timedelta(seconds=10),
) -> list[SerieEchecs]:
    if seuil < 1:
        raise ValueError("Le seuil doit être supérieur ou égal à 1")

    series_echecs: list[SerieEchecs] = []
    indice = 0
    while indice < len(tentatives):
        debut_serie, echec = tentatives[indice]
        if not echec:
            indice += 1
            continue

        for position in range(indice + 1, indice + seuil):
            if not _continue_serie(
                    tentatives, position, ecart_maximal):
                break
        else:
            fin_serie = indice + seuil
            while _continue_serie(
                    tentatives, fin_serie, ecart_maximal):
                fin_serie += 1
            series_echecs.append((debut_serie, fin_serie - indice))
            indice = fin_serie
            continue

        indice = (
            position
            if position < len(tentatives) and tentatives[position][1]
            else position + 1
        )

    return series_echecs


def grouper_tentatives_connexion(
        enregistrements: Iterable[EnregistrementJournal],
) -> defaultdict[str, list[TentativeConnexion]]:
    tentatives_par_ip: defaultdict[str, list[TentativeConnexion]] = (
        defaultdict(list))
    for enregistrement in enregistrements:
        charge_utile = enregistrement["payload"]
        if (
            not isinstance(charge_utile, dict)
            or charge_utile.get("action") != "login"
        ):
            continue
        tentatives_par_ip[enregistrement["connection"][0]].append((
            enregistrement["timestamp"],
            charge_utile.get("status") == "failed",
        ))
    for tentatives in tentatives_par_ip.values():
        tentatives.sort()
    return tentatives_par_ip


def detecter_force_brute(
        enregistrements: Iterable[EnregistrementJournal],
        seuil: int = 5,
        ecart_max_secondes: int = 10,
) -> dict[str, tuple[int, int]]:
    if ecart_max_secondes < 0:
        raise ValueError(
            "L'écart maximal doit être supérieur ou égal à 0")

    ecart_maximal = timedelta(seconds=ecart_max_secondes)
    resumes: dict[str, tuple[int, int]] = {}
    for adresse_ip, tentatives in grouper_tentatives_connexion(
            enregistrements).items():
        series = trouver_series_echecs(tentatives, seuil, ecart_maximal)
        if series:
            resumes[adresse_ip] = (
                len(series),
                max(longueur for _, longueur in series),
            )
    return resumes


if __name__ == "__main__":
    from collections.abc import Iterator
    from pathlib import Path

    from logengine.module1.ingestion import lire_plusieurs_fichiers
    from logengine.module2.pipeline import construire_chaine_traitement

    FICHIERS = [
        Path("data") / "server_1.log",
        Path("data") / "server_2.log",
    ]

    def nouveau_flux_journaux() -> Iterator[EnregistrementJournal]:
        return construire_chaine_traitement(
            lire_plusieurs_fichiers(FICHIERS)
        )

    print("=== IP uniques ===")
    adresses_avec_erreurs = adresses_ip_avec_erreurs(
        nouveau_flux_journaux())
    adresses_actives = adresses_ip_actives(nouveau_flux_journaux())
    print(
        f"IP actives : {len(adresses_actives)} | "
        f"IP ayant généré des erreurs : {len(adresses_avec_erreurs)}"
    )

    print("\n=== Comparaison avec la liste noire (frozenset) ===")
    print(f"Liste noire : {sorted(LISTE_NOIRE)}")
    for nom_operation, resultat in comparer_liste_noire(
            adresses_actives).items():
        print(f"{nom_operation:35} -> {len(resultat):2} IP", end="")
        print(f"  {sorted(resultat)}" if len(resultat) <= 4 else "")

    print("\n=== Nombre de journaux par niveau (defaultdict) ===")
    for niveau, nombre in sorted(
            compter_par_champ(nouveau_flux_journaux(), "level").items()):
        print(f"{niveau:10} {nombre:5}")

    print("\n=== Nombre de journaux par utilisateur (defaultdict) ===")
    for utilisateur, nombre in sorted(
            compter_par_champ(nouveau_flux_journaux(), "user").items()):
        print(f"{utilisateur:10} {nombre:5}")

    print(
        "\n=== Détection de force brute "
        "(5 échecs, espacés de 10 s max) ==="
    )
    adresses_suspectes = detecter_force_brute(
        nouveau_flux_journaux(), seuil=5, ecart_max_secondes=10)
    for adresse_ip, series_attaques in adresses_suspectes.items():
        nombre_attaques, pire_serie = series_attaques
        print(
            f"{adresse_ip} : {nombre_attaques} attaque(s), "
            f"jusqu'à {pire_serie} échecs d'affilée"
        )

    adresses_a_bannir = set(adresses_suspectes) - LISTE_NOIRE
    print(
        "\nIP à ajouter à la liste noire : "
        f"{sorted(adresses_a_bannir)}"
    )
