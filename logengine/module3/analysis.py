
from collections import defaultdict
from collections.abc import Iterable
from datetime import datetime, timedelta
 
from logengine.module1.ingestion import EnregistrementJournal
 
# IP déjà bannies. frozenset pour qu'on ne puisse pas la modifier par
# erreur pendant l'exécution
LISTE_NOIRE: frozenset[str] = frozenset({
    "10.0.0.66",
    "203.0.113.13",
    "172.16.0.99",
    "192.168.1.13",
})
 
# (heure de la tentative, True si c'est un échec)
TentativeConnexion = tuple[datetime, bool]
# (début de la série, nombre d'échecs d'affilée)
SerieEchecs = tuple[datetime, int]
 
 
def adresses_ip_avec_erreurs(
        enregistrements: Iterable[EnregistrementJournal],
) -> set[str]:
    """Renvoie les IP qui ont produit au moins un ERROR ou CRITICAL."""
    adresses_ip_erreur: set[str] = set()
    for enregistrement in enregistrements:
        if enregistrement["level"] in ("ERROR", "CRITICAL"):
            # connection = (ip, port, protocole), l'IP est en position 0
            adresses_ip_erreur.add(enregistrement["connection"][0])
    return adresses_ip_erreur
 
 
def adresses_ip_actives(
        enregistrements: Iterable[EnregistrementJournal],
) -> set[str]:
    """Renvoie toutes les IP vues dans les journaux, sans doublon."""
    # compréhension d'ensemble : les doublons disparaissent tout seuls
    return {
        enregistrement["connection"][0]
        for enregistrement in enregistrements
    }
 
 
def comparer_liste_noire(
        adresses_ip: set[str],
        liste_noire: frozenset[str] = LISTE_NOIRE,
) -> dict[str, set[str]]:
    """Compare les IP actives à la liste noire avec les opérations
    d'ensembles."""
    return {
        "union (|)": adresses_ip | liste_noire,
        # IP bannies qui apparaissent encore : les plus à surveiller
        "intersection (&)": adresses_ip & liste_noire,
        "différence (actives - liste noire)": adresses_ip - liste_noire,
        "différence (liste noire - actives)": liste_noire - adresses_ip,
        # IP présentes d'un seul côté
        "différence symétrique (^)": adresses_ip ^ liste_noire,
    }
 
 
def compter_par_champ(
        enregistrements: Iterable[EnregistrementJournal],
        champ: str,
) -> defaultdict[str, int]:
    """Compte les enregistrements par valeur d'un champ (level, user...)."""
    # une clé absente vaut 0, donc pas de KeyError au premier += 1
    compteurs: defaultdict[str, int] = defaultdict(int)
    for enregistrement in enregistrements:
        compteurs[enregistrement[champ]] += 1
    return compteurs
 
 
def _continue_serie(
        tentatives: list[TentativeConnexion],
        indice: int,
        ecart_maximal: timedelta,
) -> bool:
    """Dit si la tentative à cet indice prolonge la série en cours."""
    # on est sorti de la liste
    if indice >= len(tentatives):
        return False
    horodatage, echec = tentatives[indice]
    # une connexion réussie casse la série
    if not echec:
        return False
    # sinon il faut qu'elle arrive au plus ecart_maximal après la précédente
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
    """Cherche les séries d'au moins `seuil` échecs rapprochés.
 
    Les tentatives doivent être triées par date.
    """
    if seuil < 1:
        raise ValueError("Le seuil doit être supérieur ou égal à 1")
 
    series_echecs: list[SerieEchecs] = []
    indice = 0
    while indice < len(tentatives):
        debut_serie, echec = tentatives[indice]
        # une réussite ne peut pas démarrer une attaque
        if not echec:
            indice += 1
            continue
 
        # on regarde les seuil - 1 tentatives suivantes
        for position in range(indice + 1, indice + seuil):
            if not _continue_serie(
                    tentatives, position, ecart_maximal):
                break
        else:
            # pas de break : le seuil est atteint, c'est une attaque.
            # on prolonge tant que les échecs continuent
            fin_serie = indice + seuil
            while _continue_serie(
                    tentatives, fin_serie, ecart_maximal):
                fin_serie += 1
            series_echecs.append((debut_serie, fin_serie - indice))
            indice = fin_serie
            continue
 
        # la série a cassé à `position` : si c'est un échec, il peut
        # démarrer une nouvelle série, sinon on passe après
        indice = (
            position
            if position < len(tentatives) and tentatives[position][1]
            else position + 1
        )
 
    return series_echecs
 
 
def grouper_tentatives_connexion(
        enregistrements: Iterable[EnregistrementJournal],
) -> defaultdict[str, list[TentativeConnexion]]:
    """Range les tentatives de connexion par IP, triées par date."""
    # chaque nouvelle IP reçoit automatiquement une liste vide
    tentatives_par_ip: defaultdict[str, list[TentativeConnexion]] = (
        defaultdict(list))
    for enregistrement in enregistrements:
        charge_utile = enregistrement["payload"]
        # on ne garde que les payloads JSON qui sont des connexions
        if (
            not isinstance(charge_utile, dict)
            or charge_utile.get("action") != "login"
        ):
            continue
        # juste (heure, échec ?) : le reste ne sert pas à la détection
        tentatives_par_ip[enregistrement["connection"][0]].append((
            enregistrement["timestamp"],
            charge_utile.get("status") == "failed",
        ))
    # deux fichiers peuvent se chevaucher, d'où le tri
    for tentatives in tentatives_par_ip.values():
        tentatives.sort()
    return tentatives_par_ip
 
 
def detecter_force_brute(
        enregistrements: Iterable[EnregistrementJournal],
        seuil: int = 5,
        ecart_max_secondes: int = 10,
) -> dict[str, tuple[int, int]]:
    """Renvoie, pour chaque IP suspecte, (nombre d'attaques, plus longue
    série)."""
    if ecart_max_secondes < 0:
        raise ValueError(
            "L'écart maximal doit être supérieur ou égal à 0")
 
    ecart_maximal = timedelta(seconds=ecart_max_secondes)
    resumes: dict[str, tuple[int, int]] = {}
    for adresse_ip, tentatives in grouper_tentatives_connexion(
            enregistrements).items():
        series = trouver_series_echecs(tentatives, seuil, ecart_maximal)
        # on ne garde que les IP qui ont au moins une attaque
        if series:
            resumes[adresse_ip] = (
                len(series),
                max(longueur for _, longueur in series),
            )
    return resumes
 
 
# petite démo quand on lance le fichier directement
if __name__ == "__main__":
    from collections.abc import Iterator
    from pathlib import Path
 
    from logengine.module1.ingestion import lire_plusieurs_fichiers
    from logengine.module2.pipeline import construire_chaine_traitement
 
    FICHIERS = [
        Path("data") / "server_1.log",
        Path("data") / "server_2.log",
    ]
 
    # un flux ne se parcourt qu'une fois, on en recrée un par analyse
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
 
    # les suspectes qui ne sont pas encore dans la liste noire
    adresses_a_bannir = set(adresses_suspectes) - LISTE_NOIRE
    print(
        "\nIP à ajouter à la liste noire : "
        f"{sorted(adresses_a_bannir)}"
    )