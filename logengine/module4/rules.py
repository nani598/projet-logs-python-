from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from typing import Any

from logengine.module3.analysis import LISTE_NOIRE
from logengine.module1.ingestion import EnregistrementJournal

# une règle c'est juste une fonction : elle prend un log et renvoie
# un message d'alerte, ou None si y a rien à signaler
RegleSecurite = Callable[..., str | None]



# les 4 règles (ip bannie, critical, port, échec admin/root)
# elles finissent toutes par **options pour accepter la config
# du moteur sans planter
def regle_adresse_bannie(
        enregistrement: EnregistrementJournal,
        liste_noire: frozenset[str] = LISTE_NOIRE,
        **options: Any,
) -> str | None:
    # l'ip c'est le premier élément du tuple (ip, port, protocole)
    adresse_ip = enregistrement["connection"][0]
    if adresse_ip in liste_noire:
        return f"Adresse IP de la liste noire active : {adresse_ip}"
    return None


def regle_niveau_critique(
        enregistrement: EnregistrementJournal,
        **options: Any,
) -> str | None:
    if enregistrement["level"] == "CRITICAL":
        return f"Événement critique : {enregistrement['summary']}"
    return None


def regle_port_non_autorise(
        enregistrement: EnregistrementJournal,
        ports_autorises: frozenset[int] = frozenset({80, 443}),
        **options: Any,
) -> str | None:
    # ports_autorises c'est la config de cette règle,
    # main.py la change grâce à **kwargs
    adresse_ip, port, protocole = enregistrement["connection"]
    if port not in ports_autorises:
        return (
            f"Port non autorisé {port}/{protocole} "
            f"depuis {adresse_ip}"
        )
    return None


def regle_echec_compte_privilegie(
        enregistrement: EnregistrementJournal,
        utilisateurs_surveilles: tuple[str, ...] = ("admin", "root"),
        **options: Any,
) -> str | None:
    # match-case avec une garde if comme au module 2
    match enregistrement:
        case {
            "user": utilisateur,
            "payload": {"action": "login", "status": "failed"},
        } if utilisateur in utilisateurs_surveilles:
            return (
                "Échec de connexion sur le compte sensible "
                f"'{utilisateur}'"
            )
    return None



# le moteur : *regles reçoit autant de règles qu'on veut (tuple)
# et **options reçoit toute la config (dict)
# pour ajouter une règle on écrit juste une fonction,
# le moteur change pas
def _produire_alertes_regles(
        *regles: RegleSecurite,
        enregistrements: Iterable[EnregistrementJournal],
        **options: Any,
) -> Iterator[tuple[str, str]]:
    # on vérifie les arguments avant de commencer
    if not regles:
        raise ValueError("Il faut fournir au moins une règle de sécurité")
    for regle in regles:
        if not callable(regle):
            raise TypeError(f"{regle!r} n'est pas une fonction")

    limite_alertes: int | None = options.get("limite_alertes")
    nombre_alertes = 0

    # chaque log passe dans chaque règle
    for enregistrement in enregistrements:
        for regle in regles:
            # les ** déballent le dict pour donner la config à la règle
            message = regle(enregistrement, **options)
            if message is not None:
                nombre_alertes += 1
                # une alerte c'est (nom de la règle, message)
                # yield les fait sortir une par une sans tout stocker
                yield regle.__name__, message
        if (
            limite_alertes is not None
            and nombre_alertes >= limite_alertes
        ):
            break


# nom imposé par l'énoncé, on renvoie les alertes du moteur
# avec yield from
def apply_security_rules(
        *regles: RegleSecurite,
        enregistrements: Iterable[EnregistrementJournal],
        **options: Any,
) -> Iterator[tuple[str, str]]:
    yield from _produire_alertes_regles(
        *regles,
        enregistrements=enregistrements,
        **options,
    )



# compte les alertes par règle avec un defaultdict comme au module 3
def compter_alertes_securite(
        *regles: RegleSecurite,
        enregistrements: Iterable[EnregistrementJournal],
        **options: Any,
) -> defaultdict[str, int]:
    compteurs: defaultdict[str, int] = defaultdict(int)
    for nom_regle, _ in _produire_alertes_regles(
            *regles,
            enregistrements=enregistrements,
            **options):
        compteurs[nom_regle] += 1
    return compteurs


if __name__ == "__main__":
    from pathlib import Path

    from logengine.module1.ingestion import lire_plusieurs_fichiers
    from logengine.module2.pipeline import construire_chaine_traitement

    fichiers = [
        Path("data") / "server_1.log",
        Path("data") / "server_2.log",
    ]

    compteurs: defaultdict[str, int] = defaultdict(int)
    exemples: defaultdict[str, list[str]] = defaultdict(list)
    # la 5e règle est une lambda, ça montre qu'on peut ajouter une règle
    # sans toucher au moteur
    for nom_regle, message in apply_security_rules(
        regle_adresse_bannie,
        regle_niveau_critique,
        regle_port_non_autorise,
        regle_echec_compte_privilegie,
        lambda enregistrement, **options: (
            "Activité du compte root"
            if enregistrement["user"] == "root"
            else None
        ),
        enregistrements=construire_chaine_traitement(
            lire_plusieurs_fichiers(fichiers)),
        ports_autorises=frozenset({80, 443, 53}),
        utilisateurs_surveilles=("admin", "root"),
    ):
        compteurs[nom_regle] += 1
        if len(exemples[nom_regle]) < 3:
            exemples[nom_regle].append(message)

    print("=== Résultat du moteur de règles ===")
    for nom_regle, nombre in compteurs.items():
        print(f"\n{nom_regle} : {nombre} alerte(s)")
        for message in exemples[nom_regle]:
            print(f"    - {message}")
