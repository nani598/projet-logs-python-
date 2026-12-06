import sys
import textwrap
import types
from datetime import datetime
from pathlib import Path
from typing import Any


# une ligne du rapport : (nom, type, taille en octets, aperçu)
EntreeAudit = tuple[str, str, int, str]



# globals() et locals() renvoient des dict {nom: valeur}
# ici on décrit chaque variable : nom, type, taille et aperçu
def auditer_contexte(
        contexte: dict[str, Any],
        inclure_privees: bool = False,
) -> list[EntreeAudit]:
    entrees: list[EntreeAudit] = []
    for nom, valeur in sorted(contexte.items()):
        # on saute les variables internes de python (__name__ etc)
        if nom.startswith("_") and not inclure_privees:
            continue
        apercu = repr(valeur)
        if len(apercu) > 50:
            apercu = apercu[:47] + "..."
        entrees.append((
            nom,
            type(valeur).__name__,
            # taille du conteneur seulement, pas de ce qu'il y a dedans
            sys.getsizeof(valeur),
            apercu,
        ))
    return entrees


def formater_section(titre: str, entrees: list[EntreeAudit]) -> str:
    # la colonne Nom s'adapte au nom le plus long pour rester alignée
    largeur = max([len("Nom")] + [len(entree[0]) for entree in entrees])
    lignes = [
        titre,
        f"  {'Nom':{largeur}}  {'Type':12} {'Taille (octets)':>15}  Aperçu",
    ]
    for nom, nom_type, taille_octets, apercu in entrees:
        lignes.append(
            f"  {nom:{largeur}}  {nom_type:12} {taille_octets:>15}  {apercu}"
        )
    return "\n".join(lignes)


# range une variable globale dans une catégorie avec un match-case
def categorie_variable(valeur: Any) -> str:
    match valeur:
        case types.ModuleType():
            return "modules"
        case types.FunctionType() | types.BuiltinFunctionType():
            return "fonctions"
        case type() | types.GenericAlias():
            return "classes et types"
        case _:
            return "données"


def ranger_globales(contexte_global: dict[str, Any]) -> dict[str, list[str]]:
    noms_par_categorie: dict[str, list[str]] = {
        "données": [], "fonctions": [], "modules": [],
        "classes et types": [],
    }
    for nom, valeur in sorted(contexte_global.items()):
        if not nom.startswith("_"):
            noms_par_categorie[categorie_variable(valeur)].append(nom)
    return noms_par_categorie


def compter_globales(noms_par_categorie: dict[str, list[str]]) -> str:
    total = sum(len(noms) for noms in noms_par_categorie.values())
    detail = ", ".join(
        f"{len(noms)} {categorie}"
        for categorie, noms in noms_par_categorie.items()
    )
    return f"{total} variables ({detail})"


def formater_globales(contexte_global: dict[str, Any]) -> str:
    noms_par_categorie = ranger_globales(contexte_global)
    # pour les données on garde le tableau complet,
    # pour le reste on liste juste les noms
    donnees = {
        nom: contexte_global[nom] for nom in noms_par_categorie["données"]
    }
    parties = [
        "VARIABLES GLOBALES (globals) : "
        f"{compter_globales(noms_par_categorie)}",
        formater_section("Données", auditer_contexte(donnees)),
    ]
    for categorie in ("fonctions", "modules", "classes et types"):
        noms = noms_par_categorie[categorie]
        parties.append(textwrap.fill(
            f"{categorie.capitalize()} ({len(noms)}) : {', '.join(noms)}",
            width=79,
            subsequent_indent="  ",
        ))
    return "\n\n".join(parties)



# résumé court pour l'écran : les locales et le nombre de globales
def resumer_audit(
        contexte_global: dict[str, Any],
        contexte_local: dict[str, Any],
) -> str:
    entrees = auditer_contexte(contexte_local)
    largeur = max([0] + [len(entree[0]) for entree in entrees])
    lignes = ["Variables locales de l'analyse :"]
    for nom, nom_type, taille_octets, _ in entrees:
        lignes.append(
            f"  {nom:{largeur}}  {nom_type:12} {taille_octets:>6} octets")
    lignes.append(
        "Variables globales : "
        f"{compter_globales(ranger_globales(contexte_global))}")
    return "\n".join(lignes)


# attention locals() dépend de l'endroit où on l'appelle,
# c'est pour ça que c'est main.py qui l'appelle et nous passe
# le résultat
def exporter_rapport_audit(
        contexte_global: dict[str, Any],
        contexte_local: dict[str, Any],
        chemin_sortie: str | Path = Path("reports") / "audit.txt",
) -> Path:
    # on met les locales en premier, c'est elles qui décrivent l'analyse
    entrees_locales = auditer_contexte(contexte_local)
    rapport = "\n\n".join([
        f"RAPPORT D'AUDIT (généré le "
        f"{datetime.now():%d/%m/%Y à %H:%M:%S})",
        formater_section(
            "VARIABLES LOCALES (locals) : "
            f"{len(entrees_locales)} variables",
            entrees_locales,
        ),
        formater_globales(contexte_global),
    ])
    chemin_sortie = Path(chemin_sortie)
    # mkdir crée le dossier reports s'il existe pas encore
    try:
        chemin_sortie.parent.mkdir(parents=True, exist_ok=True)
        chemin_sortie.write_text(rapport + "\n", encoding="utf-8")
    except OSError as erreur:
        print(f"[ERREUR] Impossible d'écrire le rapport d'audit : {erreur}")
        raise
    return chemin_sortie


# petite démo pour comparer la mémoire d'un générateur et d'une liste
def _demonstration_audit() -> None:
    from logengine.module1.ingestion import lire_fichier_journal

    chemin_journal = Path("data") / "server_1.log"
    # le générateur lit rien tant qu'on lui demande pas
    generateur_lignes = lire_fichier_journal(chemin_journal)
    # la liste charge toutes les lignes d'un coup
    liste_lignes = list(lire_fichier_journal(chemin_journal))
    seuil = 5

    print(
        formater_section(
            "Variables locales de la démonstration",
            auditer_contexte(locals()),
        )
    )
    print(
        "\n-> Taille du générateur : "
        f"{sys.getsizeof(generateur_lignes)} octets"
    )
    # on additionne la liste et toutes ses chaînes,
    # sinon on compterait que la liste
    taille_liste = sys.getsizeof(liste_lignes) + sum(
        sys.getsizeof(ligne) for ligne in liste_lignes
    )
    print(
        f"-> Taille de la liste    : {taille_liste} octets "
        f"(la liste + ses {len(liste_lignes)} chaînes)"
    )

    chemin_rapport = exporter_rapport_audit(globals(), locals())
    print(f"\nRapport complet exporté dans : {chemin_rapport}")


if __name__ == "__main__":
    _demonstration_audit()
