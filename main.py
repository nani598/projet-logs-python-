import argparse
import sys
from collections import defaultdict
from datetime import timedelta
from itertools import islice
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from logengine.module3.analysis import (
    LISTE_NOIRE,
    adresses_ip_actives,
    adresses_ip_avec_erreurs,
    comparer_liste_noire,
    compter_par_champ,
    detecter_force_brute,
    grouper_tentatives_connexion,
    trouver_series_echecs,
)
from logengine.module4.audit import exporter_rapport_audit, resumer_audit
from logengine.module1.generator import generer_fichier_journaux
from logengine.module1.ingestion import (
    EnregistrementJournal,
    analyser_ligne,
    lire_fichier_journal,
    lire_plusieurs_fichiers,
)
from logengine.module2.pipeline import (
    NIVEAUX_VALIDES,
    classer_evenement,
    construire_chaine_traitement,
    normaliser_enregistrement,
)
from logengine.module4.rules import (
    apply_security_rules,
    compter_alertes_securite,
    regle_adresse_bannie,
    regle_echec_compte_privilegie,
    regle_niveau_critique,
    regle_port_non_autorise,
)

DOSSIER_DONNEES = Path("data")
DOSSIER_RAPPORTS = Path("reports")

# noms plus lisibles pour afficher les règles
NOMS_REGLES = {
    "regle_adresse_bannie": "Adresse bannie",
    "regle_niveau_critique": "Niveau critique",
    "regle_port_non_autorise": "Port non autorisé",
    "regle_echec_compte_privilegie": "Échec de compte privilégié",
}

# phrases plus claires pour les opérations d'ensembles du module 3
PHRASES_ENSEMBLES = {
    "union (|)": "IP actives ou dans la liste noire (|)",
    "intersection (&)": "IP actives et dans la liste noire (&)",
    "différence (actives - liste noire)":
        "IP actives mais pas dans la liste noire (-)",
    "différence (liste noire - actives)":
        "IP de la liste noire qu'on ne voit pas (-)",
    "différence symétrique (^)":
        "IP d'un seul des deux côtés (^)",
}


def lire_arguments() -> argparse.Namespace:
    analyseur_arguments = argparse.ArgumentParser(
        description="Moteur sécurisé d'analyse de journaux.")
    analyseur_arguments.add_argument(
        "fichiers", nargs="*", type=Path,
        help="journaux à analyser (par défaut : data/*.log)",
    )
    analyseur_arguments.add_argument(
        "--menu", action="store_true",
        help="ouvre le menu pour lancer chaque module séparément",
    )
    analyseur_arguments.add_argument(
        "--generer", action="store_true",
        help="génère les fichiers de journaux de test avant l'analyse",
    )
    analyseur_arguments.add_argument(
        "--seuil", type=int, default=5,
        help="nombre minimal d'échecs consécutifs (défaut : 5)",
    )
    analyseur_arguments.add_argument(
        "--ecart-maximal", type=int, default=10,
        help="écart maximal en secondes entre deux échecs (défaut : 10)",
    )
    return analyseur_arguments.parse_args()


def generer_donnees_test() -> None:
    for nom, taille in (("server_1.log", 1000), ("server_2.log", 500)):
        nombre = generer_fichier_journaux(
            DOSSIER_DONNEES / nom,
            nombre_lignes=taille,
            graine=len(nom) + taille,
        )
        print(f"  {DOSSIER_DONNEES / nom} : {nombre:,} lignes")


def afficher_titre(texte: str) -> None:
    print(f"\n{texte}")


# un générateur se parcourt qu'une fois, donc on en recrée un
# à chaque étape au lieu de tout garder dans une liste
def nouveau_flux_journaux(
        fichiers: list[Path],
) -> Iterator[EnregistrementJournal]:
    return construire_chaine_traitement(lire_plusieurs_fichiers(fichiers))


def afficher_journaux(
        fichiers: list[Path],
        nombre: int | None = 10,
) -> None:
    afficher_titre(
        f"{texte_nombre(nombre).replace('premiers', 'premières')} "
        "lignes brutes des fichiers")
    lignes = lire_plusieurs_fichiers(fichiers)
    for numero, ligne in enumerate(islice(lignes, nombre), start=1):
        print(f"{numero:>3} | {ligne}")


def demander_nombre_lignes() -> int | None:
    reponse = input(
        "Combien afficher ? (10 par défaut, 0 pour aucun, "
        "\"tout\" pour tout afficher) : ")
    reponse = reponse.strip().lower()
    if reponse == "tout":
        return None
    if reponse.isdigit():
        return int(reponse)
    return 10


def texte_nombre(nombre: int | None) -> str:
    return "Tous les" if nombre is None else f"Les {nombre} premiers"


def raison_rejet(ligne: str) -> str | None:
    if not ligne.strip():
        return "ligne vide"
    enregistrement = analyser_ligne(ligne)
    if enregistrement is None:
        return "format invalide"
    enregistrement = normaliser_enregistrement(enregistrement)
    if enregistrement["level"] not in NIVEAUX_VALIDES:
        return "niveau inconnu"
    if enregistrement["user"] == "":
        return "utilisateur vide"
    return None


def lignes_avec_origine(
        fichiers: list[Path],
) -> Iterator[tuple[str, int, str]]:
    for chemin_fichier in fichiers:
        for numero, ligne in enumerate(
                lire_fichier_journal(chemin_fichier), start=1):
            yield chemin_fichier.name, numero, ligne


def journaux_nettoyes_avec_origine(
        fichiers: list[Path],
) -> Iterator[tuple[str, int, EnregistrementJournal]]:
    for nom_fichier, numero, ligne in lignes_avec_origine(fichiers):
        enregistrement = next(construire_chaine_traitement([ligne]), None)
        if enregistrement is not None:
            yield nom_fichier, numero, enregistrement


def texte_contenu(charge_utile: dict[str, Any] | str) -> str:
    if isinstance(charge_utile, dict):
        return ", ".join(
            f"{cle} = {valeur}" for cle, valeur in charge_utile.items())
    return charge_utile


def afficher_journal(
        numero_journal: int,
        nom_fichier: str,
        numero_ligne: int,
        enregistrement: EnregistrementJournal,
) -> None:
    adresse_ip, port, protocole = enregistrement["connection"]
    print(
        f"\n--- Log {numero_journal} "
        f"({nom_fichier}, ligne {numero_ligne}) ---")
    print(f"  Date        : {enregistrement['timestamp']:%d/%m/%Y %H:%M:%S}")
    print(f"  Niveau      : {enregistrement['level']}")
    print(f"  Adresse IP  : {adresse_ip}")
    print(f"  Port        : {port}/{protocole}")
    print(f"  Utilisateur : {enregistrement['user']}")
    print(f"  Contenu     : {texte_contenu(enregistrement['payload'])}")
    print(f"  Type        : {classer_evenement(enregistrement)}")


def detail_lecture(fichiers: list[Path], nombre: int | None) -> None:
    afficher_titre(f"{texte_nombre(nombre)} logs lus et nettoyés")
    journaux = islice(journaux_nettoyes_avec_origine(fichiers), nombre)
    for numero_journal, (nom_fichier, numero_ligne, enregistrement) in (
            enumerate(journaux, start=1)):
        afficher_journal(
            numero_journal, nom_fichier, numero_ligne, enregistrement)

    compteurs_raisons: defaultdict[str, int] = defaultdict(int)
    for ligne in lire_plusieurs_fichiers(fichiers):
        raison = raison_rejet(ligne)
        if raison is not None:
            compteurs_raisons[raison] += 1
    afficher_titre("Lignes supprimées pendant le nettoyage")
    for raison, nombre_lignes in compteurs_raisons.items():
        print(f"  {raison:16} {nombre_lignes:4}")

    afficher_titre(
        f"{texte_nombre(nombre).replace('premiers', 'premières')} "
        "lignes supprimées")
    lignes_supprimees = (
        (nom_fichier, numero, ligne, raison)
        for nom_fichier, numero, ligne in lignes_avec_origine(fichiers)
        if (raison := raison_rejet(ligne)) is not None
    )
    for nom_fichier, numero, ligne, raison in islice(
            lignes_supprimees, nombre):
        print(f"  {nom_fichier}, ligne {numero:>4} | {raison:16} | {ligne!r}")


# choix 2 du menu : pour chaque IP suspecte on montre sa première
# attaque, ça permet de voir les échecs à quelques secondes d'écart
def detail_agregation(
        fichiers: list[Path],
        seuil: int,
        ecart_maximal: int,
) -> None:
    tentatives_par_ip = grouper_tentatives_connexion(
        nouveau_flux_journaux(fichiers))
    afficher_titre("Première attaque de chaque IP suspecte")
    for adresse_ip, tentatives in tentatives_par_ip.items():
        series = trouver_series_echecs(
            tentatives, seuil, timedelta(seconds=ecart_maximal))
        if not series:
            continue
        debut_serie, longueur = series[0]
        print(
            f"\n{adresse_ip} : {len(series)} attaques, "
            f"voici la première ({longueur} échecs d'affilée)"
        )
        # les deux fichiers peuvent se chevaucher dans le temps,
        # donc on trie les échecs par heure avant de prendre la série
        echecs = sorted(
            (
                (nom_fichier, numero_ligne, enregistrement)
                for nom_fichier, numero_ligne, enregistrement
                in journaux_nettoyes_avec_origine(fichiers)
                if enregistrement["connection"][0] == adresse_ip
                and enregistrement["timestamp"] >= debut_serie
                and classer_evenement(enregistrement)
                == "échec de connexion"
            ),
            key=lambda echec: echec[2]["timestamp"],
        )
        for nom_fichier, numero_ligne, enregistrement in echecs[:longueur]:
            _, port, protocole = enregistrement["connection"]
            print(
                f"  {enregistrement['timestamp']:%d/%m %H:%M:%S}  "
                f"{enregistrement['user']:6} port {port}/{protocole}  "
                f"login échoué  ({nom_fichier}, ligne {numero_ligne})"
            )


# choix 3 du menu : 2 exemples d'alerte par règle, pour voir
# à quoi ressemble une alerte (nom de la règle, message)
def detail_regles(
        fichiers: list[Path],
        seuil: int,
        ecart_maximal: int,
) -> None:
    adresses_suspectes = detecter_force_brute(
        nouveau_flux_journaux(fichiers),
        seuil=seuil,
        ecart_max_secondes=ecart_maximal,
    )
    alertes = apply_security_rules(
        regle_adresse_bannie,
        regle_niveau_critique,
        regle_port_non_autorise,
        regle_echec_compte_privilegie,
        enregistrements=nouveau_flux_journaux(fichiers),
        liste_noire=LISTE_NOIRE | set(adresses_suspectes),
        ports_autorises=frozenset({53, 80, 443}),
        utilisateurs_surveilles=("admin", "root"),
    )
    exemples: defaultdict[str, list[str]] = defaultdict(list)
    for nom_regle, message in alertes:
        # on évite de montrer deux fois le même message
        if len(exemples[nom_regle]) < 2 and (
                message not in exemples[nom_regle]):
            exemples[nom_regle].append(message)
        # dès qu'on a 2 exemples pour chaque règle on arrête le moteur
        if len(exemples) == len(NOMS_REGLES) and all(
                len(messages) == 2 for messages in exemples.values()):
            break
    afficher_titre("Exemples d'alertes (2 par règle)")
    for nom_regle, messages in exemples.items():
        print(f"\n{NOMS_REGLES.get(nom_regle, nom_regle)}")
        for message in messages:
            print(f"  {message}")


def etape_lecture(fichiers: list[Path]) -> None:
    afficher_titre("Lecture et nettoyage")
    total_lignes = sum(1 for _ in lire_plusieurs_fichiers(fichiers))
    lignes_valides = sum(1 for _ in nouveau_flux_journaux(fichiers))
    noms_fichiers = ", ".join(
        chemin_fichier.name for chemin_fichier in fichiers)
    print(f"Fichiers : {noms_fichiers}")
    print(
        f"Lignes : {lignes_valides} valides sur {total_lignes}, "
        f"{total_lignes - lignes_valides} écartées"
    )


def etape_agregation(
        fichiers: list[Path],
        seuil: int,
        ecart_maximal: int,
) -> None:
    afficher_titre("Agrégation et détection")
    adresses_actives = adresses_ip_actives(nouveau_flux_journaux(fichiers))
    adresses_avec_erreurs = adresses_ip_avec_erreurs(
        nouveau_flux_journaux(fichiers))
    print(
        f"IP actives : {len(adresses_actives)} | IP avec erreurs : "
        f"{len(adresses_avec_erreurs)}"
    )
    print(f"Liste noire : {', '.join(sorted(LISTE_NOIRE))}")
    for nom_operation, resultat in comparer_liste_noire(
            adresses_actives, LISTE_NOIRE).items():
        phrase = PHRASES_ENSEMBLES.get(nom_operation, nom_operation)
        ligne = f"  {phrase:45} {len(resultat):>3} IP"
        # quand il y a peu d'IP on les écrit, sinon c'est illisible
        if len(resultat) <= 5:
            ligne += f" : {', '.join(sorted(resultat))}"
        print(ligne)

    print("\nJournaux par niveau")
    for niveau, nombre in sorted(
            compter_par_champ(
                nouveau_flux_journaux(fichiers), "level").items()):
        print(f"  {niveau:10} {nombre:5}")

    adresses_suspectes = detecter_force_brute(
        nouveau_flux_journaux(fichiers),
        seuil=seuil,
        ecart_max_secondes=ecart_maximal,
    )
    print(
        f"\nTentatives rapprochées "
        f"(seuil : {seuil}, écart maximal : {ecart_maximal} s)"
    )
    if not adresses_suspectes:
        print("  Aucune attaque détectée.")
    for adresse_ip, (nombre_attaques, pire_serie) in (
            adresses_suspectes.items()):
        print(
            f"  {adresse_ip:15} {nombre_attaques:>2} attaques, "
            f"série maximale : {pire_serie}"
        )
    nouvelles_adresses_bannies = set(adresses_suspectes) - LISTE_NOIRE
    print(
        "  Nouvelles adresses à bannir : "
        f"{sorted(nouvelles_adresses_bannies) or 'aucune'}"
    )


# module 4 : règles de sécurité (rules.py)
def etape_regles(
        fichiers: list[Path],
        seuil: int,
        ecart_maximal: int,
) -> None:
    afficher_titre("Règles de sécurité")
    # on récupère les attaquants trouvés au module 3
    adresses_suspectes = detecter_force_brute(
        nouveau_flux_journaux(fichiers),
        seuil=seuil,
        ecart_max_secondes=ecart_maximal,
    )
    compteurs_alertes = compter_alertes_securite(
        # les 4 règles vont dans *args, on passe les fonctions
        # sans les appeler
        regle_adresse_bannie,
        regle_niveau_critique,
        regle_port_non_autorise,
        regle_echec_compte_privilegie,
        enregistrements=nouveau_flux_journaux(fichiers),
        # la config va dans **kwargs, on ajoute les attaquants
        # à la liste noire (d'où les 170 ip bannies)
        liste_noire=LISTE_NOIRE | set(adresses_suspectes),
        ports_autorises=frozenset({53, 80, 443}),
        utilisateurs_surveilles=("admin", "root"),
    )
    for nom_regle, nombre in compteurs_alertes.items():
        nom_affiche = NOMS_REGLES.get(nom_regle, nom_regle)
        print(f"  {nom_affiche:28} {nombre:4} alerte(s)")


# module 4 : audit avec globals() et locals() (audit.py)
# on appelle locals() ici pour avoir les variables de l'analyse
# dans le rapport
def etape_audit(
        fichiers: list[Path],
        seuil: int,
        ecart_maximal: int,
) -> None:
    adresses_actives = adresses_ip_actives(nouveau_flux_journaux(fichiers))
    compteurs_niveaux = compter_par_champ(
        nouveau_flux_journaux(fichiers), "level")
    adresses_suspectes = detecter_force_brute(
        nouveau_flux_journaux(fichiers),
        seuil=seuil,
        ecart_max_secondes=ecart_maximal,
    )
    # à l'écran on affiche juste un résumé, le détail est dans le fichier
    afficher_titre("Audit")
    print(resumer_audit(globals(), locals()))
    # globals() c'est les variables de main.py,
    # locals() celles de cette fonction
    chemin_rapport = exporter_rapport_audit(
        globals(),
        locals(),
        DOSSIER_RAPPORTS / "audit.txt",
    )
    print(f"Rapport complet : {chemin_rapport}")


def executer_analyse(
        fichiers: list[Path],
        seuil: int,
        ecart_maximal: int,
) -> None:
    etape_lecture(fichiers)
    etape_agregation(fichiers, seuil, ecart_maximal)
    etape_regles(fichiers, seuil, ecart_maximal)
    etape_audit(fichiers, seuil, ecart_maximal)


def afficher_menu() -> None:
    print("\n========== MENU ==========")
    print("1. Lecture et nettoyage (modules 1 et 2)")
    print("2. Agrégation et détection (module 3)")
    print("3. Règles de sécurité (module 4)")
    print("4. Audit globals / locals (module 4)")
    print("5. Tout exécuter")
    print("6. Afficher les premières lignes des journaux")
    print("0. Quitter")


# le menu : while True + match-case, on sort avec break (choix 0)
def lancer_menu(
        fichiers: list[Path],
        seuil: int,
        ecart_maximal: int,
) -> None:
    while True:
        afficher_menu()
        choix = input("Votre choix : ").strip()
        match choix:
            case "1":
                etape_lecture(fichiers)
                detail_lecture(fichiers, demander_nombre_lignes())
            case "2":
                etape_agregation(fichiers, seuil, ecart_maximal)
                detail_agregation(fichiers, seuil, ecart_maximal)
            case "3":
                etape_regles(fichiers, seuil, ecart_maximal)
                detail_regles(fichiers, seuil, ecart_maximal)
            case "4":
                etape_audit(fichiers, seuil, ecart_maximal)
            case "5":
                executer_analyse(fichiers, seuil, ecart_maximal)
            case "6":
                afficher_journaux(fichiers, demander_nombre_lignes())
            case "0":
                print("Au revoir !")
                break
            # n'importe quel autre choix
            case _:
                print("Choix invalide : entrez un nombre entre 0 et 6.")


# point d'entrée : on vérifie tout avant de lancer l'analyse
def principal() -> int:
    arguments = lire_arguments()

    if arguments.generer:
        print("Création des fichiers de test :")
        generer_donnees_test()

    fichiers: list[Path] = arguments.fichiers or sorted(
        DOSSIER_DONNEES.glob("*.log"))
    if not fichiers:
        print(
            "Aucun fichier de journaux trouvé. "
            "Lancez : python main.py --generer"
        )
        return 1

    fichiers_absents = [
        chemin for chemin in fichiers if not chemin.is_file()
    ]
    if fichiers_absents:
        print(
            "Fichier(s) introuvable(s) : "
            f"{', '.join(map(str, fichiers_absents))}"
        )
        return 1

    if arguments.seuil < 1 or arguments.ecart_maximal < 0:
        print("Le seuil doit être >= 1 et l'écart maximal >= 0.")
        return 1

    # si ça plante pendant l'analyse on affiche un message
    # au lieu d'une erreur python
    try:
        if arguments.menu:
            lancer_menu(fichiers, arguments.seuil, arguments.ecart_maximal)
        else:
            executer_analyse(
                fichiers, arguments.seuil, arguments.ecart_maximal)
    except (KeyboardInterrupt, EOFError):
        print("\nAnalyse interrompue par l'utilisateur.")
        return 1
    except OSError as erreur:
        print(f"Erreur de lecture ou d'écriture : {erreur}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(principal())
