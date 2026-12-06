import argparse
import sys
from itertools import islice
from collections.abc import Iterator
from pathlib import Path

from logengine.module3.analysis import (
    LISTE_NOIRE,
    adresses_ip_actives,
    adresses_ip_avec_erreurs,
    comparer_liste_noire,
    compter_par_champ,
    detecter_force_brute,
)
from logengine.module4.audit import exporter_rapport_audit
from logengine.module1.generator import generer_fichier_journaux
from logengine.module1.ingestion import EnregistrementJournal, lire_plusieurs_fichiers
from logengine.module2.pipeline import construire_chaine_traitement
from logengine.module4.rules import (
    compter_alertes_securite,
    regle_adresse_bannie,
    regle_echec_compte_privilegie,
    regle_niveau_critique,
    regle_port_non_autorise,
)

DOSSIER_DONNEES = Path("data")
DOSSIER_RAPPORTS = Path("reports")

NOMS_REGLES = {
    "regle_adresse_bannie": "Adresse bannie",
    "regle_niveau_critique": "Niveau critique",
    "regle_port_non_autorise": "Port non autorisé",
    "regle_echec_compte_privilegie": "Échec de compte privilégié",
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


def nouveau_flux_journaux(
        fichiers: list[Path],
) -> Iterator[EnregistrementJournal]:
    return construire_chaine_traitement(lire_plusieurs_fichiers(fichiers))


def afficher_journaux(fichiers: list[Path], nombre: int = 10) -> None:
    afficher_titre(f"Les {nombre} premières lignes des journaux")
    lignes = lire_plusieurs_fichiers(fichiers)
    for numero, ligne in enumerate(islice(lignes, nombre), start=1):
        print(f"{numero:>3} | {ligne}")


def demander_nombre_lignes() -> int:
    reponse = input("Combien de lignes afficher ? (10 par défaut) : ")
    reponse = reponse.strip()
    if reponse.isdigit() and int(reponse) > 0:
        return int(reponse)
    return 10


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
    for nom_operation, resultat in comparer_liste_noire(
            adresses_actives, LISTE_NOIRE).items():
        print(f"  {nom_operation:35} -> {len(resultat)} IP")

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


def etape_regles(
        fichiers: list[Path],
        seuil: int,
        ecart_maximal: int,
) -> None:
    afficher_titre("Règles de sécurité")
    adresses_suspectes = detecter_force_brute(
        nouveau_flux_journaux(fichiers),
        seuil=seuil,
        ecart_max_secondes=ecart_maximal,
    )
    compteurs_alertes = compter_alertes_securite(
        regle_adresse_bannie,
        regle_niveau_critique,
        regle_port_non_autorise,
        regle_echec_compte_privilegie,
        enregistrements=nouveau_flux_journaux(fichiers),
        liste_noire=LISTE_NOIRE | set(adresses_suspectes),
        ports_autorises=frozenset({53, 80, 443}),
        utilisateurs_surveilles=("admin", "root"),
    )
    for nom_regle, nombre in compteurs_alertes.items():
        nom_affiche = NOMS_REGLES.get(nom_regle, nom_regle)
        print(f"  {nom_affiche:28} {nombre:4} alerte(s)")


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
    chemin_rapport = exporter_rapport_audit(
        globals(),
        locals(),
        DOSSIER_RAPPORTS / "audit.txt",
    )
    afficher_titre("Audit")
    print(
        f"{len(adresses_actives)} IP, {len(compteurs_niveaux)} niveaux et "
        f"{len(adresses_suspectes)} IP suspectes enregistrés dans l'audit"
    )
    print(f"Rapport enregistré : {chemin_rapport}")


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
    print("\n        MENU          ")
    print("1. Lecture et nettoyage (modules 1 et 2)")
    print("2. Agrégation et détection (module 3)")
    print("3. Règles de sécurité (module 4)")
    print("4. Audit globals / locals (module 4)")
    print("5. Tout exécuter")
    print("6. Afficher les premières lignes des journaux")
    print("0. Quitter")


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
            case "2":
                etape_agregation(fichiers, seuil, ecart_maximal)
            case "3":
                etape_regles(fichiers, seuil, ecart_maximal)
            case "4":
                etape_audit(fichiers, seuil, ecart_maximal)
            case "5":
                executer_analyse(fichiers, seuil, ecart_maximal)
            case "6":
                afficher_journaux(fichiers, demander_nombre_lignes())
            case "0":
                print("Au revoir !")
                break
            case _:
                print("Choix invalide : entrez un nombre entre 0 et 6.")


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