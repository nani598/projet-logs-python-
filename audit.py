import sys
from datetime import datetime
from pathlib import Path
from typing import Any

EntreeAudit = tuple[str, str, int, str]


def auditer_contexte(
        contexte: dict[str, Any],
        inclure_privees: bool = False,
) -> list[EntreeAudit]:
    entrees: list[EntreeAudit] = []
    for nom, valeur in sorted(contexte.items()):
        if nom.startswith("_") and not inclure_privees:
            continue
        apercu = repr(valeur)
        if len(apercu) > 50:
            apercu = apercu[:47] + "..."
        entrees.append((
            nom,
            type(valeur).__name__,
            sys.getsizeof(valeur),
            apercu,
        ))
    return entrees


def formater_section(titre: str, entrees: list[EntreeAudit]) -> str:
    lignes = [
        f"{titre} ({len(entrees)} variables)",
        f"{'Nom':28} {'Type':22} {'Taille (octets)':>15}  Aperçu",
    ]
    for nom, nom_type, taille_octets, apercu in entrees:
        lignes.append(
            f"{nom:28} {nom_type:22} {taille_octets:>15}  {apercu}"
        )
    return "\n".join(lignes)


def exporter_rapport_audit(
        contexte_global: dict[str, Any],
        contexte_local: dict[str, Any],
        chemin_sortie: str | Path = Path("reports") / "audit.txt",
) -> Path:
    rapport = "\n\n".join([
        f"Rapport d'audit\nGénéré le "
        f"{datetime.now():%d/%m/%Y à %H:%M:%S}",
        formater_section(
            "Variables globales (globals)",
            auditer_contexte(contexte_global),
        ),
        formater_section(
            "Variables locales (locals)",
            auditer_contexte(contexte_local),
        ),
    ])
    chemin_sortie = Path(chemin_sortie)
    try:
        chemin_sortie.parent.mkdir(parents=True, exist_ok=True)
        chemin_sortie.write_text(rapport + "\n", encoding="utf-8")
    except OSError as erreur:
        print(f"[ERREUR] Impossible d'écrire le rapport d'audit : {erreur}")
        raise
    return chemin_sortie


def _demonstration_audit() -> None:
    from logengine.ingestion import lire_fichier_journal

    chemin_journal = Path("data") / "server_1.log"
    generateur_lignes = lire_fichier_journal(chemin_journal)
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
