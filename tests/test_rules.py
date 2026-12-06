import unittest
from datetime import datetime, timedelta

from logengine.module3.analysis import detecter_force_brute
from logengine.module1.ingestion import EnregistrementJournal
from logengine.module4.rules import (
    apply_security_rules,
    compter_alertes_securite,
    regle_adresse_bannie,
    regle_niveau_critique,
)


class TestsComptageAlertes(unittest.TestCase):
    def test_compte_les_alertes_produites_en_flux(self) -> None:
        enregistrement = {
            "connection": ("10.0.0.66", 22, "TCP"),
            "level": "CRITICAL",
            "summary": "événement de test critique",
        }
        regles = (regle_adresse_bannie, regle_niveau_critique)

        compteurs = compter_alertes_securite(
            *regles, enregistrements=[enregistrement])
        alertes = list(apply_security_rules(
            *regles, enregistrements=[enregistrement]))

        self.assertEqual(dict(compteurs), {
            "regle_adresse_bannie": 1,
            "regle_niveau_critique": 1,
        })
        compteurs_alertes = {}
        for nom_regle, _ in alertes:
            compteurs_alertes[nom_regle] = (
                compteurs_alertes.get(nom_regle, 0) + 1)
        self.assertEqual(compteurs_alertes, dict(compteurs))

    def test_alertes_regles_produites_a_la_demande(self) -> None:
        appels = []

        def regle(enregistrement: EnregistrementJournal,
                  **options: object) -> str:
            appels.append(enregistrement)
            return "alerte"

        flux = apply_security_rules(
            regle, enregistrements=[{"id": 1}])
        self.assertEqual(appels, [])
        self.assertEqual(next(flux), ("regle", "alerte"))
        self.assertEqual(len(appels), 1)


class TestsDetectionForceBrute(unittest.TestCase):
    def test_detection_sur_disque_resume_les_series(self) -> None:
        instant_depart = datetime(2026, 11, 26, 8, 0, 0)

        def tentative(
                adresse_ip: str,
                seconde: int,
                statut: str,
        ) -> EnregistrementJournal:
            return {
                "timestamp": instant_depart + timedelta(seconds=seconde),
                "connection": (adresse_ip, 22, "TCP"),
                "payload": {"action": "login", "status": statut},
            }

        enregistrements = [
            tentative("192.0.2.2", 2, "failed"),
            tentative("192.0.2.2", 3, "success"),
            tentative("192.0.2.1", 21, "failed"),
            tentative("192.0.2.1", 0, "failed"),
            tentative("192.0.2.2", 0, "failed"),
            tentative("192.0.2.1", 20, "failed"),
            tentative("192.0.2.2", 1, "failed"),
            tentative("192.0.2.1", 2, "failed"),
        ]
        seuil = 2
        ecart_max_secondes = 10

        self.assertEqual(
            detecter_force_brute(
                enregistrements,
                seuil=seuil,
                ecart_max_secondes=ecart_max_secondes,
            ),
            {"192.0.2.1": (2, 2), "192.0.2.2": (1, 3)},
        )

    def test_refuse_un_ecart_temporel_negatif(self) -> None:
        with self.assertRaises(ValueError):
            detecter_force_brute([], ecart_max_secondes=-1)


if __name__ == "__main__":
    unittest.main()
