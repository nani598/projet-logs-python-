import tempfile
import unittest
from pathlib import Path

from logengine.module1.generator import generer_fichier_journaux


class TestsGenerationJournaux(unittest.TestCase):
    def test_ecrit_exactement_le_nombre_de_lignes_demande(self) -> None:
        with tempfile.TemporaryDirectory() as dossier:
            chemin = Path(dossier) / "genere.log"
            nombre_ecrit = generer_fichier_journaux(
                chemin,
                nombre_lignes=1,
                graine=29,
            )

            self.assertEqual(nombre_ecrit, 1)
            self.assertEqual(
                len(chemin.read_text(encoding="utf-8").splitlines()), 1)

    def test_zero_ligne_cree_un_fichier_vide(self) -> None:
        with tempfile.TemporaryDirectory() as dossier:
            chemin = Path(dossier) / "vide.log"
            nombre_ecrit = generer_fichier_journaux(
                chemin, nombre_lignes=0)

            self.assertEqual(nombre_ecrit, 0)
            self.assertEqual(chemin.read_text(encoding="utf-8"), "")


if __name__ == "__main__":
    unittest.main()
