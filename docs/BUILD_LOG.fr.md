# Journal de construction

---

## 21 août 2026 — Jour 1

### Pourquoi ce dépôt

L'omnibus numérique a reporté le régime haut risque de l'AI Act à décembre 2027,
et beaucoup d'organisations y ont lu un répit. Le CRA, lui, n'a pas bougé. Les
obligations de signalement s'appliquent au **11 septembre 2026** — dans trois
semaines — et l'application pleine suit au 11 décembre 2027.

Vingt-quatre heures entre la prise de connaissance et l'alerte précoce n'est pas
un problème de sécurité. C'est un problème d'inventaire, puis de tri, puis
d'horloge — dans cet ordre. Le dépôt est organisé autour de ce constat, non
autour du plan du règlement.

### Ordre de construction

Les fondations d'abord (`canonical`, `clock`, `errors`), puis la chaîne vers
l'extérieur : `fleet` → `sbom` → `vex` → `vuln` → `reporting` → `updates` →
`techdoc`, puis la démonstration qui exécute l'ensemble, puis le CLI.

`reporting/article14.py` a été écrit en avant-dernier mais conçu en premier.
Tous les modules antérieurs existent pour l'alimenter : le parc dit quels
équipements, le SBOM quels composants, VEX quels constats survivent au tri, le
scan lequel d'entre eux porte une échéance légale. Le construire en dernier
aurait produit un module de signalement façonné par ce que les autres modules
émettaient — soit exactement la mauvaise direction de dépendance.

### Trois défauts trouvés par les tests

À consigner précisément, car aucun n'était visible à la lecture.

**L'identité d'un composant incluait sa version.** `Component.key` renvoyait le
PURL tel quel, or un PURL porte `@version`. Chaque montée de version se lisait
donc comme un composant retiré et un autre ajouté — ce qui rend inutilisable le
diff de SBOM, précisément l'artefact que l'on ouvre à la deuxième heure d'un
incident. Détecté par `test_diff_reports_the_version_change`, qui attendait
`openssl 3.0.11 → 3.0.15` et obtenait un ajout plus un retrait. Corrigé en
extrayant `purl.py`, dont tout le contenu est une fonction et un paragraphe
expliquant pourquoi elle compte.

**`2.0` n'était pas égal à `2.0.0`.** La comparaison de segments traitait la
version la plus courte comme inférieure dès qu'elle manquait de segments : `2.0`
se classait donc sous `2.0.0`, ce qui placerait un composant *sous* la borne
`introduced` d'une plage et l'exclurait silencieusement d'une correspondance.
Corrigé en poursuivant au-delà des zéros numériques terminaux, tout en ordonnant
les marqueurs de pré-version sous leur version de sortie.

**Un jour bissextile faisait planter le contrôle de période de support.**
`datetime(2024, 2, 29).replace(year=2029)` lève `ValueError` : un produit mis sur
le marché le 29 février faisait donc planter la validation au lieu d'échouer.
Corrigé par `add_years`, qui rabat au 28 février — direction conservatrice,
puisque l'obligation s'achève alors un jour plus tôt et non plus tard.

Aucun des trois n'aurait été trouvé en relisant le code. Tous trois l'ont été par
des tests qui affirment sur des résultats et non sur des appels.

### La décision sur laquelle j'ai hésité

Refuser ou non un dépôt tardif au titre de l'article 14.

Pour le refus : un outil qui accepte un dépôt tardif le normalise. Contre — et
c'est ce qui l'a emporté : l'obligation ne s'éteint pas parce que le délai est
dépassé, et un outil qui bloque le dépôt renvoie le travail vers la messagerie,
où plus rien n'est enregistré. Donc : accepter, estampiller `late` avec le
dépassement en minutes, le compter comme manquement dans `status()`, et le faire
remonter au tableau de bord. Le registre contiendra des lignes inconfortables :
c'est le livrable, pas un défaut. → ADR 0006.

La décision connexe — geler l'horodatage de prise de connaissance dès le premier
dépôt — a pris plus longtemps. L'antidatage est le geste le plus tentant lors
d'une divulgation tardive, et il est indétectable dans la plupart des outils
parce que le champ n'est qu'une colonne. Le geler après le premier dépôt est la
règle la plus étroite qui rende le geste visible : les échéances imprimées dans
les documents déjà transmis ont été calculées à partir de cet horodatage.
→ ADR 0005.

### Ce que la démonstration démontre réellement

Six correspondances brutes deviennent trois constats actionnables, dont un porte
une échéance légale. Ce ratio est le produit. Tout ce qui est en amont — le score
de couverture, la liste fermée de justifications, l'audit de péremption — existe
pour rendre cette réduction défendable plutôt que commode.

Le refus de retour arrière est l'autre pièce à montrer à un non-spécialiste : un
équipement décline une version antérieure **valablement signée**, et la raison
tient en une phrase. La seule vérification de signature l'aurait installée.

### Deux lacunes laissées ouvertes

- **Pas de racine de confiance matérielle.** Les clés de publication sont en
  clair dans un fichier JSON. → ADR 0004.
- **Le flux d'avis est un fichier local.** Délibérément : un scanner qui exige la
  connectivité échoue au moment précis où la question se pose. Mais rien ici
  n'indique la fraîcheur du fichier, et un déploiement réel exige une tâche de
  récupération et une alarme sur son horodatage. → ADR 0003.

### État en fin de journée

- 110 tests, tous verts, 0,3 s
- `crab demo` produit treize artefacts, deux charges utiles de micrologiciel et une exécution déterministe
- `crab scan` et `crab sbom coverage` sortent en code non nul sur constat : les
  deux relèvent de la CI, non d'une revue annuelle
- Aucun flux d'avis réel ingéré ; tous les CVE de la démonstration sont fictifs

### Suite

1. Écrire l'analyseur NVD/OSV qui produit ce format de flux, et planifier la
   récupération avec une alarme de péremption.
2. Générer un SBOM réel depuis une image Debian d'UNO Q — `dpkg-query` plus
   `pip freeze` — et voir ce que dit le score de couverture d'une carte réelle
   plutôt que d'une liste de composants écrite à la main. Pronostic : nettement
   sous 88 %.
3. Sortie CSAF 2.0 côté avis. Les charges utiles de l'article 14 sont déjà
   structurées pour cela.
