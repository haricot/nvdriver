# GP104 Max-Q sur ASUS GX501VIK

## Portée

Le mode Laboratory cible uniquement `0000:01:00.0`, `10de:1be0`, sous-système
`1043:1bf0`. La reprise peut **éteindre la console locale jusqu’au prochain
démarrage**, y compris en cas d’échec ultérieur du probe. La sonde ne
rétablit pas la console du firmware. Il ne faut ni réinitialiser la
carte ni la rattacher au pilote propriétaire pendant cette session.

## État du pilote au 17 décembre 2026

**Aucun essai à relancer.** Le dernier relevé sur le portable, Cycle,
est terminé. Le retrait de la console Linux laisse la dalle en balayage.
Les relevés antérieurs permettent maintenant de protéger trois plages
de VRAM. Ils ne donnent pas la liste complète des zones libres.

**Retour de l’image.** Le pilote sait demander le réveil du récepteur
DisplayPort intégré à la dalle et contrôler sa synchronisation avant
et après la réparation des pixels. Le code nécessite que la carte
émette toujours le signal vidéo initial et que la dalle puisse répondre
sur le canal auxiliaire. Les essais ont utilisé des registres simulés.
**Le démarrage du pilote n’active pas encore ce code.**

Il reste à relier la gestion de l’écran au propriétaire de la carte sur
le portable. Il doit notamment garantir l’accès exclusif au canal auxiliaire
et à la mémoire, puis rétablir le mode vidéo si la carte a cessé d’émettre.
La console Linux interactive exige également de rétablir son pilote.

**La première ouverture GP104 s’arrête encore à `-95`** dans
[adapter_start.rs](../src/nvidia/kernel/adapter_start.rs#L2487-L2554).
Le pilote refuse de réserver une zone physique sans en avoir l’usage
exclusif. L’écran, le PMU et CUDA ne fonctionnent pas encore avec ce
pilote sur la Max-Q. Le pilote Rust utilise des microprogrammes signés
par NVIDIA.

![Du premier affichage à CUDA, étapes observées et limites des essais](GP104_PARCOURS.svg)

[Ouvrir le schéma avec ses liens vers le code](GP104_PARCOURS.svg)

### Quelles plages faut-il protéger sur ce portable ?

Les bornes de fin sont exclues. Une fenêtre PCI donne une adresse au
processeur. Son décalage dans la fenêtre ne situe pas les pixels en VRAM.

| Espace | Début | Fin exclue | Preuve et portée |
| --- | ---: | ---: | --- |
| PCI, BOOTFB dans BAR3 | `0xc1000000` | `0xc17e9000` | [Portable, EVO] 1 080 lignes de 7 680 octets, soit 8 294 400 octets. |
| VRAM, écran VGA | `0` | `0x007f0000` | [Portable + E] Base VGA locale relue quatre fois. Étendue protégée selon la taille arrondie et l’effacement VESA émulé. L’alias physique de BOOTFB reste à confirmer. |
| VRAM, zone de travail VGA | `0x020e0000` | `0x02100000` | [Portable + E] Base locale relue quatre fois. Le pilote 580 émulé y lit 128 Kio. |
| VRAM, destination possible | `0x1fffe0000` | `0x200000000` | [E] Les 128 derniers Kio des 8 Gio. Le déplacement dépend de l’état logiciel. Aucune copie observée sur la carte. |

**[D/E, 580.178.04]** Le [banc de déplacement VGA](../tools/gp104/emulate_workspace.py)
vérifie l’identité de l’archive EVO et les quatre paires de registres
`0x619f00` et `0x619f04`. Dans le cas où le déplacement est permis,
`_nv044084rm` appelle `_nv060399rm` avant la comptabilisation finale.
Le banc compare les 32 768 mots lus et recopiés dans la mémoire simulée.
Il vérifie le changement de base de `0x00020e09` à `0x01fffe09` et quatre
cas sans déplacement. Le pilote Rust exige que l’inventaire couvre les
trois plages de VRAM avant le placement de la table. Il ne déplace rien.
Les protections WPR et VPR, les autres occupants, la fin des transferts
et l’arrêt des moteurs exigent leurs propres preuves dans la même session.

### Pourquoi le retour du BIOS peut laisser l’écran noir

**[E, BIOS privé et 580.178.04]** Le [banc VESA](../tools/gp104/emulate_vesa.py)
exécute les instructions INT 10h du BIOS archivé sur un processeur x86
émulé. Il utilise un second processeur pour les fonctions 580
`_nv022255rm` et `_nv000839rm`. Seuls les registres de l’appel VBE
passent entre les deux. Les services système, la zone de données du BIOS,
les registres matériels et la dalle restent simulés. Le BIOS et les
binaires NVIDIA ne sont pas distribués avec le banc.

1. Le mode `0x014d` reproduit la géométrie, le pas et l’adresse observés.
   Le type vidéo Linux `0x23` ne donne pas le numéro de mode actif.
   Avec ce mode simulé, le pilote 580 le relit et le redemande tel quel.
   Le BIOS efface 127 banques de 64 Kio. Le cas de comparaison `0x814d`
   n’en efface aucune. Le pilote 580 masque les deux bits hauts à la
   sauvegarde.
2. La demande VGA par le registre indexé `E8` attend le bit 1 de
   `0x6194e8`. Une valeur figée à `0x800` ou `0x801` provoque 12 750
   échecs de lecture avant le premier délai expiré. Le banc fournit
   séparément la transition vers `0x803`. Il vérifie aussi les blocages
   sur `0x61c804` et `0x61c834`. Un délai simulé ne mesure pas celui
   du portable.
3. Le BIOS demande le réveil de la dalle par le canal auxiliaire
   DisplayPort. Les [définitions DPCD de Linux](https://github.com/torvalds/linux/blob/master/include/drm/display/drm_dp.h)
   identifient la commande d’alimentation à `0x600`, l’état des lignes
   à `0x202–203` et leur alignement à `0x204`. Avec la réponse normale
   ou retardée du banc, le BIOS effectue 27 transactions. Quand les
   lignes restent désynchronisées, il en effectue 116. **Dans les deux
   cas**, il programme `0x901` à `0x61cf00`, rend `AX=004f` et le pilote
   580 transmet le même indicateur de succès à POST. Ces valeurs ne
   suffisent donc pas à établir que la dalle affiche une image.

**[Rust, carte simulée]** La [copie de l’image](../src/nvidia/kernel/gp104_residency/scanout.rs)
requiert une autorisation indépendante sur la surface et deux tampons
privés préalloués. Avant d’armer les interruptions, elle vérifie la
géométrie de démarrage et compare les 2 073 600 pixels par BAR3 et par
la fenêtre VRAM PRAMIN. Une image uniforme ou incohérente est refusée.
Une égalité de contenu ne prouve pas que deux adresses désignent la
même mémoire.

Après la vérification de la sortie par la plateforme et la fermeture
synchrone du gestionnaire d’interruptions, le pilote revérifie le mode,
la route et le balayage. Il répare une seule fois les pixels modifiés en
contexte de processus et relit les deux vues complètes. Il ne touche pas
aux 28 672 octets d’arrondi. Les [tests de retour](../src/nvidia/tests/gp104/video.rs)
couvrent notamment le premier et le dernier pixel, la perte du propriétaire,
l’attente VGA, une écriture incomplète et la mémoire modifiée en cours de
copie. Tant que la carte pointe sur la nouvelle table, sa réservation reste
active, même après une copie réussie. Le pilote ne force pas l’ancienne
valeur `1` dans `0x610010`.

### Comment le pilote vérifie la dalle intégrée

**[Rust, carte simulée]** Le [réveil du récepteur eDP](../src/nvidia/kernel/gp104_residency/edp.rs)
passe par [la sauvegarde et la restitution de l’image](../src/nvidia/kernel/gp104_residency/scanout.rs),
appelées par [le gestionnaire de retour](../src/nvidia/kernel/gp104_residency/interrupt.rs).
Il s’applique à la dalle interne du GX501VIK quand la sortie SOR1_B
envoie encore le signal de la tête 0. Il ne peut pas rétablir une
alimentation coupée, redémarrer l’émetteur, renégocier un lien perdu
ni garantir le rétroéclairage.

Un échec de synchronisation avant la copie interdit toute réparation.
Si le signal se perd **après** la copie, les pixels ont pu changer mais
le pilote refuse de déclarer l’écran rétabli. Dans les deux cas, la
table vidéo reste réservée. Les lectures du récepteur et la copie se
font hors du gestionnaire d’interruption.

| Moment | Ce que le pilote vérifie |
| --- | --- |
| Sauvegarde | ROM de la même capture, sortie interne, caractéristiques du récepteur, débit, nombre de lignes, état de marche et synchronisation initiale. |
| Après POST et fermeture synchrone des interruptions | Même propriétaire PCI, table toujours réservée, même route, mode VGA rendu, balayage et correspondance des deux vues des pixels. |
| Avant la copie | Réveil conditionnel, confirmation de l’état D0 et de la configuration, puis deux lectures de la synchronisation. |
| Après la copie | Relecture des pixels par les deux vues, nouvel examen du récepteur, du mode, de la route et du balayage. |

**[D/E, BIOS]** La première ligne de la table des sorties désigne la
dalle interne. L’entrée 7 de la table à `0x5586` donne l’indice AUX 1,
selon les instructions aux décalages `0x41f6` et `0xbdde`. Le registre
de contrôle est `0xd9a4`. Le code vérifie le profil de ROM,
la somme et les entrées attendues avant de s’en servir. Il n’exécute
aucun code de la ROM dans le noyau. Les numéros du lien D, de SOR1 et
du contrôleur AUX proviennent de mécanismes distincts.

Les [deux demandes de réveil du BIOS](../tools/gp104/emulate_edp.py)
portent sur un octet à `0x600`. Lorsque le récepteur indique D3 ou
D3 avec canal auxiliaire actif, le pilote applique le masque du BIOS,
demande D0, attend une milliseconde, relit la valeur et émet la seconde
demande. Il attend encore une milliseconde avant le contrôle. Si le
récepteur est déjà en D0, il ne reçoit aucune commande d’alimentation.
Même une lecture DPCD nécessite des écritures dans le contrôleur AUX.

La [définition des registres DisplayPort dans Linux](https://github.com/torvalds/linux/blob/master/include/drm/display/drm_dp.h)
distingue la récupération de l’horloge, l’égalisation et le verrouillage
des symboles. Le pilote exige les trois pour chaque ligne active, ainsi
que l’alignement entre lignes. Chaque échantillon regroupe les trois
octets à `0x202–0x204` dans une seule réponse. La lecture courte, le
refus du récepteur, le changement de débit, l’horloge bloquée ou la
perte de synchronisation interrompent la tentative. Si une transaction
reste en cours, le pilote ne retire pas la requête. Le propriétaire
doit isoler le canal. Le pilote ne réinitialise pas le contrôleur.

**[E, comparaison]** Quatre cas comparent 352 opérations du BIOS avec
le pilote Rust. L’ordre, les adresses et tous les octets transmis
concordent. Sur huit écritures, deux mots hors de l’octet transmis
contiennent des résidus de la pile du BIOS. Rust les met à zéro.
Les contrôles supplémentaires avant la prise du canal et après sa
restitution sont vérifiés séparément. Dans la simulation avec perte
de signal, le BIOS essaie successivement les débits codés `14h`, `0ah`
et `06h`. Les trois octets d’état finissent à zéro au lieu de
`77 77 01` dans le cas synchronisé à quatre lignes. Les deux chemins
renvoient un succès VBE.

Le [banc du pilote 580](../tools/gp104/emulate_edp_rm.py) vérifie les
cinq méthodes choisies pour le GP104, les 16 valeurs du champ
d’activité et 18 transactions. Le chemin du gestionnaire de ressources
NVIDIA suspend les interrogations automatiques de la dalle. Le code
Rust exige que leur propriétaire les ait déjà suspendues. Une écriture
refusée peut rendre un statut de fonction nul avec un code de réponse
non nul. Une lecture courte peut également rendre zéro. Le contrôle
porte donc sur la réponse et sa longueur. Le chemin de retour du BIOS
et ce chemin NVIDIA n’ont pas la même séquence de réinitialisation.

**[E, comparaison indépendante]** Le banc exécute la
[fonction Linux `drm_dp_channel_eq_ok`](https://github.com/torvalds/linux/blob/master/drivers/gpu/drm/display/drm_dp_helper.c#L72-L103)
sous Unicorn avec les mêmes états simulés que le pilote Rust. Il lit les
instructions dans le fichier du module Manjaro 7.3.9-1 sans le charger.
Les 65 536 valeurs des deux premiers octets ont été croisées avec les
deux valeurs du bit d’alignement pour une, deux et quatre lignes.
Les 393 216 décisions concordent. La réponse entièrement à `ff`, testée
séparément, est refusée par le pilote Rust.

Cette comparaison a révélé une interruption prématurée des délais AUX.
Le filtre d’erreur des registres rejetait aussi une valeur valide de
l’horloge, `0xbad00100`. Le pilote utilise désormais le contrôle des
cinq bits de poids faible de `_nv059598rm`, comme le chemin console,
puis calcule le temps écoulé sur 32 bits comme le BIOS. Une lecture
instable interrompt l’opération. Le [test de régression](../src/nvidia/tests/gp104/edp_cases.rs)
couvre aussi le passage par zéro et une horloge qui recule.

### Pourquoi Nouveau sait reprendre l’écran

[Nouveau](https://github.com/torvalds/linux/blob/master/drivers/gpu/drm/nouveau/nouveau_drm.c#L894)
et [notre pilote](../kernel-open/nvidia/pci_adapter.c#L520) demandent tous
deux à [Linux](https://docs.kernel.org/driver-api/aperture.html) de retirer
le pilote qui utilise la zone d’affichage de démarrage. Sur la Max-Q, les
essais précédents ont réussi cette étape et récupéré les deux plages PCI.
La dalle a continué à lire l’image après le retrait de `simpledrm`.

Pour afficher sa propre image, Nouveau [réserve une page de réponse et
crée le canal Core](https://github.com/torvalds/linux/blob/master/drivers/gpu/drm/nouveau/dispnv50/disp.c#L2855-L2864).
La configuration GP104 émulée sans réglage supplémentaire place la table
qui relie les commandes à la page de réponse en mémoire vidéo. Notre
branche sait maintenant réserver cette table dans le gestionnaire de
mémoire et y accéder par la fenêtre PRAMIN. Sur le portable, il manque
encore l’inventaire physique que le gestionnaire doit recevoir avant
d’allouer une zone. Rendre la mémoire et rétablir l’image sont
deux opérations distinctes. Retirer le module ne réinstalle
pas automatiquement la console de démarrage.

### Comparaison avec le projet amont au matin du 17 décembre

La [série de 14 commits](https://github.com/nvdriver/nvdriver/compare/9dae93834f3584ee1325aa02c347e6bc1233e898...297b1eeaac9d2ad39a59b4c6315a3a4c2221cfd9)
inclut une [correction du propriétaire DRM](https://github.com/nvdriver/nvdriver/pull/1797)
lors du remplacement d’un périphérique provisoire. La propriété du canal
EVO de la dalle reste à établir séparément.

Les propositions [d’affichage Maxwell](https://github.com/nvdriver/nvdriver/pull/1426)
et [d’extinction et de réveil de la sortie](https://github.com/nvdriver/nvdriver/pull/1805)
décrivent un essai sur GTX 980 Ti avec un écran DVI. Cette carte utilise
EVO 0205 et la classe 957d. Le portable utilise EVO 0208 et la classe
987d, avec la dalle interne sur le lien D de SOR1_B. Leurs hypothèses de
placement en haut de la VRAM et de retour de la sortie demandent une
vérification propre au portable. Le [travail sur les interruptions
Pascal](https://github.com/nvdriver/nvdriver/pull/1611) concerne le moteur
graphique et les files de commandes. Notre branche traite la restitution
de la dalle dans le gestionnaire d’interruptions d’affichage. La source
matérielle de ces interruptions reste à qualifier sur le portable.

### Ce qui a changé dans le pilote

- **Ouverture Linux.** Le [nœud de la carte](../kernel-open/nvidia/rmapi_node.c)
  reçoit son propriétaire PCI et son lecteur de registres avant les
  rappels. Après une attente, le code vérifie que cette même carte est
  encore présente. Une erreur remonte à la couche d’affichage avant le
  mappage. L’ouverture automatique de l’affichage reste interdite pour
  `10de:1be0`, même si les moteurs sont désactivés.
- **Canal de commandes.** Le [canal Core](../src/nvidia/kernel/gp104_residency/channel.rs)
  et sa [page de réponse](../src/nvidia/kernel/gp104_residency/notify.rs)
  utilisent deux pages DMA cohérentes de 4 Kio, distinctes et liées à la
  même carte. Le masque PCI reste limité à 32 bits. Le pilote contrôle
  l’adresse relue avant l’envoi et refuse une réponse ancienne. La
  fermeture ne retire que la première des seize entrées de configuration
  du canal. Les quinze autres restent réservées. Une preuve indépendante
  de fin des transferts reste obligatoire pour libérer une page exposée.
- La [table d’affichage](../src/nvidia/kernel/gp104_residency/instance.rs)
  relie le canal à sa page de réponse. Dans les deux configurations en
  mémoire système, le propriétaire PCI peut maintenant allouer le bloc
  cohérent, programmer la base et la relire. Le code sait publier puis
  retirer l’entrée. L’activation dépend d’une autorisation exclusive du
  canal et d’un moyen de rétablir l’écran. Aucun paramètre de laboratoire
  ne l’active.
- **Mémoire du PMU.** Le [gestionnaire de réservations](../src/nvidia/kernel/gp104_residency.rs)
  arbitre désormais entre deux images. Celle de la première ouverture
  occupe 256 Kio en mémoire système pour FECS, GPCCS et SEC2. Le
  [profil à cinq composants](../src/nvidia/src/gpu/gp10x_secure_transport/residency/pmu.rs)
  inclut aussi le PMU et NVDEC. Il réserve ensemble les tables, la surface
  PMU, l’instance et deux zones de 896 Kio dans le modèle de mémoire.
  L’image utile de 811 008 octets concorde octet par octet avec la
  référence pour les deux variantes NVDEC. La carte ne l’a ni reçue ni
  authentifiée. Le transport des trois composants ne peut pas la charger.

### Pourquoi une file vide peut donner un faux succès

**[D/E, NVIDIA 580.178.04]** Le code de la classe Core Pascal `987d`
utilise la méthode `UPDATE` à `0x80`. Seul le format des paquets est
commun avec l’encodeur NvDisplay du projet. Dans le chemin synchrone
isolé, le processeur efface l’ancienne réponse, publie 24 octets et
attend le bit 0 dans une zone distincte. Après la réponse, il publie
16 octets supplémentaires pour désactiver la notification.

Sur un canal neuf, le [constructeur 580](../tools/gp104/emulate_core_bind.py)
prépare déjà quatre commandes, une par tête, soit 32 octets sans envoi.
La première synchronisation publie donc 56 octets au total et porte
ensuite la position à 72 octets. Les positions 24 et 40 du test isolé
ne conviennent pas dans ce cas. Le test compare les 18 mots de la file
Rust et de la file NVIDIA pour trois identifiants, avec acceptation ou
refus de la liaison par un service simulé. Un refus ne publie rien.

Quand le délai expire et que les positions de lecture et d’écriture
coïncident, la fonction NVIDIA `_nv000172kms` peut signaler une réponse
perdue et écrire elle-même la valeur 1. Cette dernière lecture ne permet
donc plus de savoir si le GPU a répondu. Le [modèle Rust](../src/nvidia/src/gpu/core_987d.rs)
s’arrête avant cette écriture. Il refuse aussi un recul d’horloge et borne
l’attente si la file ne se vide jamais. Ces refus sont délibérés.

**[Banc hors ligne]** Le [rejeu Unicorn](../tools/gp104/emulate_core_update.py)
exécute l’appelant `_nv002923kms`, la sélection des méthodes et l’attente.
Sur 60 scénarios, 36 réponses sont injectées par le banc et 24 replis
logiciels sont refusés par Rust. Les comparaisons élémentaires couvrent
aussi 768 mises à jour, trois cas de place insuffisante et 4 096 encodages
de notification. Le banc simule la mémoire, l’horloge et les réponses.
Le module ne publie aucune de ces commandes sur la Max-Q.

### Comment la carte trouve la page de réponse

**[Portable]** Le rapport EVO contient deux lectures de `0x610010` à
`0x00000001`. Cette valeur diffère de toutes les configurations publiées
par le chemin 580 étudié ci-dessous. Elle ne fournit ni une adresse libre
ni un droit d’utiliser la table héritée. Aucune nouvelle lecture physique.

**[D/E, 580.178.04]** Le [banc de placement](../tools/gp104/emulate_core_instance.py)
exécute le choix de mémoire, l’initialisation et le service appelé par la
commande interne `0x20800a49`. Avec deux des quatre réglages synthétiques,
le pilote demande 92 Kio en mémoire système et y place une zone de 32 Kio
alignée sur 64 Kio. Les deux autres demandent de la mémoire vidéo. Le banc
contrôle 64 placements alignés, 30 diagnostics de mauvais alignement et
deux échecs de traduction d’adresse. Les services mémoire, les propriétés
de la carte et les accès aux registres sont simulés. Rien n’établit
encore quel choix est utilisable sur ce portable.

**[D/E, Rust]** Dans cette zone, le [format Pascal](../src/nvidia/src/gpu/evo_context.rs)
réserve les 4 premiers Kio aux 512 entrées de la table. Le premier objet
du banc commence à `0x1020`. La comparaison avec les instructions NVIDIA
porte sur les 32 Kio avant et après le retrait, sur 384 scénarios.
Le [banc de comparaison](../tools/gp104/emulate_core_hash.py) couvre les
collisions et les retours au début de la table. Le pilote limite son
propre essai à une table initialement vide dont il a l’usage exclusif.

Le [banc combiné](../tools/gp104/emulate_core_chain.py) reprend
l’allocateur 580, sa table et les commandes de la première synchronisation.
Dans douze cas, il retrouve la page attendue, refuse cinq substitutions
par cas et ne retrouve plus la page après le retrait. Le banc relie les
deux programmes émulés par leurs identifiants. Il simule la réponse du GPU.
Le démontage remonte à `_nv040172rm` et exécute la recherche du rappel,
`_nv037485rm`, `_nv040083rm` et `_nv054282rm`. Les services du client
et le rappel facultatif restent simulés. Le chemin observé ne réécrit
pas l’ancienne base. Il ne prouve donc pas le retour à l’écran initial.

Deux échecs injectés montrent pourquoi il faut relire les deux copies.

- Si l’écriture initiale échoue, la copie logicielle peut encore contenir
  le propriétaire alors que la table de la carte ne le contient pas.
- Si l’effacement échoue, la fonction de retrait `_nv037490rm` peut
  renvoyer zéro après avoir vidé la copie logicielle. La table de la carte
  garde alors l’ancienne adresse dans les 64 cas de panne correspondants.

Le [test Rust](../src/nvidia/tests/gp104/notify.rs) refuse une entrée déjà
occupée avant la reprise. Il vérifie ensuite le propriétaire, les deux mots
de l’entrée et les six mots du descripteur avant l’envoi. En cas de perte
de réponse, la [session](../src/nvidia/kernel/gp104_residency/console.rs)
tente de fermer le canal et de retirer la liaison. Elle vérifie les deux
copies après la fermeture. Dans le chemin vidéo, un défaut de retrait
laisse la mémoire réservée et permet encore la tentative de restitution
si la base appartient toujours au même propriétaire. Une fermeture
incertaine, une entrée résiduelle ou un échec du contrôle de la dalle
bloquent toute réutilisation. La session ne redémarre jamais la machine.

### Où placer la table sur GP104

**[E, choix de la mémoire]** Le [test de placement](../tools/gp104/emulate_core_policy.py)
exécute l’initialisation GP104 `_nv005825rm`, puis `_nv030827rm` et
les deux méthodes HAL d’origine. Pour le registre de configuration vide
du banc, le premier mot vaut `0x30033030`. Ses bits 15 et 14 valent
zéro. Le code NVIDIA choisit la VRAM pour la table. Les pages de
commandes et de réponse ont leur propre politique. Ce résultat ne
détermine pas les réglages effectifs du portable.

**[E, adresse de la table]** Le [banc de réservation](../tools/gp104/emulate_core_reservation.py)
réutilise le [calcul Pascal déjà présent dans le projet](../src/nvidia/src/mmu/gp106.rs)
et le [compare](../tools/gp104/emulate_core_reservation.rs) aux instructions
580 avec le sélecteur GP104 `0x1f`. Les mots d’identification et la capacité
de 8 Gio proviennent des relevés. Les régions, les paramètres de mémoire et
la taille de la console sont synthétiques. Le banc transmet la base réservée
et le décalage obtenus au gestionnaire EVO émulé. Il contrôle les 19 valeurs
du calcul, les régions finales, la table de 32 Kio et le mot destiné à
`0x610010`. Les 72 comparaisons concordent.

| Zone soustraite au sommet de la VRAM dans le banc | Cas | Table dans le dernier Mio |
| --- | ---: | ---: |
| Aucune | 24 | 24 |
| 1 Mio | 24 | 0 |
| 2 Mio | 24 | 0 |

Il faut transmettre les zones protégées au calcul **avant** de choisir
la base. Le dernier Mio correspond à la [protection conservatrice du VBIOS](../src/nvidia/src/mmu/gp10x_reservations.rs).
La localisation réelle du VBIOS, les surfaces en cours de lecture et les
autres réservations ne se déduisent pas de cette comparaison. Aucune adresse
du banc ne doit être utilisée telle quelle sur le portable.

### Que réserve le pilote pour la table en VRAM ?

**[Rust, carte simulée]** La [réservation vidéo](../src/nvidia/kernel/gp104_residency/video.rs)
concerne la configuration GP104 par défaut, avec quatre têtes. Elle
vérifie la capacité, l’identité de la capture et les six catégories de
plages connues, dont la surface de la console, les régions de protection
WPR et VPR et les deux extrémités réservées au firmware. Une zone que
le gestionnaire dit libre et que l’inventaire dit occupée fait échouer
la réservation. Si le propriétaire du pilote ignore encore l’état des
moteurs ou de la console Linux, la réservation échoue aussi.

Le pilote prépare la nouvelle carte mémoire dans une copie de travail.
Après les contrôles, il l’installe sous verrou et conserve l’original.
La réservation inclut les zones adjacentes demandées par le calcul Pascal,
dont le préfixe éventuel de 64 Kio. Seule la vue de 32 Kio de la table
est accessible à ce code. La réservation bloque les deux chargeurs de
firmware jusqu’à son retrait explicite. Perdre le propriétaire logiciel
ne libère aucune plage.

Le pilote exige une table neuve et vide. Il contrôle le sélecteur de
fenêtre avant les transferts, vérifie ses changements et rétablit sa
valeur initiale. Il écrit le descripteur de six mots puis l’entrée de
deux mots. Il les relit avant d’envoyer la commande. Après une écriture
partielle, il conserve la réservation même si l’écran revient.

**[E, NVIDIA 580.178.04]** Le [banc vidéo](../tools/gp104/emulate_core_video.py)
relie trois émulateurs CPU. Il réutilise le calcul d’adresse, les octets
produits par le gestionnaire d’objets et la commande de notification.
Il transmet explicitement ces octets aux fonctions de copie
`_nv039507rm` et `_nv039508rm`. Le [comparateur Rust](../tools/gp104/emulate_core_video.rs)
retrouve les 1 728 opérations des 24 scénarios, y compris les adresses
supérieures à 4 Gio et le retrait de l’entrée. La sélection du mécanisme
de copie et les registres de la carte sont simulés. La vérification
supplémentaire de chaque changement du sélecteur relève du pilote Rust.

### Quand le retour de l’écran est-il reconnu ?

La session vérifie l’ancienne base avant toute installation et la nouvelle
base avant les commandes. Le service de plateforme doit avoir
rétabli et vérifié la sortie. Le code contrôle les sept liens, les deux
vues des sorties, l’alimentation de SOR1 et la progression du balayage de
la tête 0. Le chemin avec copie des pixels exige la base active pendant
la réparation. Le retrait de la table exige le retour de l’ancienne base.
Une relecture correcte après une erreur ne suffit pas pour libérer
la mémoire d’une session interrompue.
La fin des transferts DMA reste à confirmer indépendamment.

Le [gestionnaire MSI](../src/nvidia/kernel/gp104_residency/interrupt.rs)
accepte un seul vecteur dédié à l’affichage. La partie immédiate réveille
le traitement différé. Ce dernier reprend le verrou de la carte,
vérifie la capture et contrôle le bit 26 du registre global `0x100`.
Les lectures PCI ordinaires peuvent attendre un verrou Linux. Elles
restent donc en dehors de la partie immédiate. Le superviseur contrôle
les événements 1, 2 et 4. Une expiration ne permet ni d’inventer le
premier événement ni de répéter un acquittement.

**[E, masquage de l’affichage]** Le [test du pilote 580](../tools/gp104/emulate_display_mask.py)
exécute les méthodes sélectionnées sur GP104, avec 80 configurations
simulées et six relectures. À l’initialisation, le masque global couvre
plusieurs moteurs. Le test limite ensuite explicitement les droits du
propriétaire à l’affichage. Le pilote Rust exige cette portée réduite
avant d’agir. Il ne la déduit jamais de la simple présence d’une
interruption. Il refuse un vecteur déjà actif, vérifie le changement de
masque par relecture et bloque l’envoi si la carte a ignoré la commande.

| Incident simulé | Conséquence vérifiée |
| --- | --- |
| Réservation contradictoire ou carte mémoire saturée | Le gestionnaire garde les régions initiales. |
| Activation de l’interruption ignorée | Le canal reste fermé. Après masquage confirmé, la réservation inutilisée peut être annulée. |
| Réponse perdue | Le pilote ferme le canal, puis attend l’événement de restitution. |
| Écriture partielle de la table | Aucune commande ne part. La mémoire reste réservée même si la dalle revient. |
| Interruption étrangère ou événement absent | Aucun acquittement de l’affichage. |
| Masquage final refusé | La table reste réservée même si le balayage est revenu. |

Les [tests vidéo](../src/nvidia/tests/gp104/video.rs) appellent les mêmes
rappels que l’adaptateur Linux, avec une source d’interruptions simulée.
Seul le modèle de plateforme rétablit la base précédente. Si le service
annonce un succès sans ce retour, si le balayage reste immobile ou si la
capture a changé, la mémoire reste réservée. Même après un retour
confirmé, la libération exige le masquage de la source, la fermeture
synchrone du gestionnaire et la fin des accès DMA. Ces deux dernières
garanties appartiennent à l’appelant.

**Le réveil de la dalle reste à vérifier sur le portable.** L’adaptateur doit
compléter les plages occupées, fournir les droits exclusifs sur le
canal et sa source d’interruptions, puis rétablir la sortie si elle a
cessé d’émettre. La valeur initiale `1` lue en `0x610010` ne documente aucune
commande de retour. L’ouverture normale
et les paramètres Laboratory n’activent pas ce chemin. Le pilote n’a
lancé aucune commande de démarrage du PMU. Son état physique reste inconnu.

### Refaire la comparaison sans carte

Depuis la racine du dépôt, le banc ci-dessous nécessite Rust et les
dépendances Cargo en cache, ainsi que Python avec Unicorn et pyelftools.
La variable `NV_RS_580_BINARY` pointe sur l’objet privé
`nvidia/nv-kernel.o_binary` extrait de la version 580.178.04. L’objet
`nvidia-modeset/nv-modeset-kernel.o_binary` doit se trouver dans le
répertoire voisin. Le banc contrôle son empreinte avant l’émulation.

```sh
python3 -IB tests/offline/test_gp104_display_owner.py
python3 -B tools/gp104/emulate_core_update.py
python3 -B tools/gp104/emulate_core_instance.py
python3 -B tools/gp104/emulate_core_policy.py
python3 -B tools/gp104/emulate_core_reservation.py
python3 -B tools/gp104/emulate_core_hash.py
python3 -B tools/gp104/emulate_core_chain.py
python3 -B tools/gp104/emulate_core_video.py
python3 -B tools/gp104/emulate_display_mask.py
python3 -B tools/gp104/emulate_workspace.py
cargo test --locked --offline -p nv-rs-core --test gp104_first_open_inputs '::video::'
(
    set -eu
    sortie=$(mktemp)
    trap 'rm -f -- "$sortie"' EXIT
    python3 -B tools/gp104/emulate_core_bind.py > "$sortie"
    NV_RS_GP104_BIND_ORACLE="$sortie" cargo test --locked --offline \
        -p nv-rs-core --test gp104_first_open_inputs -- --ignored \
        compare_580_core_construction_and_sync
)
```

Ces tests n’ouvrent aucun périphérique et ne demandent aucun privilège.
Le dernier test compare la séquence de création et la première synchronisation.
La suite ciblée étendue utilise aussi des archives de validation privées.
Avec une archive EVO complète, une image locale de la ROM et son empreinte
archivée séparément, les vérifications supplémentaires se lancent ainsi.

```sh
python3 -B tools/gp104/emulate_workspace.py "$EVO_RUN"
python3 -B tools/gp104/emulate_vesa.py "$ROM" --sha256 "$ROM_SHA256"
python3 -B tools/gp104/emulate_edp_rm.py
(
    set -eu
    sortie=$(mktemp)
    trap 'rm -f -- "$sortie"' EXIT
    python3 -B tools/gp104/emulate_edp.py "$ROM" --sha256 "$ROM_SHA256" > "$sortie"
    NV_RS_GP104_EDP_SHADOW="$ROM" NV_RS_GP104_EDP_ORACLE="$sortie" \
        cargo test --locked --offline -p nv-rs-core --test gp104_first_open_inputs \
        edp_cases -- --include-ignored --nocapture
)
```

Les 61 tests GP104 ciblés ont réussi sur l’hôte et dans QEMU. Le banc
d’interruptions appelle les fonctions Rust avec des registres simulés.
Le [contrôle de compilation](../src/nvidia/kernel/codegen_audit.rs)
conserve les fonctions de gestion vidéo, de masquage et de copie
des pixels pour contrôler le code produit avec les options du noyau,
même lorsque le module final ne les appelle pas. Le calcul du placement
utilise 520 octets de pile. La limite du projet est de 1 024 par fonction.

**[Validation hors ligne]** Le pilote à `fa358885` a passé les
35 contrôles de `tools/validate_all.sh --offline` dans un clone propre
pour 7.3.9-1-MANJARO. Les 1 863 tests Rust ont réussi. La pile maximale
par fonction atteint 1 016 octets dans le module et 840 octets dans
l’objet d’audit. Le contrôle IBT du module était actif. Le rejeu étendu
inclut les deux programmes émulés reliés par VBE, le contrôle du
réveil de la dalle et les cas de perte de synchronisation.
Le contrôle sur le portable est resté désactivé.

**[QEMU, Linux]** Deux pages de 4 Kio et un bloc de 92 Kio aligné sur
64 Kio restent sous le même masque DMA de 32 bits. Le [périphérique EDU](../tests/vm/edu_adapter_test.c)
lit l’entrée et le descripteur par DMA, puis relit l’entrée effacée.
Un motif distinct voyage de la page de commandes à la page de réponse.
Chaque copie utilise deux transferts et attend les interruptions.
Le test exerce les deux placements système. Les quatre combinaisons
MSI ou INTx, avec et sans IOMMU, passent chacune les 321 contrôles du
banc complet. EDU déplace les octets sans interpréter les commandes
NVIDIA. La carte ne participe pas à ces essais.

### Comprendre le passage de la console au pilote

Sur ce portable, l’écran affiche déjà une image quand le pilote démarre.
Tant que le circuit d’affichage continue à lire cette image, réutiliser sa
mémoire pour le firmware risque de corrompre l’affichage. Obtenir les
plages PCI et retirer la console de Linux ne suffit donc pas. Le pilote
doit pouvoir rendre la console après une tentative interrompue.

Le [code de la session](../src/nvidia/kernel/gp104_residency/console.rs)
et le [traitement des événements](../src/nvidia/kernel/gp104_residency/supervisor.rs)
s’exécutent actuellement sur une carte simulée. Pour suivre un exemple
complet, lire le test `shared_lease_orders_console_firmware_retirement_and_late_completion`
dans [console_services.rs](../src/nvidia/tests/gp104/console_services.rs).

| Étape | Ce que vérifie le code Rust |
|---|---|
| Sauvegarder | La même carte et la même génération de capture doivent rester valides. Une autre session ne peut pas reprendre le travail. |
| Demander la sortie du mode VGA | Le pilote contrôle la réponse **et** le délai. Si le délai expire sur la dernière lecture, il refuse de continuer. Il ne répète pas la commande. |
| Préparer le canal | Il vérifie la liste de classes, appelle le service de configuration, traite les quatre têtes et sauvegarde le champ commun des horloges. Le service reste simulé. |
| Préparer le firmware | Le test fournit séparément les preuves de propriété et d’arrêt. La sauvegarde de la console ne les fournit jamais. Le retour reste interdit tant que le firmware occupe la réservation. |
| Traiter les événements 0, 1 et 2 | Le premier lance la capture, immédiatement ou par un rappel différé. Le deuxième rétablit notamment le réglage commun. Le dernier transfère les champs VGA. Un rappel refusé bloque la suite. |
| Rendre la console | Le pilote attend la fin du dernier traitement et des rappels, restaure les champs, puis demande une vérification indépendante de la dalle. Seul le banc de tests sait aujourd’hui répondre à cette dernière demande. |

**Deux délais ont des conséquences différentes.** L’expiration de la
demande initiale laisse l’état du canal incertain. La session refuse une
nouvelle tentative. Si le délai expire entre les événements 1 et 2,
la session garde sa sauvegarde et attend l’événement 2 sans rejouer le
premier transfert. Dans les deux cas, toute nouvelle réservation reste
bloquée. La fin de la séquence ne prouve pas l’arrêt des autres moteurs.

**[D/E, Rust]** Les instructions 580.178.04 exécutées dans Unicorn et le
Rust concordent sur 36 scénarios des deux banques. Les comparaisons
couvrent 16 984 lectures, 1 756 écritures et 1 184 appels aux services
instrumentés. Elles comprennent 32 traitements complets des événements
(dont 16 avec expiration intermédiaire) et 4 refus de mise en file. Le
test vérifie aussi la lecture de la destination `0x619e0c` après effacement
de la source `0x619e08`. Une confusion entre les deux ajoutait trois
lectures dans la première version Rust.

Ces nombres concernent les blocs comparés de l’initialisation et du
superviseur. La création et la fermeture du canal ont leur propre
[comparaison](../src/nvidia/tests/gp104/channel.rs). Elle porte sur 388
scénarios et 48 064 opérations, avec 128 fermetures directes, 128 après
correction, 128 expirations finales et quatre refus à l’ouverture.
Les services de configuration, les réponses matérielles et la livraison
des interruptions restent simulés. Le rejeu du superviseur exclut
les 16 scénarios de restitution prématurée décrits ci-dessous. Le Rust
refuse aussi un événement disparu avant acquittement et un état VGA
incohérent, même si le pilote de référence peut journaliser puis continuer.

### Restitution de la console

**[D/E]** Une expiration du délai peut laisser une demande en cours même
si la routine NVIDIA renvoie zéro. Dans les deux banques de test, la
pré-restitution prématurée est suivie d’un écrasement du champ sauvegardé
de la tête 0 dans 16 des 48 scénarios. Le résultat attendu après transfert
est 0 à `0x619e08` et 1 à `0x619e0c` pour ce profil.

**[Rust, modèle de registres]** Le module
[`residency/display.rs`](../src/nvidia/src/gpu/gp10x_secure_transport/residency/display.rs)
conserve la sauvegarde avec le propriétaire de la carte. Il attend
la fin du traitement de l’événement 2 et refuse de restaurer pendant
une réservation active. Une fois la restitution engagée, les nouvelles
réservations sont bloquées jusqu’à vérification. Une interruption après
le début de la séquence interdit une deuxième tentative avec la même clé.

La [transaction de console Linux](../src/nvidia/kernel/gp104_residency/console.rs)
conserve la référence à la carte, l’identifiant de capture et les services
du propriétaire entre les appels. Elle vérifie la même carte et la même
génération à chaque reprise. La sauvegarde initiale lit douze mots. La
seconde phase change la sélection VGA. Une sauvegarde incomplète bloque
les réservations. Même après cette seconde phase, le demandeur doit
présenter un inventaire physique indépendant et plus récent.

**[D/E]** La comparaison des 60 accès sur 48 traces reste un test partiel.
Le [nouveau rejeu](../tools/gp104/emulate_console_services.py) exécute les
quatre appels PRE et POST de NVIDIA 580.178.04 sur une même banque de
registres simulés. Il couvre les seize combinaisons de têtes actives,
en mode VGA par défaut et sans VBE. Les services de performance, les
échantillons du compteur, les événements reçus et la dalle sont simulés.

| Comparaison avec les instructions NVIDIA | Résultat dans le modèle |
|---|---|
| Ordre des accès et des appels sur 320 scénarios | 20 576 lectures et 9 504 écritures identiques. Les 12 contrôles Rust après chaque succès sont comptés séparément. |
| Sélection de l’élément 7 et de la valeur demandée | 224 envois comparés sur les 66 mots du descripteur. |
| Rappel d’horloge de chaque tête active | 640 lectures. Dans 288 cas, une écriture réactive l’horloge puis le pilote attend 5 µs sur le compteur du GPU. |
| Retour de la console | 256 fins normales et 64 refus au dernier appel. Les refus maintiennent l’exclusion de la VRAM. |

Dans 64 des 256 fins normales, le service VBIOS en lecture seule rend
`0x3f`. Le pilote enregistre ce résultat intermédiaire et continue.
Dans les 64 refus, la lecture modifie l’état logiciel et POST rend
`0x56`. Les défaillances d’accès aux registres, l’arrêt du compteur
et une vérification finale négative interrompent aussi la séquence Rust.
Ces protections supplémentaires s’appliquent même si un appelant NVIDIA
ignore le statut d’un service interne.

**[Archive EVO et émulation]** Un second passage reprend les seize mots
VGA et Core du même rapport EVO. Il compare 28 992 accès sur les mêmes
320 scénarios, avec une seule tête active. Les registres absents du
rapport, dont le compteur, les horloges et la case temporaire du VBIOS,
restent simulés. Pour la première consultation de `_nv060180rm`, le bit 8
de `0x619480` est à 1 et le canal Core est en état 7. Le résultat vaut
zéro pour les deux valeurs possibles du bit 0 de `0x1580`. La comparaison
sur les 32 états du canal distingue l’état 5. Si le résultat est déjà
en cache, c’est le champ logiciel qui décide. Cette conclusion ne vaut
que pour la consultation initiale et ne prédit pas le statut final de POST.

**Limite sur le portable.** La transaction reste sans point d’entrée
matériel. Seul le banc fournit aujourd’hui la propriété du canal, les rappels
du système, la politique du firmware, les méthodes de performance et la
vérification indépendante de la dalle. Il reste à relier ces services à l’affichage
réel et à prouver l’arrêt du balayage. Le propriétaire de la console
ne confère aucun droit sur la mémoire des autres moteurs.

### Chargement et retrait du firmware

**[Rust, mémoire système]** Un même ensemble de 19 fichiers Linux sert à
la préparation. Le pilote conserve les deux paires image et chargeur ACR
et les quatre tables graphiques. Les onze fichiers des trois clients
sont libérés après assemblage. Les six adresses relatives du code et
des données sont fixées à partir de la zone protégée lors de la
préparation d’une réservation du même propriétaire PCI. Le test compare
les 262 144 octets à ceux de la sérialisation directe pour quatre
adresses. Le pilote vérifie avant transfert les limites après alignement
du code sécurisé et les tailles des deux chargeurs.

Il s’agit du chemin à trois clients sans modification des fréquences.
L’image à cinq clients et ses contraintes de placement restent distinctes.
Le contrôle du format ne prouve aucune authentification matérielle.
Le chemin physique ne possède toujours ni les listes d’exécution ni
l’inventaire exclusif de la VRAM. Aucune adresse de la carte de bureau
n’est appliquée au portable.

Le [retour d’expérience sur la 1080 de bureau](https://github.com/nvdriver/nvdriver/issues/616#issuecomment-7673676810)
décrit une création de contexte CUDA et une copie aller-retour après
initialisation par le pilote NVIDIA. Les [essais de calcul suivants](https://github.com/nvdriver/nvdriver/pull/1483#issuecomment-7772855660)
portent sur la carte `10de:1b80`. Ces résultats ne qualifient ni un
démarrage à froid ni la gestion de la dalle de la Max-Q `10de:1be0`.

### Reproduire les tests hors ligne

Les cas du superviseur sur une carte simulée fonctionnent sans accès à
la carte, sans ROM et sans binaire NVIDIA. Depuis la racine du dépôt,
exécuter la commande suivante.

```sh
cargo test --offline -p nv-rs-core --test gp104_first_open_inputs \
  -- console_services::supervisor::
```

Pour la comparaison supplémentaire avec les instructions NVIDIA, activer
`NV_RS_GP104_TRACE_SUPERVISOR=1` dans les deux rejeux privés de
`emulate_pad_links.py` jusqu’à `--cycle`, sans puis avec `--occupied`.
Conserver toutes les lignes commençant par `SV `, préfixe compris,
dans un même fichier privé. Définir `NV_RS_GP104_SUPERVISOR_ORACLE`
avec son chemin absolu, puis ajouter `--nocapture` à la commande ci-dessus.
La ligne `GP104_SUPERVISOR_580=36/36` confirme la comparaison des traces.
Sans ce fichier, seuls les cas synthétiques s’exécutent.

Les cas de chargement nécessitent les fichiers Linux du GP104. Pour les
exécuter sans le binaire NVIDIA de référence, depuis la racine du dépôt,
utiliser les commandes suivantes.

```sh
cargo test --offline -p nv-rs-core --test gp104_first_open_inputs \
  --test gp104_secure_staging --test gp104_wpr_readback -- --include-ignored \
  --skip console_services::compare_all_four_vga_phases_with_580
cargo test --offline -p nv-rs-core --test gp104_display_return
```

Pour comparer les 320 scénarios, utiliser un interpréteur doté d’Unicorn
et de pyelftools. Définir `NV_RS_580_BINARY` avec le chemin absolu de
`nv-kernel.o_binary` de la version 580.178.04. Aucune archive du portable
n’est nécessaire pour cette comparaison.

```sh
(
  set -eu
  umask 077
  NV_RS_GP104_CONSOLE_ORACLE=$(mktemp)
  export NV_RS_GP104_CONSOLE_ORACLE
  trap 'rm -f -- "$NV_RS_GP104_CONSOLE_ORACLE"' EXIT
  python3 -B tools/gp104/emulate_console_services.py > "$NV_RS_GP104_CONSOLE_ORACLE"
  cargo test --offline -p nv-rs-core --test gp104_first_open_inputs \
    -- --ignored --exact console_services::compare_all_four_vga_phases_with_580
)
```

Pour le second passage, ajouter `--evo-run <répertoire-de-la-collecte-EVO>`
à la commande Python avant la redirection. Le répertoire doit contenir
`result.log` et `boot`, avec le reçu original `receipt` dans son parent.
Ce mode vérifie les deux lectures et le reçu avant de produire la trace.

Pour les 48 traces antérieures, activer `NV_RS_GP104_TRACE_VT=1` pendant les
deux rejeux de `emulate_pad_links.py` avec les archives jusqu’à `--cycle`,
d’abord sans puis avec `--occupied`. Conserver leur sortie commune dans
un fichier privé. Extraire les seules lignes commençant par `VT ` en
retirant ce préfixe et indiquer le chemin absolu du fichier obtenu
dans `NV_RS_GP104_VT_ORACLE`. Lancer la suite `gp104_display_return` avec
`-- --include-ignored`. Les fichiers du firmware, les relevés bruts et
la ROM du portable restent locaux.

**[Hôte et QEMU/KVM]** Les 35 tests ciblés, comparaisons incluses, passent
sur l’hôte et dans un invité 7.3.9-1-MANJARO sans périphérique transmis.
Les tests exécutent le code Rust en espace utilisateur et simulent les
registres. Un essai utilise la même instance de carte pour la sauvegarde,
la préparation du firmware, le retrait de la réservation et la restitution
après un événement tardif. Le banc fournit les preuves d’arrêt et la
réservation de mémoire. Aucun firmware ne démarre pendant cet essai.

## Archives des essais sur le portable

### Cycle du superviseur · collecte terminée le 16 décembre 2026

**[Portable, utilisateur]** Deux passes identiques sous 7.3.9-1-MANJARO,
`CYCLE_EXIT=0`. Les quatre seuils valent déjà 63. Les deux projections
simulées diffèrent des lectures sur trois mots. L’écart XOR vaut 0x0f
pour 0x00e610 et 0x00e61c et 0x01800000 pour 0x00e1b8. Les lectures
n’établissent aucun changement physique.

Le courtier ouvre uniquement BAR0 en lecture seule et abandonne ses
privilèges avant le lecteur Rust. simpledrm reste attaché. Aucun module
chargé, aucune écriture de registre ou de VRAM, aucun acquittement,
clignotement ou redémarrage automatique. Deux passes espacées de 50 ms
doivent concorder. Chacune vérifie le profil Classe complet avant et après
les 21 lectures. Quatre pages supplémentaires sont lues à partir de
0x620000, 0x621000, 0x62c000 et 0x62d000. Les lectures successives ne
forment pas un instantané atomique.

| Mots | Traitement dans les scénarios hors ligne uniquement |
| --- | --- |
| 0x62c03c et 0x62c064, pas de 0x800 sur quatre têtes | `_nv035333rm` lit le premier. Dans la variante avec seuil, `_nv025077rm` remplace le second mot entier par 63 si ses six bits bas sont inférieurs à 63. |
| 0x00e610, 0x00e61c et 0x00e1b8 | `_nv023770rm`, `_nv023768rm` et `_nv023465rm` font passer les deux premiers demi-octets bas par 0xa puis 0xf et effacent les bits 23 et 24 du dernier mot. |
| 0x620018, 0x620028 et 0x620034, pas de 0x800 sur trois blocs | `_nv024844rm` et `_nv025096rm` effacent le bit 15 du premier et les quatre bits bas des deux suivants. |
| 0x616300 | `_nv025091rm` efface les 15 bits bas si le champ est non nul. |

`XOR_SIMULE_BASE` et `XOR_SIMULE_SEUIL63` comparent les lectures initiales
aux valeurs finales du modèle. Un XOR nul peut cacher des écritures
intermédiaires. Aucun des deux scénarios ne prouve quel service serait
actif sur le portable. Pour le rejeu privé, ajouter `--cycle <rapport-cycle>`
après `--classe <rapport-classe>` à `emulate_pad_links.py`.

**[QEMU TCG]** Dans un invité sans périphérique transmis, le courtier et
le lecteur ont traité deux fichiers synthétiques, dont un sans aucun écart
projeté. Ils ont refusé un profil modifié à 0x640e30 et, séparément,
0xffffffff au dernier mot 0x616300.

### Classes du canal et méthodes des quatre têtes · collecte terminée le 16 décembre 2026

**[Portable, utilisateur]** Deux passes identiques sous 7.3.9-1-MANJARO.
Le premier mot vaut 0x987d0280, les 18 suivants valent zéro. La liste
extraite contient uniquement 0x0280. Les deux vues des quatre têtes
donnent toutes les deux des paires nulles avant transition.

**[D/E]** Le binaire 580.178.04 émulé accepte la liste dans les deux
banques d’identifiants DCB simulées. Lors de l’événement 0, la relecture
des paires nulles conduit `_nv023979rm` à remplacer le masque de la tête 0
par zéro dans le contexte +0x2110. En isolation, placer l’identifiant
simulé du premier périphérique dans l’un ou l’autre mot redonne le masque
1. Les identifiants 0x0400 et 0x4000 sont propres au banc. Les valeurs
après une transition physique restent inconnues.

Le banc réserve désormais 0x580 octets pour l’objet pair. Dans le chemin
rejoué, `_nv022725rm` efface 232 octets à +0x458, au-delà de l’ancienne
allocation de 0x400 octets. Deux zones témoins encadrent cet effacement.

Les 96 cycles combinent deux banques DCB, deux jeux de 21 mots simulés,
deux modes d’exécution, deux variantes de services, deux réponses de SOR
et trois ordres de fin. Les événements 0, 1 et 2, le temps, les services
du système et les réponses aux écritures sont simulés. Le banc compare
les accès du binaire et les projections Rust. Dans les 96 cas, 0x619e08
passe de 1 à 0 et reste à zéro après la séquence de console testée.

* Si la pré-restitution VT suit l’événement 2, les écarts VGA sont
  0x619494 et 0x619e08, avec ou sans expiration préalable.
* Si elle intervient entre l’expiration et l’événement 2 tardif, les écarts
  sont 0x619480, 0x619e08 et 0x619e0c.
* Après l’événement 1, une expiration 0x65 laisse la demande +0x192e
  active malgré le retour zéro de `_nv024937rm`. Seul l’événement 2
  injecté plus tard termine ce chemin dans le banc.
* Huit refus de mise en file simulés séparément laissent les indicateurs
  +0x1914 et +0x2be0 actifs sans demande +0x192e. Le retour zéro seul
  ne permet donc pas de conclure à une restitution.

Ces résultats concernent le chemin où le masque devient nul. Les
expériences antérieures avec un masque non nul sont distinctes. Aucun
arrêt physique, transfert de propriété ou réemploi de VRAM n’est validé.

| Mots | Interprétation et décision hors ligne |
| --- | --- |
| 0x610000, 0x610004, 0x610008 | `_nv022703rm` conserve les 16 bits bas non nuls, dans l’ordre et avec les doublons. Avec la classe 0x9870, `_nv040153rm` refuse une liste vide ou sans 0x0280 avant de consulter le sélecteur. |
| 0x52c et 0x530 dans les vues 0x660000 et 0x640000, pas de 0x300 par tête | Pour le canal 0 et les quatre têtes du banc, `_nv024350rm` copie 16 mots si DISP +0x1914 vaut zéro. Si cet octet vaut un, il conserve uniquement les huit lectures de la vue 0x660000. |

`CLASSE_EXIT=0` indique une collecte cohérente. `PRESENT_0280=0` est une
réponse valide qui interdit la suite du rejeu de ce profil. Une valeur
de 1 permet de tester la sélection dans le contexte reconstruit. Elle
ne prouve ni la propriété du canal ni la stabilité après transition.
Pour le rejeu privé, ajouter `--classe <rapport-classe>` à
`emulate_pad_links.py` après les options allant jusqu’à `--core`.
Sans ce rapport, les classes et les paires par tête sont simulées.

**[QEMU TCG]** Sur fichier dans un invité 7.3.9-1-MANJARO sans périphérique
transmis, le lecteur et le courtier ont distingué une liste avec 0x0280
et une autre sans cette classe. Ils ont refusé séparément un écart sur
0x00e600 et une lecture 0xffffffff au dernier mot de la tête 3.

### Quatre mots du canal Core · collecte terminée le 16 décembre 2026

**[Portable, utilisateur]** Deux passes identiques sous 7.3.9-1-MANJARO.
Le XOR imprimé par Core décrivait un contexte logiciel initialisé à zéro.
Le rejeu avec sauvegarde utilise les quatre têtes déjà mesurées par EVO.

| Adresse | Valeur lue | XOR du premier modèle | XOR avec sauvegarde |
| --- | --- | --- | --- |
| 0x640000 | 00000000 | 00000018 | 00000018 |
| 0x00e2f0 | 0caa0540 | 04000000 | 00000000 |
| 0x00e2f4 | 0caa0540 | 04000000 | 00000000 |
| 0x00e600 | a060a060 | 00600060 | 00600060 |

**[D/E]** Le banc exécute des blocs distincts de `_nv024895rm` dans
580.178.04. Avec 0x48070088 à 0x610490, `_nv023820rm` mène à la demande
VGA par +0x1360 avant la lecture des classes. Une expiration 0x65
interrompt ce chemin avant la liste. Une fois la demande simulée
terminée, `_nv023736rm` traite les quatre têtes puis sauvegarde les
bits 24 à 26 de 0x00e2f4 dans le contexte +0x49f4. La valeur obtenue
est 4. Avec DISP +0x1984 nul, `_nv013160rm` réemploie le même champ
pour les deux mots en fermeture. Les 64 combinaisons de ces deux champs
et le cas archivé concordent. Les 194 cycles supplémentaires par banque
DCB incluent 192 fermetures et deux échecs de construction. Les lectures
après écriture et les délais sont simulés.

Le paramètre 0x18 de `_nv040067rm` est celui du banc. Pour 0x00e600,
`_nv023771rm` traite une option logicielle. Sur échec de lecture il garde
l’octet DISP +0x1966 antérieur. Sur succès, seule la valeur 1 le
positionne. Lors de la fermeture, `_nv024804rm` et `_nv023468rm`
produisent 0xa000a000 avec l’octet nul et réécrivent 0xa060a060 avec
l’octet à un. Les deux colonnes du tableau supposent cet octet nul.
Les dix cas du banc ne déterminent pas la configuration du portable.
La restitution physique, la libération de VRAM et le démarrage du PMU
restent à établir.

### Interruption globale d’affichage · collecte terminée le 16 décembre 2026

**[Portable, utilisateur]** Les quatre lectures de 0x000100 valent zéro.
Les deux passes retrouvent 0x0f100000 à 0x610088 et 0xb0000307 à
0x6100b8. Les paires des quatre têtes concordent avec la collecte IRQ.
Les drapeaux calculés sous hypothèse KDISP nul restent 9, 1, 1, 1.
Le bit global 26 est donc absent aux quatre instants observés. Cela
n’exclut pas une impulsion entre lectures. La mesure FIFO_PMC venait
de 0x000200. La valeur 0x100 à 0x6100ac concerne le superviseur local.

**[D/E]** Le rejeu des 1 152 vecteurs de `emulate_managed_irq.py`
et des deux passes concorde avec le binaire 580.178.04. Le banc
emploie la table fixe de 13 entrées GP104, un GPU et un fournisseur
d’affichage. `_nv037675rm` peut aussi sélectionner le moteur 2 si
KDISP +0x304 est déjà non nul et +0x21b vaut zéro.

Avec les options GP104 du banc, `_nv052478rm` appelle `_nv040073rm`
avant `_nv037739rm`. Sans bit global et sans demande préalable, le
premier appel n’ajoute aucune demande. Avec une impulsion injectée,
le cas ordinaire incrémente les compteurs sans laisser de masque.
La variante simulée avec +0x21e à 1 laisse 0xf à +0x304 et permet
la sélection ultérieure du moteur. Aucune option du portable n’a changé.

**[D/E]** `emulate_core_vga.py` exécute la construction et la fermeture
avec les objets issus des quatre sorties DCB. Les deux répartitions
d’identifiants simulées sont vérifiées séparément. La séquence qui suit
est conditionnelle au maintien de 0x803 à 0x6194e8 pendant l’ouverture.
Les réponses après écriture, les délais, les références logicielles,
les services OS et l’état actif du canal sont simulés.

1. Pendant l’attente de `_nv022648rm`, `_nv024059rm` lit le sélecteur
   VGA par `_nv023333rm`. Avec 0x803, il appelle directement
   `_nv024537rm` puis `_nv023613rm` avant la première consultation
   globale. Cette voie ne requiert pas l’acquittement local de 0x100.
2. Le pilote relit les liens C, D et E. Chaque méthode 0x220, 0x52c et
   0x530 traverse le service d’interruption. Si la construction aboutit,
   `_nv024662rm` avec argument 0 précède les masques de `_nv023114rm`.
   Une expiration de construction saute cette ouverture des masques.
3. En fermeture, `_nv023025rm` précède `_nv022816rm`. Le superviseur
   appelle deux fois `_nv024662rm` avec argument 1 quand 0x6100ac
   reste à 0x100. Une première expiration Core répète cette séquence.
   Deux expirations donnent 0x65. Même alors les trois derniers mots
   du tableau ci-dessus sont traités dans le scénario étudié.
4. Dans chaque banque, 81 combinaisons de délais VGA et méthodes
   croisées avec quatre issues Core concordent avec le modèle Rust.
   Sans demande initiale à +0x192e, les 324 appels à `_nv024937rm`
   renvoient zéro sans lire le superviseur. Sur 322 cas poursuivis
   jusqu’au retour VT sans événement, 0x619e08 et 0x619494 diffèrent
   encore parmi les sélecteurs suivis.
5. Les deux autres cas injectent l’événement 0 (0x101) et le sélecteur
   0x800. Avec DISP +0x1982 à 1 et GPU +0x69e4 à 4, le préfixe
   `_nv023682rm` → `_nv024019rm` → `_nv023677rm` positionne +0x192e.
   Avec GPU +0x69e4 à zéro, le banc vérifie l’objet mis en file et
   reprend dans `_nv013136rm` après les contrôles OS supposés réussis.
   Les deux chemins atteignent la capture +0x9a0 avec le paramètre zéro,
   puis +0x9a8. Le service du pair à +0xb0 est simulé. Le rejeu s’arrête
   au retour de la capture. L’ordonnanceur et la fin restent à vérifier.
6. Séparément, 24 cas de `_nv024937rm` vérifient la priorité des bits
   0, 1 puis 2 de 0x6100ac, les deux états VGA et la disparition du
   bit entre sélection et acquittement. Dans ce dernier cas, le binaire
   signale l’écart puis tente encore l’acquittement du bit choisi.
   Les trois entrées sont vérifiées séparément. La succession complète
   des trois événements sur la machine reste inconnue.

Indépendamment, 194 cycles par passe et par banque partent d’une
demande déjà active. Lors des 192 fermetures, le délai de retour peut
expirer en laissant cette demande intacte malgré un statut nul.
Un événement 2 tardif injecté la consomme. Les deux ordres de retour
testés conservent des écarts VGA. Ces résultats ne prouvent aucun
arrêt physique. La réutilisation de VRAM reste refusée. Aucune tentative
de démarrage du PMU n’a eu lieu.

### Interruptions des quatre têtes · collecte terminée le 16 décembre 2026

**[Portable, lecture seule]** Les deux passes sous 7.3.9-1-MANJARO
donnent 0x0f100000 à 0x610088 et 0xb0000307 à 0x6100b8.
Les deux lectures de la tête 0 valent 0x02000001. Chaque autre tête
donne deux fois 1. Les drapeaux calculés sans demande logicielle valent
9, 1, 1, 1. Le OU avec 7 à l’ouverture laisse le masque B8 inchangé.
Aucune opération d’arrêt ni de restauration physique n’a eu lieu.
**[QEMU TCG]** Les onze lignes du lecteur ont été reproduites à
l’identique sur fichier avec les mots du rapport.

**[D/E]** `emulate_irq_heads.py` vérifie 268 vecteurs. Le rejeu complet
avec `emulate_pad_links.py` prend `--irq <result.log>` en complément
de `--repli`, `--retour`, `--liens`, `--rom` et `--sha256`.
Les deux banques d’identifiants DCB simulées donnent les mêmes résultats.
Le masque B8 de l’archive est conservé sur 32 bits. Les réponses après
écriture, les objets logiciels, le temps et les files de rappels vides
restent des hypothèses distinctes des mots lus sur le portable.

- `_nv024675rm` examine les quatre têtes sous le verrou KDISP +0x32c
  avant la branche VGA. Dans `_nv035233rm`, le traitement du bit 0
  via `_nv035249rm` appelle une première fois `_nv035394rm` avec 9.
  Les compteurs sont mis à jour avant le second appel, qui utilise les
  drapeaux de la tête. Dans la trace émulée, la première valeur écrite
  est 0x02333f81 pour toutes. La seconde vaut 0x02333f81 pour la tête 0
  et 0x00333f81 pour les trois autres.
- Par passe et par banque, 128 préfixes directs couvrent les 16 masques
  logiciels, deux modes de compteur, avec et sans miroir, et les deux
  valeurs du paramètre de service. Ils s’arrêtent au retour de +0x1360
  dans `_nv024537rm`, avant la suite de la reconfiguration.
  Vingt scénarios distincts traitent les délais après un acquittement
  supposé. Les 148 traces concordent avec Rust.
- Pour le chemin géré, `_nv024662rm` passe par `_nv037740rm`,
  `_nv037731rm` et le fournisseur KDISP `_nv040159rm` avant
  `_nv024675rm` si le moteur 2 est sélectionné. Les 28 scénarios
  par passe et par banque donnent 16 traitements et 12 demandes
  encore actives. Le bit global est simulé. Une expiration 0x65
  supprime le dernier passage du service. Un statut zéro peut aussi
  laisser la demande intacte si le bit global ou le bit 20 du résumé
  manque au passage final. Le statut seul ne valide pas la restitution.

### Masques de fermeture du canal Core · collecte terminée

**[Portable, lecture seule]** Ne pas relancer repli, retour, liens, DCB
ou EVO. Le 16 décembre 2026 sous 7.3.9-1-MANJARO, les deux passes de
`~/tmp/gp104-repli bilan` concordent et `REPLI_EXIT=0`. Seul 0x6100b0
vaut 0x80000000 parmi les huit masques. Les cinq mots de détail du
superviseur et 0x616308 sont nuls. Aucun des bits que la fermeture seule
effacerait n’est actif. Aucun arrêt ni retour matériel n’a eu lieu.
**[QEMU TCG]** Le rejeu des mots de l’archive dans un fichier a reproduit
les neuf lignes du lecteur à l’identique.

**[D/E]** `emulate_mask_cycle.py` conserve le contexte entre la sauvegarde
sans VBE, la demande VGA, la création et la destruction d’un canal Core,
l’événement simulé et la restitution. Les fonctions de service, les
descripteurs et les réponses après acquittement restent simulés.
Sur une référence déjà détenue, `_nv022645rm` appelle `_nv050291rm`
pour ajouter puis retirer le bit 3. Le banc contrôle la séquence 1 → 9 → 1.
Le premier et le dernier utilisateur de cet objet restent hors scénario.

- À l’ouverture, +0x2c0 (`_nv023103rm`) demande le OU avec 7 à
  0x6100b8. +0x2a0 (`_nv023114rm`) arme les huit masques.
  +0x298 (`_nv023025rm`) les modifie à la fermeture.
- Pour 0x6100b0, les valeurs simulées sont 0x80000000 → 0x80000307 →
  0x80000000. À 0x6100d0, l’ouverture demande 0x000f00ff à partir
  de zéro et la fermeture efface 0x0007000f. Si tout se relit, le
  résultat vaut 0x000800f0. Une seule des 32 combinaisons de relecture
  des cinq bits supplémentaires rétablit les huit masques du rapport.
  Ce dénombrement ne mesure ni une probabilité ni la persistance réelle.
- Dans chaque banque DCB simulée, les 194 scénarios Rust/Unicorn
  comprennent 32 combinaisons × trois nombres d’expirations × deux
  ordres, plus deux échecs de création avant l’armement. Après les
  192 fermetures, les 21 fiches sont sans référence active et 15 entrées
  de type 6 demeurent occupées. Aucune couche Base ou Overlay n’est
  ajoutée. Les deux écarts VGA de chaque ordre persistent. La demande
  reste en attente après l’échec précoce sans événement injecté.

### Restitution du canal et délais dans 580.178.04

**[D/E]** `emulate_kms_order.py` exécute deux fragments de
`nv-modeset-kernel.o_binary` dans Unicorn. Le transport RM et la
journalisation sont simulés. Deux cas d’entrée et 24 variantes de
fermeture couvrent le comportement suivant.

1. `_nv002625kms` demande la sauvegarde par `VT_SWITCH` (0x00801e01,
   argument 1) avant d’allouer le handle. Une erreur emprunte la sortie
   d’échec.
2. Sur le chemin de `_nv002943kms` étudié, un handle nul à +0x26c
   saute la libération et le contrôle VT. Sinon `_nv003177kms` demande
   FREE. Même après une erreur de FREE, la libération du bit par
   `_nv002953kms` et la mise à zéro du handle précèdent le contrôle VT.
   Huit cas injectent ce type d’erreur. Le banc ne suppose aucune
   propagation automatique du statut interne du canal jusqu’à FREE.
3. `_nv003220kms` envoie l’argument 2 en fermeture normale. Le bit
   0x02 à +0x9a9, posé par `nvKmsSuspend` et retiré par `nvKmsResume`,
   sélectionne l’argument 3. Ce site ne teste pas le statut renvoyé.
4. Côté RM, `_nv022255rm` et `_nv000839rm` traitent 1 et 2 sous
   verrou avec PRE (0x20800a76), VBE conditionnel et POST (0x20800a77)
   sur le chemin complet. Avec 3, seul le service de référence est
   appelé. `emulate_vga.py` vérifie 192 appels de sauvegarde ou de
   restitution et 32 cas de suspension. Le verrou, VBE et le transport
   du contrôle sont simulés.

**[D/E]** Dans `emulate_recovery.py`, les services du superviseur, les
horloges, les références logicielles et les réponses du matériel sont
simulés. Les 18 cas croisent trois états du superviseur avec zéro, une
ou deux expirations Core et deux résultats du dernier contrôle de temps
après l’événement tardif. Les lectures, écritures, retours internes et
références sont vérifiés séparément sur le même contexte émulé.

- `_nv023025rm` lit et modifie huit masques. Dans l’ordre du rapport,
  les bits effacés correspondent à 0x1, 0x1, quatre fois 0x41, 0x307 et
  0x7000f. Sur les quatre têtes, la création du canal n’avait ajouté
  que 0x40. Le modèle Rust et les instructions originales concordent
  sur 280 comparaisons, y compris chaque bit isolé.
- `_nv022816rm` peut renvoyer 0x65 même en voyant l’événement 2
  à la dernière lecture. `_nv023176rm` poursuit alors la fermeture.
  Une première expiration de l’attente Core provoque une correction et
  une seconde attente. Après deux expirations, le statut vaut 0x65.
  `_nv023172rm` efface la fiche logicielle dans les trois cas étudiés.
  Une nouvelle fermeture du même handle ne constitue donc pas une
  procédure de récupération.
- L’attente `_nv024937rm` peut rendre zéro avec la demande encore
  active. Testée isolément, `_nv024658rm` rend 0x10005 sans attente ou
  0x65 à l’expiration. Aucun basculement automatique entre les deux
  fonctions n’est établi. Une livraison tardive injectée après POST
  modifie encore 0x619480 et 0x619e0c. Un second passage ne rejoue
  pas le traitement, même en cas d’expiration juste après la livraison.
  Les trois gardes de réentrée rendent 0xffff. Un contexte où le sommeil
  est interdit donne 0x10005. Avec le bit 8 de GPU +0x908, le service est
  sauté avec un statut nul. Les cinq cas gardent la demande active.

Pour rejouer le rapport privé hors ligne, ajouter `--repli <result.log>`
à la commande de `emulate_pad_links.py` avec `--rom`, `--sha256`,
`--liens` et `--retour`. Les huit masques initiaux alimentent la
comparaison Rust/Unicorn. Les détails et la tête avant acquittement
restent distincts des réponses simulées après acquittement. Sans
`--repli`, les masques initiaux de la fermeture sont supposés nuls.
Aucune de ces comparaisons n’autorise le démarrage du PMU.

### Entrées du retour SOR1 · collecte terminée le 16 décembre 2026

**Ne pas relancer DCB, EVO, liens ou retour.** Le résultat se consulte
avec `~/tmp/gp104-retour bilan` depuis la session normale. Garder les
archives de chaque démarrage. Aucun essai de restitution physique
n’est prêt. La propriété du canal et l’arrêt du balayage restent à prouver.

**Mesures sur le portable.** La lecture autonome sous 7.3.9-1-MANJARO
se termine avec `RETOUR_EXIT=0`. La console simpledrm reste attachée.
Les deux passes de 14 mots complémentaires concordent. Les 21 adresses
communes avec les liens v2 et les 24 communes avec EVO concordent aussi.
Ces ensembles se recoupent. Les collectes ont eu lieu sur des démarrages
distincts. Le 36/36 est celui du module EVO archivé sous 7.3.8-1.
Le lecteur n’a besoin d’aucun module. Ne pas charger cet ancien module
sur le nouveau noyau.

Les quatre lectures de 0x612b00 donnent 0x03d10040. Les deux lectures de
0x61c800 donnent 0x0b000b00. Pour le protocole 9, le champ 17:16 vaut 1
et le champ 25:24 vaut 3, donc la comparaison de `_nv025068rm` attend 1.
Le résultat `SANS_ASSERTION` dépend du maintien de ces entrées après
acquittement. Toutes les valeurs mesurées précèdent cet acquittement.

**[QEMU TCG]** Le lecteur et son courtier sous 7.3.9-1, sur un fichier
sans accès PCI hôte, reproduisent à l’identique les 23 lignes de la
collecte, de `PASSE_LIENS=1` à `RETOUR_PHYSIQUE=NON_TENTE`.

### Rejeu du retour avec les mesures SOR1

**[D/E]** L’option `--retour` de `emulate_pad_links.py` rapproche les
archives et refuse les entrées absentes, contradictoires ou menant à une
assertion SOR1. Le banc exécute la sauvegarde et la restitution console
sans VBE (`_nv057599rm`, `_nv057598rm`) autour de deux ordres possibles
pour PRE et le traitement de l’événement 2. Les étapes partagent les
mêmes mots VGA. Le banc vérifie chaque lecture et chaque écriture et
suit les états logiciels 0 → 2 → 3 → 1 → 0.

Sur l’ELF 580.178.04, `_nv024937rm` attend l’événement.
`_nv024292rm`, `_nv023682rm`, `_nv024491rm`, `_nv024208rm`,
`_nv023679rm` et `_nv024932rm` exécutent les branches sélectionnées
dans Unicorn. L’événement 0x104 au lieu du 0x100 initial, le passage du
contrôle 0x6194e8 de 0x803 à 0x800, les détails d’interruption nuls,
la tête logicielle 0 active et les références sont des hypothèses.
Les services de plateforme, de temps, de notification et de bus sont
simulés. Aucune valeur après acquittement n’a été lue sur la carte.

| Ordre simulé | Écarts finaux parmi les 15 mots VGA suivis |
| --- | --- |
| Événement puis PRE | 0x619494 passe de 0x00f30008 à 0x00f30000 et 0x619e08 de 1 à 0 |
| PRE puis événement | 0x619480 passe de 0x1fdc0100 à 0x1fdc4100 et 0x619e0c de 1 à 0 |

Les deux ordres donnent chacun 288 traces d’événement concordantes entre
Rust et le binaire, dans chacune des deux banques d’identifiants DCB.
Par ordre, les 24 variantes Core sont croisées avec 12 scénarios pour
0x616308. `_nv024342rm` examine les bits 0, 4 et 8. Si le bit 4 est posé,
`_nv025177rm` les conserve depuis la première lecture et reprend les
autres bits de la seconde. Les 192 écritures correspondantes par ordre
sont simulées. Aucune hypothèse sur ce mot ne résout les deux écarts VGA.
Sur 576 traces par banque, 48 utilisent les six mêmes lectures de détail
et de tête que dans repli, en supposant ces mots inchangés après
acquittement. Les autres variantes servent à tester les branches.

Le dernier abandon de référence dans `_nv023011rm` efface uniquement le
bit 0 du port. Sur 48 écritures le mot initial nul reste nul. Sur 48
autres le bit 31 injecté reste posé. Les neuf ports mesurés dans EVO
valaient zéro. Les cas « occupé » du banc historique provenaient de
ses entrées synthétiques.

**Contrôles négatifs.** Sans événement, avec ou sans tour d’attente
supplémentaire, ou avec l’événement et 0x803 maintenu, l’expiration
0x65 renvoie zéro à l’appelant et laisse la demande +0x192e active.
Dans la branche +0x1f10, la demande peut être effacée sans entrée dans
`_nv023679rm`. Ce dernier test s’arrête juste après l’effacement.
Le banc vérifie donc l’entrée, les accès, la sortie et les états finaux.
L’ordre effectif, la transition du contrôle VGA et la récupération de
la console restent à établir avant un essai d’arrêt. La réutilisation
de VRAM et le démarrage du PMU restent bloqués.

### Routage des liens v2 · collecte terminée

**Mesures sur le portable.** Les deux passes concordent. Les liens
A, B, C, E, F et G valent 0x800. D vaut 0x732, soit SOR 1/B. Les deux
vues SOR1 donnent 0x901, le premier masque VGA vaut 1, les trois autres
valent zéro. 0x61c804 vaut 1 et 0x61c984 vaut zéro. 0x61c980 n’a pas
été lu. `~/tmp/gp104-liens bilan` conserve ce résultat.

La première version du lecteur cherchait la version EVO dans le
sélecteur de classe à 0x61000c. L’essai initial s’est arrêté avant le
relevé des liens et n’a enregistré aucune valeur de profil. Le rejet
a été reproduit dans QEMU à partir des entrées EVO archivées. La commande
`essai` est retirée. Le lecteur v2 conserve les trois contrôles et les
seuils d’origine. Il vérifie la version à 0x610018 (HW_SYS_CAP). En cas
de divergence, le bilan précise la passe, l’adresse, la valeur attendue
et la valeur lue. Le premier écart arrête la collecte.

Le lecteur v2 a vérifié les deux profils EVO avant la collecte.
Il ne charge aucun module. Après vérification du mode texte, de la carte
sans pilote lié, de D0, de la console et du décodage mémoire PCI, sudo
ouvre uniquement `resource0` en lecture seule. Le processus abandonne ses
privilèges avant de lancer le lecteur Rust. Sept pages fixes sont mappées
en lecture seule via [sysfs PCI](https://docs.kernel.org/PCI/sysfs-pci.html).
Chaque passe lit au plus 25 mots de 32 bits. Les deux passes sont séparées
de 50 ms. Les entrées conditionnelles du résolveur SOR1/B sont relevées
uniquement si le routage et les deux vues SOR concordent avec ce profil.

- `ROUTAGE=D_VERS_SOR1_B_TETE0` exige deux relevés identiques, le lien D
  seul associé à SOR1/B, les deux banques SOR conformes, le mot de
  puissance SOR1 égal à 1 et les masques VGA attendus.
- `VARIABLE`, un sélecteur invalide, un autre lien ou un autre contexte
  exigent d’examiner les mots bruts. `LIENS_EXIT=0` indique une collecte
  complète, quel que soit le routage.
- Ces lectures ne prouvent ni la propriété du canal EVO, ni la réussite
  du résolveur logiciel, ni la possibilité d’éteindre puis de restaurer la
  dalle. Aucune écriture de registre, de VRAM ou de firmware.

### DCB · collecte terminée

La copie vidéo du portable contient une DCB 4.1 avec quatre entrées
et trois connecteurs. La ligne 0 est la dalle DisplayPort interne
(type de connecteur 0x47). Les lignes 1 et 2 partagent le connecteur
0x46. La ligne 3 correspond au connecteur 0x61. Selon la
[spécification NVIDIA DCB 4.1](https://nvidia.github.io/open-gpu-doc/DCB/DCB-4.x-Specification.html),
le masque OR désigne ici les blocs de broches physiques. OR=2 indique
le bloc 1. Le lien 2 de ce bloc donne D, le lien 1 donne C. Le numéro
du SOR actif dépend du routage programmé.

**[D/E] Vérification hors ligne.** `emulate_pad_links.py` rejoue les
instructions de 580.178.04 sur la copie privée fournie comme données
non exécutables. `_nv000055rm` lit la version 0x41 et active le champ
+0x1916 de l’objet d’affichage. `_nv000057rm` prépare quatre entrées.
Le banc exécute `_nv021797rm` jusqu’à son retour pour les quatre
entrées. Les masques de broches sont 8, 4, 4 et 16. Les deux lignes
du connecteur externe partagent C. Les services de plateforme, les
capacités I²C, le propriétaire GPU, les allocations et trois services
d’initialisation sont simulés. Le banc s’arrête au retour de l’interpréteur
dans `_nv000057rm`. Les identifiants sont propres au modèle.

Avec le rapport v2, `_nv025025rm` affecte SOR 1/B à la ligne 0 seule.
`_nv025055rm` confirme l’identifiant. Pour les masques VGA mesurés,
`_nv025057rm` et `_nv024456rm` conservent cet identifiant lorsque les
quatre bits bas à 0x61c984 valent zéro. Il n’y a alors ni lecture de
0x61c980, ni appel à `_nv022969rm`. Le banc vérifie 44 champs par
passe, avec une banque d’identifiants vide puis préoccupée.

**[D/E] Restitution simulée.** Le bloc de sauvegarde de `_nv024906rm`
appelle `_nv024560rm` une seule fois si +0x1916 est actif et +0x197c
nul. Pour l’objet fourni, `_nv024078rm` passe par `_nv024499rm` si
+0x190a est nul, +0x1916 et +0x197c actifs et GPU+0x69e4 égal à 4.
Ces états logiciels sont injectés. Les sept mots de 32 bits sont réémis
dans l’ordre. La réaffectation ne relit que C, D et E. Le banc contrôle
en plus les sept mots d’une mémoire simulée. Aucun de ces chemins
n’est exposé au lecteur matériel.

**[D/E] Retour VGA avec les quatre lignes.** Les archives EVO, ROM et
liens proviennent de démarrages différents. Le banc compare les champs
communs et suppose les réponses EVO inchangées. Il appelle directement
`_nv023679rm` sur des références de canal simulées. La ligne 0 atteint
`_nv025068rm` et la méthode SOR1 de `_nv022409rm`. Cette dernière lit
0x61c804 et donne 2 dans ce modèle. Le banc historique d’une seule
sortie utilise un service synthétique de valeur 3.

Pour le protocole 9, `_nv056948rm` et `_nv056946rm` lisent 0x612b00.
Le champ 17:16 de la seconde lecture est comparé à 1 si les bits
25:24 de 0x61c800, obtenus via `_nv056935rm` et `_nv056934rm`, sont
non nuls. Sinon il est comparé à 0. Les 16 combinaisons et 24 variantes
de références donnent 384 cas par banque. 288 produisent une assertion
dont le retour est simulé. Le masque VGA de la tête 0 revient à 1.
Le sélecteur VGA 0x2e passe de 0x1fdc0100 à 0x1fdc4100. Dans 64 cas,
le dernier mot demandé au port Core conserve son bit occupé. Ces
effectifs décrivent la matrice du test. Ils ne mesurent aucune probabilité
de réussite sur le portable.

**[QEMU TCG]** Sur un fichier sans périphérique hôte, la v2 reproduit
les deux passes sous 7.3.8. Le nouveau lecteur et le courtier ont été
testés sous 7.3.8 et 7.3.9. Les trois résultats de comparaison et le
refus d’un lien D à 0x12 ont été vérifiés sous 7.3.9. Cette valeur aurait
le même routage que 0x732 mais perd des bits de sauvegarde.

Le banc vérifie d’abord les adresses lues par les méthodes GP104
`_nv024198rm` (HW_SYS_CAP), `_nv023865rm` (classe) et `_nv024220rm`
(SYS_CAP), avec un service de plateforme simulé.
Le HAL GP104 `_nv024235rm` renvoie sept liens. `_nv024560rm` relève
leurs sélecteurs à partir de 0x612308 par pas de 0x80. Le banc compare
le lecteur Rust à `_nv024877rm`, `_nv024921rm`, `_nv023486rm` et
`_nv023297rm` sur 448 entrées. Les 308 cas hors plage sont signalés
explicitement, y compris lorsque le retour simulé d’une assertion du
pilote d’origine donnerait zéro.

Pour reproduire le contrôle hors ligne, depuis la racine du dépôt et
dans l’environnement des oracles 580, utiliser les commandes suivantes.
Le rejeu DCB exige la copie vidéo privée, son empreinte connue,
le rapport liens v2 dans `$LIENS` et l’archive EVO du banc. Pour les
deux dernières commandes, `$RETOUR` désigne le fichier `result.log`
privé du lecteur de retour.

```sh
out=target/gp104-laboratory/evidence/retour
mkdir -p "$out"
rustc --edition 2024 -Dwarnings --test tools/gp104/pad_links.rs -o "$out/tests"
"$out/tests"
rustc --edition 2024 -Dwarnings -C target-feature=+crt-static -C opt-level=2 tools/gp104/pad_links.rs -o "$out/pad-links"
"$REA_PYTHON" -EsB tools/gp104/emulate_pad_links.py
test -n "$ROM" && test -n "$SHA256" && test -n "$LIENS"
"$REA_PYTHON" -EsB tools/gp104/emulate_pad_links.py --rom "$ROM" --sha256 "$SHA256" --liens "$LIENS"
"$REA_PYTHON" -EsB tools/gp104/emulate_pad_links.py --rom "$ROM" --sha256 "$SHA256" --liens "$LIENS" --occupied
test -n "$RETOUR"
"$REA_PYTHON" -EsB tools/gp104/emulate_pad_links.py --rom "$ROM" --sha256 "$SHA256" --liens "$LIENS" --retour "$RETOUR"
"$REA_PYTHON" -EsB tools/gp104/emulate_pad_links.py --rom "$ROM" --sha256 "$SHA256" --liens "$LIENS" --retour "$RETOUR" --occupied
```

### Rappel de la collecte DCB passée, à ne pas répéter

Cet essai indépendant laisse la console attachée. Il ne lance aucune
phase de validation ou de reprise du module. Le reçu EVO et le lien
`target/gp104-laboratory/last` restent inchangés.

Le résultat reste accessible par `~/tmp/gp104-dcb bilan` en session normale.

Le lanceur vérifie le démarrage, la console active, l’identité PCI,
l’absence de pilote lié et le drapeau de carte VGA principale. Sur le
noyau local 7.3.8-1-MANJARO, `pci_fixup_video.cold` établit la ressource
6 à 0xc0000–0xdffff avec les drapeaux 0x212. Cette enveloppe de 128 Kio
ne donne pas la longueur utile. La lecture se limite à l’unique plage
`Video ROM` de `/proc/iomem` commençant à 0xc0000, sans chevauchement.
Seules les commandes système pour la carte mémoire et la lecture bornée
de `/dev/mem` utilisent sudo. Aucun accès à l’attribut PCI `rom`, aux
BAR ou aux périphériques NVIDIA. Aucun code du BIOS n’est exécuté.

Chaque collecte confirmée utilise un nouveau dossier privé sous
`~/.local/share/nvdriver-gp104/dcb/`. Seule une image vidéo avec
signature PCIR NVIDIA et taille déclarée dans la plage peut être conservée
sous `video.rom`. Garder la copie locale. Le bilan suffit à partager.
L’outil `python3 -B tools/gp104/prepare_dcb.py` compile et teste le
décodeur hors ligne. Il réutilise `rom_dcb_factory::legacy_offset`,
`rom_dcb::parse_header` et `BoardOutputs::enumerate` du pilote Rust.

- `DCB_LECTURE=LISIBLE` indique une table décodée, un identifiant
  PCIR concordant, une longueur cohérente et une somme de contrôle nulle.
  `A_VERIFIER` conserve un relevé diagnostic si un de ces contrôles échoue.
  `REFUSEE` signale une image ou une table inexploitable.
- `DCB_LIGNE_*` conserve les indices d’origine, y compris après une
  ligne ignorée. `DCB_DP_TETE0_OR2` liste les lignes DP internes à la
  puce dont le masque autorise la tête 0 avec OR égal à 2. C’est un
  filtre sur les entrées brutes. Ni l’objet logiciel actif, ni le câblage
  réel du portable ne sont établis par cette liste.
- `DCB_EXIT=0` indique la fin de la collecte. La propriété du canal,
  l’arrêt physique, la restauration et la disponibilité de la VRAM
  restent à établir avant le démarrage du PMU.

**[D/E] Chemins du pilote 580.178.04.** Sur la liaison GP104 simulée,
DCB+0x12d est nul et +0x100 pointe vers `_nv021800rm`, qui lit le
pointeur 16 bits à 0x36. Le banc `emulate_sor1_objects.py` passe par
la branche type 6 de `_nv021797rm`, la fabrique `_nv022970rm` et
l’intégralité de `_nv049182rm` dans le profil choisi. L’allocateur,
deux services d’initialisation et les identifiants sont simulés.
Sur 240 paires, 120 réemploient le premier objet par égalité d’identifiant.
Dans 60 de ces cas, l’échec injecté pour la deuxième allocation produit
une assertion simulée, puis `_nv022967rm` peut retourner zéro. Les deux lignes DP préparées à partir de la copie du portable
ont des identifiants distincts dans les deux scénarios ci-dessus.

Dans la boucle de `_nv024937rm`, la lecture 0x100 de 0x6100ac conduit
à l’indice 3 et saute l’appel de `_nv023682rm`. Avec l’événement 2
injecté, la lecture 0x803 de 0x6194e8 écarte encore le retour +0x13c0.
Le banc compare huit variantes, intercepte les services intermédiaires
et s’arrête avant l’appel. La restauration UNIX suit PRE, l’éventuel
appel VBE puis POST sur son chemin complet. L’ordre relatif avec un
futur événement reste inconnu.

### Collecte EVO du 15 décembre 2026 terminée

**Ne pas relancer EVO.** Le rapport `run-hrfXf9md` du module
`ca3d41b7` a passé les 36 contrôles. Les deux sorties valent zéro.
`~/tmp/gp104-evo bilan` consulte les résultats et
`~/tmp/gp104-evo rejouer` les vérifie hors ligne.

**Mesures sur le portable.** La tête 0 continue de balayer sur SOR 1
après le retrait du framebuffer et la vidange PCI. Les deux captures
concordent. Les 17 contrôles ont leur bit 0 à zéro et les neuf ports
valent zéro. Le sélecteur vaut 0280 pour une IP 0208. La propriété
du canal et des listes reste inconnue. La collecte n’a commandé
aucune fermeture, restauration, écriture VRAM ou activation du PMU.

**[D/E] Écart VGA_17.** Le rapport conserve la comparaison avec le
banc initial qui supposait le bit 15 à un. Les quatre lectures de
0x619498 valent zéro. Le banc de fermeture utilise maintenant les mots
complets des deux passages, dont 0x00021a04 pour 0x612018 sur le chemin
qui consulte ce registre. Les anciens rapports sans extension EVO ne
fournissent pas ces entrées. Le rejeu du retour les exige toutes.

**[D/E] Origine de la différence.** Le POST de sauvegarde passe par
`_nv021766rm`, `_nv021778rm` et `_nv060348rm`. Avec la configuration
simulée à zéro, 0x619498 passe de zéro à 0x8000. La fermeture ou le PRE
de restitution via `_nv021767rm` et `_nv060349rm` remet le bit 15 à zéro.
Le banc vérifie 128 cas de configuration et de mots initiaux. Cette
transition explique la différence de phase du premier modèle.

Dans le profil émulé, `_nv023176rm` appelle les deux accesseurs
0x17 et 0x2e même après la dernière expiration. Les deux lectures du
mot peuvent différer. L’octet modifié vient de la première et les
autres octets de la seconde. La comparaison englobe 64 variantes
synthétiques et 180 fermetures dont 49 expirations finales.

Dans les 408 scénarios de retour isolé, `_nv023679rm` demande
0x1fdc4100 pour le mot 0x619480, mesuré à 0x1fdc0100 avant
acquittement. Le bit 14 est à un dans la demande. Le chemin PRE de
`_nv057599rm` demande séparément sa remise à zéro. L’ordre réel,
les réponses après acquittement et le retour visible de la console
restent à établir. Ces cas simulés ne permettent aucune libération de VRAM.

Chaque passage conserve les 310 mots SOR1 puis ajoute 32 mots.
Les 17 contrôles et les neuf ports sont encadrés par le sélecteur de
classe, le mot de comptage des têtes et le mot VGA du sélecteur 0x17.
Le rapport vérifie aussi le Core, les plans et le port zéro contre leurs
autres lectures. Le rejeu refuse les mots absents ou ajoutés et les
champs EVO contradictoires. Les commandes `~/tmp/gp104-evo status` et
`~/tmp/gp104-evo rejouer` lisent respectivement le journal et les
données sauvegardées de cette nouvelle copie.

| Champ | Interprétation |
|---|---|
| `EVO_CAPTURE` | STABLE requiert deux passages identiques, des relectures cohérentes et un contexte SOR1 stable. Sinon le modèle reste indéterminé. |
| `EVO_SELECTEUR_1`, `EVO_SELECTEUR_2` | Mot brut de 0x61000c. Le test de classe 9870 vise 0280, distinct de la version 0208 de l’affichage. |
| `EVO_CLASSE_9870_SANS_OPTION` | Branche de `_nv024775rm` sur un contexte neuf, avec 0280 admis dans la liste logicielle et sans forçage. Le masque est 0x0100ffff. Les bits 31 et 30 sont publiés séparément. |
| `EVO_MASQUES_1`, `EVO_MASQUES_2` | Bit 0 des contrôles par indice logiciel, bits 0 et 31 des ports de méthode. Un bit à zéro ne démontre ni l’absence d’une référence logicielle ni l’arrêt du balayage. |
| `EVO_ECARTS_MODELE` | Écarts observables avec les hypothèses du banc. Le nombre de têtes suppose le chemin de lecture de `_nv024227rm`. Aucun résultat de cette comparaison n’autorise la réutilisation de la VRAM. |

**[D/E] Contrôles sur CPU.** `_nv023267rm` refuse les indices 9 à 12
avec 0x21. `_nv040093rm` donne les indices inverses. `_nv023280rm`
mappe les autres indices sur 17 contrôles contigus. Parmi ces indices,
seuls 0 à 8 ont aussi un port accepté par `_nv023356rm`. Le banc
`emulate_evo.py` compare les lectures avec les instructions de
580.178.04. Une fiche active et un bit 0 éteint entraînent un diagnostic
de `_nv023824rm`, qui renvoie encore vrai. Une prise simulée avec un
compteur initial nul peut effacer à la restitution un bit 0 déjà posé.
Ces comportements excluent de déduire le propriétaire du seul mot lu.

**[D/E] Association des sorties.** Sur le profil VGA 0001,0000,0000,0000,
`emulate_sor1_rows.py` exécute la lecture d’une ligne préparée dans
`_nv021797rm`, la recherche de l’objet par `_nv022967rm` et le début
de `_nv049182rm` jusqu’au premier contrôle de classe. L’objet existe
par hypothèse et le constructeur `_nv022970rm` est simulé. Le banc
réutilise séparément ces indices dans `_nv025057rm`. Aucune ROM n’est lue.

Le masque cumulé de l’objet peut garder le bit de tête 0 alors que
la dernière ligne a remplacé son indice par 0x7f. Le décalage x86
produit alors 0x80000000, hors des 16 bits du sélecteur VGA. Sur
225 cas simulés de réutilisation, 105 conduisent à cette situation et
120 à un autre indice. Ces effectifs décrivent la couverture du banc.
La topologie effective reste inconnue. Vérifier la correspondance dans
les deux sens avant de conclure qu’une sortie est restituable.

### Collecte SOR1 du 15 décembre 2026 terminée

**Ne pas relancer cet essai.** Le rapport `run-EbNM8Q74` a été obtenu
avec le module `2d9ca9db` pour 7.3.8-1-MANJARO. Le contrôle 36/36 est
passé et les deux codes de sortie valent zéro. Pour consulter cette
tentative, utiliser `~/tmp/gp104-sor1 bilan`, `~/tmp/gp104-sor1 status`
ou `~/tmp/gp104-sor1 rejouer` pour l’analyse hors ligne.

Sur le portable, les deux captures de 310 mots sont identiques. La tête
0 reste associée à SOR 1 dans les deux fenêtres (0x901). Les huit
positions successives de la ligne de balayage sont 1057, 1060, 14, 17,
180, 185, 695 et 700. Le balayage se poursuit après la vidange PCIe.
Les quatre lectures de 0x61c804 donnent 1. La décision SKIP concerne
uniquement la demande de préparation électrique si le service est actif.
Aucune commande de retrait, restauration de console, écriture VRAM ou
activation de firmware n’a été tentée.

**[D/E] Recherche de la sortie avant la capture.** Sur le chemin simulé
de `_nv024537rm`, la préparation du contexte `_nv025057rm` précède
`_nv024424rm`. Le HAL GP104 de la table des sorties du BIOS (DCB) appelle
`_nv021805rm`. Les sélecteurs 0x24 et 0x23 donnent ici les masques
0001, 0000, 0000, 0000. Le premier bit désigne l’entrée 0 de la table
logicielle. La correspondance avec un objet est ensuite vérifiée par
`_nv023483rm`. Ni cette table ni le type de cet objet n’ont été lus sur
le matériel. La position du bit ne donne pas le numéro du connecteur.

Le banc `tools/gp104/emulate_sor1_dcb.py` compare le décodage de
65 536 masques aux instructions de référence sur une table synthétique.
Le rejeu du profil observé exerce sept variantes avec et sans objet
résolu, y compris un échec du résolveur de `_nv024456rm`. Les valeurs
de liaison et le résultat de `_nv022969rm` sont simulés. Le code de
référence peut conserver un identifiant non nul après cette erreur.
Le banc conserve séparément l’échec. La préparation du masque de
`_nv052478rm` est exécutée jusqu’à `_nv037739rm`, dont les effets
restent simulés.

Dans les deux hypothèses sur le drapeau logiciel +0x378, les 81
combinaisons d’attente VGA et des trois méthodes donnent la même suite
de demandes de retrait pour les sept variantes. Dans 96 des 1 134
scénarios, aucune des quatre attentes n’expire, mais la sortie ne peut
être confirmée. Le modèle garde alors la VRAM indisponible. Le test
ne prouve ni la restauration physique de la console, ni la propriété
du canal ou des listes d’exécution.

**[D/E] Propriété du canal et retour de console.** Le rejeu SOR1
vérifie aussi les deux séries de neuf contrôles, Core à 0x48070088,
quatre Base et quatre Overlay à 0x40000088. Si un mot manque ou change,
le banc de retour ne s’exécute pas. Les 880 cas de
`tools/gp104/emulate_sor1_return.py` comparent les instructions x86
de 580.178.04 et le modèle Rust. Les mesures précèdent l’acquittement.
Les objets, les identifiants, les états ultérieurs et les services de
plateforme sont simulés. Seule la série de 33 cycles partage son
contexte logiciel entre les réouvertures.

| Chemin émulé | Résultat et limite |
|---|---|
| Sélection de classe, 6 cas | Pour 9870, `_nv040153rm` sélectionne 0280 parmi les valeurs proposées. Dans trois cas, une attente de `_nv024775rm` expire alors que le contexte est marqué prêt et que l’appelant rend zéro. La valeur de 0x61000c est simulée. |
| Construction et fermeture, 25 cas | `_nv023747rm` initialise 21 fiches et 32 entrées. Après une création Core 987d par `_nv022648rm`, chacun des 20 autres canaux marqué actif isolément bloque la fermeture. Deux cas échouent à la création. Dans les trois cas sans autre canal actif, la fermeture isolée laisse 15 des 16 entrées logicielles créées, y compris si elle rend zéro. |
| Réouvertures, 33 cycles | Sur un GPU simulé, `_nv040067rm` et `_nv040147rm` parcourent les chemins de création et de fermeture du Core. La première entrée de type 6 qui correspond est prioritaire sur toute entrée libre. Du 18ᵉ au 32ᵉ cycle, 120 paires sont omises au total malgré un retour à zéro. Le cycle 33 repart de l’entrée 0. |
| Contrôle d’identité, 24 cas | `_nv023150rm` peut ignorer une fiche inactive. Sur une fiche active, certains drapeaux donnent 0x40 avant la comparaison de l’identifiant, qui peut donner 0x39. Une référence au port de méthode ne prouve pas cette identité. |
| Fermeture isolée, 384 cas | Sur une table réduite à une entrée, les cas négatifs couvrent les deux identifiants, un lien artificiel, les références et les délais. Dans 48 cas, `_nv023172rm` efface la fiche après une expiration finale de `_nv023176rm`. Dans 30 autres, le retour vaut zéro malgré une table pleine. |
| Retour VGA, 408 cas | Le banc prépare les deux couches, puis exécute `_nv023679rm` directement avec les sélecteurs de `_nv025057rm`. Pour 16 positions de bit et une table vide, 384 cas sur 408 redonnent un sélecteur différent du relevé. Dans 68 cas, le bit occupé du port subsiste après la restitution de sa dernière référence. |

Ces nombres décrivent le choix des scénarios. Ils ne mesurent aucune
fréquence de panne sur le portable. Les 15 entrées restantes dans ce
chemin isolé ne prouvent pas que le matériel utilise encore ces entrées.
La persistance du contexte entre les réouvertures est une hypothèse.
L’objet de sortie choisi par le firmware reste inconnu. Le banc exerce pour chaque
cas le refus du planificateur de VRAM sur le critère de détachement de
l’affichage, avec un témoin positif fictif distinct. Aucun chemin
d’écriture sur le portable n’a été ajouté.

**Entrées de récupération.** Pour chaque passage, le module vérifie
le profil 0208 à quatre têtes, la paire de mots 0x901 et le contrôle
du canal à zéro. Si ces conditions tiennent, il ajoute 310 lectures.
Deux lectures du prédicat de préparation de SOR 1 encadrent les 288
lectures de la capture. Les 20 autres portent sur la console. Un défaut
de lecture interrompt la collecte. Un profil différent ne doit jamais
être complété avec des données d’un autre essai.

| Champ | Interprétation |
|---|---|
| `SOR1_SNAPSHOTS`, `SOR1_CAPTURE` | Deux passages concordants donnent STABLE. Une variation, une capture partielle ou un profil différent empêchent de conclure à la stabilité. |
| `SOR1_POWER_1`, `SOR1_POWER_2` | Mots avant et après la capture. Le bit 31 apparaît séparément dans SOR1_BUSY. |
| `SOR1_PREPARE_IF_ENABLED_1` et `_2` | Si le service logiciel est actif, SKIP évite la demande, WAIT passe d’abord par une attente et REQUEST arrive directement à la demande dans le modèle. Le drapeau logiciel reste inconnu. |
| `SOR1_CONTEXT_1` et `_2` | Deux mots par fenêtre, contrôle de SOR 1 et champ complémentaire à +0x10. |
| `SOR1_CONSOLE_1` et `_2` | Trois champs de sauvegarde VGA par tête. Les doublons sont contrôlés, y compris les deux lectures de chaque mot partagé. |
| `SOR1_RESTORE=NON_TESTEE` | Aucun rétablissement physique de la console. Une réponse normale du pilote ou une ligne de balayage immobile ne suffit pas à autoriser la VRAM. |

**[D/E] Vérification hors ligne.** `tools/gp104/emulate_sor1.py` compare
les instructions originales à un modèle Rust. Les 729 scénarios font
varier indépendamment la libération VGA, les deux attentes de préparation
et les trois méthodes de la tête 0. Le pilote de référence peut poursuivre
après une expiration. Le modèle de protection retient tous les échecs et
refuse de rendre la VRAM au planificateur, même en cas de retour apparent
de la console. Les services de plateforme, les réponses matérielles et
l’acquittement restent simulés. Dans 422 des 729 scénarios, la dernière
méthode réussit après une expiration antérieure. Le code de retour final
ne suffit donc pas pour autoriser la récupération de mémoire.

Si les deux passages concordent et que le profil complet est reconnu,
le rejeu compare les 288 lectures de chaque capture aux instructions
de référence. Pour chaque hypothèse sur le drapeau logiciel, il teste
567 scénarios sur le profil SOR1 ci-dessus, ou les neuf scénarios
généraux sur les autres valeurs prises en charge. Le contrôle des réservations utilise
les entrées des deux fenêtres et de la console. Les états après demande
restent simulés. Conserver les deux passages et le verdict initial même en
cas de variation. Ne jamais utiliser un relevé comme une suite de commandes
de restauration.

### Collecte ROUTES du 15 décembre 2026 terminée

L’essai run-yYFKmavN a identifié la tête 0 sur SOR 1 en DisplayPort B
avec 0x901 aux quatre paires de lectures. La tête continue de balayer.
Le connecteur physique reste inconnu. Conserver la copie ROUTES, son
reçu et son journal. Ne pas répéter cette collecte.

Le relevé encadre chacun des deux passages de lecture des surfaces. Il
ajoute quatre groupes de 16 mots. Il ne soumet aucune méthode, ne
modifie aucun registre VGA et n’acquitte aucune interruption. Il
n’écrit pas en VRAM et ne démarre aucun firmware.

| Champ | Lecture |
|---|---|
| `ROUTES_1` à `ROUTES_4` | Sept paires de masques hexadécimaux. Dans chaque paire, le premier vient de la fenêtre `0x660000`, le second de `0x640000`. Les décalages successifs sont `200 220 240 260 300 320 340` en hexadécimal. Le bit de rang h correspond à la tête h. |
| `ROUTES_TETE_0` | Indices des sorties portant le bit de tête 0 dans les deux fenêtres, ou `AUCUN_BIT`, `VUES_DIVERGENTES`, `MASQUES_VARIABLES`. Des variations de routage d’autres têtes rendent aussi le relevé instable. |
| `ROUTES_TETE_0_660` et `ROUTES_TETE_0_640` | Le bit de rang i indique que la sortie i porte le bit 0. Un masque variable rend cette synthèse indéterminée. Les indices ne désignent pas des connecteurs physiques. |
| `ROUTES_MASQUES`, `ROUTES_MOTS` et `ROUTES_VUES` | Stabilité des quatre séries de masques, stabilité des mots de routage complets et accord des masques entre fenêtres. Une variation des bits hauts peut laisser les masques identiques. |
| `ROUTES_CANAL_1` à `ROUTES_CANAL_4` | Contrôle du canal 0 et interruption brute. Les bits 0 et 31 sont relevés sans acquisition, attente ni écriture. |
| `ROUTES_TRANSITION=NON_TESTEE` | Une sortie absente des masques peut coïncider avec un balayage hérité. Aucun champ ne prouve l’arrêt ou la propriété de la VRAM. |

**[D/E] Vérification.** Le rejeu fait exécuter les accesseurs de la
version 580 pour les 56 mots de routage. Pour chaque sortie et chaque
tête, il vérifie en émulation la sélection de la première fenêtre et
la préservation des autres bits. Les 112 chemins sont interceptés à
l’entrée de la soumission de méthode. Un masque stable et non nul dans
la première fenêtre donne les sorties que cette fonction examinerait
pour la tête 0 si l’état persistait. Une divergence des vues demande
une analyse avant toute écriture. Aucune valeur d’un démarrage précédent
ne constitue une sauvegarde de restauration.

### Collecte CRTC du 15 décembre 2026 terminée

Conserver le rapport original dans la copie CRTC. Les commandes
`~/tmp/gp104-crtc status` et `~/tmp/gp104-crtc rejouer` le relisent
hors ligne. Ne pas répéter cet essai ni modifier GRUB.

**Observation sur le portable.** La validation a atteint 36/36.
Les 504 notes correspondent au rapport. Après le retrait de simpledrm
et la vidange PCIe, seule la tête 0 continue de balayer. Ses lignes
successives sont 82, 85, 91, 94, 163, 168, 587 et 592. Sur les quatre
relevés, le bit 7 vaut zéro, le champ global vaut 3 et les champs
par tête valent `3d,00,00,00`. Le Core conserve `0x48070088`.
Le traitement direct appellerait le service de la tête 0 si ces champs
persistaient après acquittement. Le rapport ne mesure aucun routage.

**[D/E] Chemin de la tête 0.** Le rejeu des accesseurs de
`_nv023755rm` sur les quatre lectures de `0x612004` donne 0, 4 et 3
objets dans les familles successives de `_nv035174rm`. Ces limites ne
comptent pas les écrans. Les sept lectures de routage de `_nv056811rm`
et `_nv051386rm` sélectionnent les sorties par le bit de tête. Le banc
`tools/gp104/emulate_vga_release.py` compare le code x86 et le modèle
Rust sur les 128 combinaisons de ces sept bits, avec ou sans référence
préalable au canal. Il simule une réponse immédiate, une réponse
après attente ou une expiration. Il suppose les champs inchangés après
acquittement et conserve des services de plateforme et de reconfiguration
simulés. Aucune autre source d’interruption n’intervient.

Dans la copie de routage, ces mêmes cas exécutent en plus la préparation
`_nv024849rm` avec deux sorties disponibles artificiellement. Les attentes
avant et après écriture expirent chacune dans 384 cas. Après expiration
de la première, la fonction tente encore l’écriture en mémoire simulée.
Le retour d’erreur à son appelant n’empêche pas la suite de ce traitement.
La remise à zéro de quatre champs par `_nv023797rm` et le contexte
renvoyé par `_nv023325rm` sont aussi vérifiés.

Les 768 cas supplémentaires vérifient 4 224 commandes, dont 1 408 expirent
en simulation. Après une expiration de la méthode `0x52c`, `_nv035129rm`
tente encore `0x530`. `_nv023011rm` ne retire le bit de contrôle que
lorsque le nombre de références revient à zéro. Ni la fin du traitement
ni cette décrémentation ne prouvent un arrêt. La réutilisation de la VRAM
et le démarrage du PMU restent refusés.

**Interprétation des champs sur EVO 0208.** L’échantillonnage de la sonde
ne commande ni acquittement, ni changement de mode vidéo, ni arrêt de
moteur. Il ne modifie aucun registre VGA et n’écrit pas en VRAM.
Le PMU n’est ni réinitialisé ni démarré.

| Champ | Sens et limites |
|---|---|
| `VGA_CRTC_1` à `VGA_CRTC_4` | Bit 7 de `0x619494`, bits 9 et 8 de `0x61949c`, bits 14 à 8 des quatre mots `0x619e00 + 16 × tête`. Les valeurs par tête sont des champs VGA, leur présence ne démontre aucun balayage. |
| `VGA_HYPOTHESE_AVANT_ACQUITTEMENT` | Pour quatre relevés bruts identiques, priorité 3, masque 1 et bits de contrôle 1/1, `DIRECT` ou `RAPPEL` indique la branche possible si le bit 7 persiste jusqu’au service. `VARIABLE` ou `HORS_SCENARIO` interdit cette conclusion. |
| `VGA_TRANSITION=NON_TESTEE` | Même une hypothèse stable ne confirme ni l’exécution du service, ni le changement d’état, ni la récupération. Le refus de réutiliser la VRAM subsiste. |

**[D/E] Vérification.** Le rejeu réutilise chaque mot lu pour comparer
les 31 champs de chaque relevé aux accesseurs de `_nv060364rm`. Les
124 comparaisons reposent sur 24 nouvelles lectures matérielles au total.
Le test synthétique balaie séparément les 192 positions de bits des six
mots. Dans le simulateur de reprise, le bloc de `_nv024675rm` commence
à +0x2cd après la sélection de la source d’interruption et la section
verrouillée. Il se termine à +0x34d avant les autres services. Le pilote
utilise la même valeur pour les deux accesseurs de priorité et de masque,
puis la relit indépendamment dans `_nv024494rm`. L’activation de cette
source et l’ordonnancement réels restent inconnus.

**[E] Récupération et mémoire.** `tools/gp104/emulate_vga_console.py`
enchaîne les contrôles PRE et POST de sauvegarde puis de restauration
sur les 16 masques de têtes, avec des services de plateforme, de polices
et de routage simulés. Le code original manipule une banque de registres
en mémoire. Sur 192 cycles, 64 injectent une réponse négative de changement
de mode VBE. Dans ces 64 cas, `_nv057598rm` retourne zéro et efface
l’indicateur de sauvegarde, sans rétablir les quatre octets modifiés du
registre simulé `0x61940c`. En cas de succès VBE simulé, il les rétablit.
La récupération sur la carte reste à démontrer. Les relevés d’un démarrage
antérieur ne peuvent pas servir de sauvegarde pour un autre démarrage.

Le contre-exemple Rust `emulate_vga_guard.rs` utilise le planificateur du
projet pour tester l’hypothèse d’une console locale de `0x7f0000` octets
à partir de zéro. Déclarer les réservations d’affichage vides au lieu
d’inconnues laisserait 8 060 928 octets de cette console hypothétique
dans la plage utilisateur, malgré la marge VGA de 256 Kio. Exclure cette
seule console laisserait encore le point `0x20e0000` dans cette plage.
Le planificateur refuse bien un inventaire d’affichage inconnu. Dix
configurations artificielles vérifient les exclusions dans les deux
ordres de présentation. Aucune taille n’est attribuée à la zone de
travail réelle et aucune plage physique n’est proposée.

### Essai terminé le 15 décembre 2026 · console vidéo héritée

**Ne pas relancer l’essai VGA.** Le module `bad1f8cf` et le collecteur
`d08a3247` ont terminé avec `LIVE=PASS VALIDATION=36/36`,
`LAB_EXIT=0 PHASE=after` et `LAUNCH_EXIT=0`. Sur le même démarrage,
les 480 notes du noyau reproduisent les 152 champs du décodage.
Parmi les 192 notes de surfaces communes avec le 14 décembre, seules
les quatre positions de balayage de la tête 0 ont changé.

| Mesure sur la carte avec le pilote de remplacement | Résultat |
|---|---|
| Console initiale | VESA `0x23`, VGA principale avec E/S activées. La géométrie 1 920 × 1 080, le pas de 7 680 octets et la plage de 8 294 400 octets correspondent au framebuffer de ce démarrage. |
| Après retrait de simpledrm et vidange PCIe | La tête 0 continue de balayer les lignes 640, 643, 777, 781, 849, 854, 128 et 133. Les autres têtes restent à zéro pendant l’échantillonnage. |
| Quatre relevés identiques | Événements `0x100`, contrôle `0x803`, base `0x9`, travail `0x20e09`. Le masque vaut 1. Les bits 0 et 1 du contrôle valent tous deux 1. |
| Décodage des deux bases par les fonctions 580 | Cible 0 et validité 1 pour les deux. Les adresses retournées valent `0` et `0x20e0000`. La validité de l’adresse zéro exclut de l’écarter. La longueur de la zone de travail et la source du balayage restent à établir. |

**Conserver l’entrée NVDRIVER Laboratory sans modifier GRUB.** Elle garde
le mode graphique du firmware avec `gfxpayload=keep`. Le collecteur exige
au départ un seul périphérique `simpledrm` sur la carte cible. Le retrait
de ce périphérique a réussi lors de l’essai du 14 décembre. Passer en
mode texte dans GRUB changerait les conditions de l’essai sans prouver
l’arrêt du balayage. Voir le [manuel de GRUB](https://www.gnu.org/software/grub/manual/grub/html_node/gfxpayload.html).

**[D] Origine de la console.** Dans le [code NVIDIA 580.178.04](https://github.com/NVIDIA/open-gpu-kernel-modules/blob/580.178.04/kernel-open/common/inc/nv.h),
`NV_IS_CONSOLE_MAPPED` compare l’adresse de départ avec la base de la
fenêtre FB ou avec la base IMEM augmentée de 16 Mio. Les indices NVIDIA
comptent les fenêtres mémoire. Sous Linux, la BAR1 sur 64 bits utilise
aussi l’index PCI 2, donc IMEM est ici BAR3. Sur la collecte du 14,
`0xc0000000 + 0x01000000 = 0xc1000000`, exactement le début de
`BOOTFB`. C’est la disposition VBIOS. Le journal de ce démarrage situe
lui aussi le framebuffer à ce décalage. Séparément, le démarrage normal
indique un framebuffer VESA de même géométrie. Le décalage PCI ne
localise pas les pixels en VRAM.

**But de la collecte.** Déterminer ce que le pilote NVIDIA
trouverait au moment de sauvegarder les bases VGA et distinguer un
événement en attente d’un écran arrêté. Sur EVO `0x0208` uniquement,
quatre lectures encadrent chaque passage sur les surfaces. Elles ont lieu
après la vidange PCIe dans la même sonde privée. Aucune adresse lue ne
sert de pointeur. Aucune commande ne demande l’arrêt d’un moteur,
l’acquittement d’un événement, l’écriture de la VRAM ou le départ du PMU.

| Champ du nouveau rapport | Interprétation |
|---|---|
| `FB_BOOT_TYPE`, `FB_BOOT_MATCH` | L’enregistrement x86 de ce démarrage décrit-il la même adresse, la même taille et la même géométrie que le framebuffer initial ? Une absence reste indéterminée. |
| `FB_MODELE_580_OCTETS` | Taille arrondie si le système fournit la longueur de la plage de démarrage à NVIDIA. Aucune plage n’est attribuée. |
| `VGA_PRIMARY_580`, `VGA_IO_580` | Indicateur de copie de la ROM dans la ressource PCI 6 et bit d’autorisation des entrées-sorties après vidange. Le collecteur ne lit pas la ROM. |
| `VGA_ETAT_1` à `VGA_ETAT_4` | Événement prioritaire et masque selon les deux fonctions NVIDIA de lecture de `0x6100ac`, puis valeur brute de `0x6194e8`. L’indice 3 indique qu’aucun des trois bits bas n’est positionné. |
| `VGA_BASE_*`, `VGA_TRAVAIL_*` | Valeurs issues de `0x619f00` et `0x619f04`. Le code `ffff` signale une cible non décodable. Le bit de validité est séparé du succès du décodage. |
| `VGA_CONFIG` | Comparaison des quatre relevés bruts. Une variation exclut une interprétation stable. Hors profil, aucune de ces lectures n’a lieu. |

**[D/E] Chemin vérifié.** La [sauvegarde de la console UNIX](https://github.com/NVIDIA/open-gpu-kernel-modules/blob/580.178.04/src/nvidia/arch/nvalloc/unix/src/unix_console.c)
passe par le contrôle interne `0x20800a76` (`_nv057599rm`).
`_nv006699rm` et `_nv006019rm` déterminent les fonctions VGA. Les
méthodes +b0 et +c0 lisent les deux bases. `_nv025715rm` vérifie la
carte principale et le décodage PCI des entrées-sorties avant de les
mémoriser. Le rejeu de ces branches utilise des objets simulés. Il ne
démontre aucune exécution du pilote propriétaire sur le portable.

`tools/gp104/emulate_vga.py` compare le décodeur à 1 024 scénarios sur
le binaire NVIDIA et vérifie 32 scénarios de sauvegarde. Pour les
64 cas de distribution des événements, les services de diffusion et
d’affichage sont simulés. Si un bit disparaît, `_nv024494rm` signale une
assertion et rejoint l’acquittement quand le gestionnaire revient.
Pour les 104 cas Core, le rejeu de `_nv024537rm` s’arrête au début de la
reconfiguration ou à la sortie sur expiration du délai (24 cas).
Les champs CRTC, les services préparatoires et le temps sont simulés.
Avec la valeur observée `0x48070088`, le bit 0 est nul. Ce chemin saute
les deux attentes du Core. La restauration matérielle reste à établir.

Le même outil vérifie 96 paires sauvegarde/restauration dans le
gestionnaire `VT_SWITCH` (`_nv022255rm`). Les verrous, le transport des
deux contrôles internes et les réponses VBE sont simulés. Un échec de la
lecture VBE du mode donne le repli 3. Un verrou refusé ou un échec du
contrôle préalable peut laisser le mode inchangé avec un statut final
nul. Le succès de la commande seule ne prouve donc aucune récupération.

**[D/E] Taille de la console.** Dans la branche Linux non vide de
`_nv000790rm`, la taille obtenue via `_nv054157rm` est arrondie aux
64 Kio supérieurs dans MemoryManager +b30. Pour 8 294 400 octets,
le résultat est `0x7f0000` (8 323 072 octets). Sur le GP104, le
constructeur `_nv005935rm` lie +130 à `_nv044077rm`, puis +138 à
`_nv043809rm`. Le premier découpe la région initiale, le second
construit le descripteur +b50 à partir de cette région. Le rejeu de
14 cas part après les prédicats de plateforme et fournit une première
région synthétique à partir de zéro. Ni cette origine ni la taille
arrondie ne permettent d’identifier la plage physique sur le portable.
Les tests GP106 de `insert_console_region` utilisent un autre chemin
avec une réponse simulée de `_nv049691rm`.

**[D/E] Reprise sur EVO 0208.** Le rejeu du rapport vérifie aussi
`_nv023333rm` sur les quatre lectures. Il ne soumet aucune demande.
Dans un test indépendant, `tools/gp104/emulate_vga_release.py` reproduit
la liaison complète `_nv005960rm` puis `_nv005816rm` de `_nv030825rm`.
Le constructeur GP104 positionne Display +1938. Avec le masque 1,
`_nv023688rm` consulte alors le champ VGA 0x50 après l’acquittement.
Le bit 7 de `0x619494` sélectionne le rappel `_nv023686rm` quand il est
à 1, ou l’entrée immédiate dans `_nv024537rm` quand il est à 0.
Ce bit manque à la collecte. Même un relevé avant acquittement ne
garantirait pas sa valeur après acquittement.

Dans le chemin immédiat, `_nv023613rm` appelle `_nv024698rm` et
mémorise le bit initial. La vérification du délai précède la comparaison
du bit 1. Même après le retour `0x65`, l’appelant rejoint la lecture
des champs VGA dans les scénarios testés. Les deux attentes Core sont
distinctes de ce délai. Le champ global vient de `0x61949c` et les
champs par tête de `0x619e00 + 16 × tête`. Une demande de service de
tête ne prouve pas l’arrêt physique.

Le modèle Rust et les instructions originales concordent sur 303 scénarios
synthétiques, dont 153 rappels et 20 expirations. Le temps, l’ordonnanceur,
les services de reconfiguration, les sorties et les têtes sont simulés.
Le contrôle du retour, la lecture indépendante de l’état, l’arrêt du
balayage et la récupération restent indispensables avant toute réutilisation
de la mémoire. L’essai réel n’a tenté aucune de ces transitions.

### Essai terminé le 14 décembre 2026 · surfaces d’affichage

**Ne pas relancer cet essai.** La tête 0 continue de balayer une zone
de 1 920 × 1 080 après le retrait de `simpledrm` et la vidange PCIe.
Les dimensions correspondent à celles du framebuffer Linux. La source
de l’image et son emplacement physique en VRAM restent inconnus.

**Sur la carte avec le pilote de remplacement**, le mode `surface-observe`
a terminé avec `LIVE=PASS VALIDATION=36/36`, `LAB_EXIT=0 PHASE=after` et
`LAUNCH_EXIT=0`. Le module provient de `1d213abb` et le collecteur de
`8b35c21c`. Les deux passages ont donné la même configuration.

| Mesure | Résultat matériel |
|---|---|
| Framebuffer avant retrait | 1 920 × 1 080, 32 bits par pixel, 7 680 octets par ligne. La plage de démarrage dans BAR3 couvre 8 294 400 octets. |
| Tête 0 après retrait | Lignes successives 1 019, 1 022, 1 127, 1 130, 75, 80, 491 et 496. Seule la tête 0 montre du mouvement. |
| Contrôleur EVO | Version `0x0208`. Contrôle Core `0x48070088`, champ d’état 7 aux deux lectures. |
| Base et Overlay | Sur les quatre têtes, contrôle `0x40000088`, champ d’état 0. Identifiants DMA, origines et dimensions du premier descripteur à zéro. |
| FIFO | Sept statuts de liste nuls, aucun canal lié sur les 4 096 examinés à chaque passage. La propriété des listes reste à établir. |

**[E] Rejeu de la capture.** Les 467 messages du journal noyau concordent
avec le rapport. Le module émulé reproduit 183 lectures FIFO, 16 532
lectures de canaux et d’affichage, puis 186 lectures du relevé des
surfaces. Les 18 contrôles EVO concordent avec les fonctions NVIDIA
580.178.04 exécutées hors ligne. Le modèle Rust refuse la réutilisation
de la VRAM malgré les identifiants DMA nuls.

**Limite de cet essai.** Les registres VGA hérités manquent dans les
186 lectures. Une origine VBIOS ne prouve pas quelle surface alimente
la tête 0 après le retrait. Il reste à établir la traduction des adresses
et la propriété des plages, puis l’arrêt et la récupération avant toute
réservation VRAM. Aucun arrêt physique ni démarrage du PMU n’a été commandé.

Dans la copie locale de cette collecte, les deux commandes de lecture
restent disponibles sans accès au GPU.

```sh
~/tmp/gp104-surfaces status
~/tmp/gp104-surfaces rejouer
```

#### Interpréter le relevé

Le paramètre `gp104_surface_observe` exige les deux passages des canaux
dans la même sonde privée, après retrait de la console et vidange PCI.
Le mode `surface-observe` ajoute deux passages bornés par les contrôles
PCI. Une erreur de lecture invalide la suite. Aucun changement de canal
d’affichage, écriture VRAM, reset ou chargement du PMU n’est demandé.

| Champ | Sens et limites |
|---|---|
| `FB_HOST_RANGE`, `FB_GEOMETRY` | Ressource de démarrage et, quand disponibles, taille virtuelle, profondeur et pas de fbdev avant le retrait de simpledrm. Une copie intermédiaire est possible. |
| `EVO_RAW_1/2` | Capacités, configuration et adresse PBCLIENT, contrôle Core. Une version hors de l’intervalle EVO vérifié interrompt la lecture des couches. |
| `SURFACE_0_ZONE_1/2` | Écart entre début et fin de suppression, par axe. Une égalité avec fbdev ne prouve aucune identité de mémoire. |
| `SURFACE_0_BASE_1/2`, `SURFACE_0_OVERLAY_1/2` | Premier descripteur, contextes DMA et origines relatives. Le pas multiplié par la hauteur décrit une empreinte possible pour les formats linéaires reconnus. |
| `SURFACE_MOVING_MASK`, `DISPLAY_STOP_DECISION` | Une ligne qui change exclut l’arrêt sur la période observée. Des lignes constantes ne suffisent pas à le prouver. |

**[D]** Le sélecteur issu de `0x610018` passe par `_nv024198rm`,
`_nv030825rm` et `_nv006053rm`. Les fenêtres et méthodes sont recoupées
avec `_nv024397rm`, `_nv024568rm`, le [calcul des intervalles de
balayage](https://github.com/torvalds/linux/blob/v6.18/drivers/gpu/drm/nouveau/dispnv50/head.c),
les [canaux GP102](https://github.com/torvalds/linux/blob/v6.18/drivers/gpu/drm/nouveau/nvkm/engine/disp/gp102.c)
et les méthodes [Base](https://github.com/torvalds/linux/blob/v6.18/drivers/gpu/drm/nouveau/dispnv50/base907c.c)
et [Overlay](https://github.com/torvalds/linux/blob/v6.18/drivers/gpu/drm/nouveau/dispnv50/ovly907e.c).
Une surface à zéro peut aussi laisser une autre voie d’affichage
héritée sans explication. Une adresse PCI, une origine relative ou un
identifiant DMA ne doit jamais alimenter la liste des plages physiques.

**[E]** `tools/gp104/emulate_display_stop.py` compare le modèle Rust
hors ligne de `replay_surface.rs` aux instructions de `_nv023176rm` sur
des canaux synthétiques. Le modèle fixe l’option finale fausse,
aucun enfant optionnel, aucun événement superviseur en attente,
aucun GPU pair et aucune entrée à libérer. Les appels +298, +2e8,
+1e8, +d68 et `_nv031400rm` ainsi que les délais sont simulés.
Les contrôles +4b8, +1308, +12a0, +12c8 et +12c0 exécutent le code
original sur six versions EVO.

| Canal | Instances | Cas comparés | Expirations finales | Récupérations après une première expiration finale |
|---|---|---|---|---|
| Core | 0 | 1 536 | 372 | 384 |
| Base | 0 à 3 | 6 144 | 1 440 | 1 536 |
| Overlay | 0 à 3 | 6 144 | 1 440 | 1 536 |

Core consulte le délai pour chaque lecture et utilise cinq bits
d’état. Base et Overlay utilisent quatre bits et quittent l’attente
dès qu’ils reconnaissent l’état demandé. Même
après deux expirations préalables, la dernière attente peut réussir.
Un succès de ce chemin ne garantit donc ni l’arrêt du balayage ni
la récupération physique de l’écran.

**VRAM toujours interdite à la réutilisation.** Dans le rejeu, même en
supposant les prérequis antérieurs satisfaits, le planificateur Rust
refuse l’étape `DisplayDetached`. L’inventaire physique, les protections
WPR/VPR et les propriétaires restent à établir avant le PMU.

### Essai terminé le 14 décembre 2026 · listes, canaux et affichage

**Ne pas relancer cet essai.** La collecte a réussi après le contrôle
36/36. La lecture et le rejeu hors ligne restent disponibles dans la
copie dédiée à `scan-observe`.

```sh
~/tmp/gp104-scan status
~/tmp/gp104-scan rejouer
```

La commande facultative `~/tmp/gp104-scan rejouer` travaille hors ligne
sur ce seul rapport. Elle refuse les captures incomplètes, les mélanges
de modes et les données provenant d’un autre démarrage ou module.

**Sur la carte avec le pilote de remplacement**, les sept statuts de
liste sont nuls et chacun des deux parcours de 4 096 canaux renvoie des
couples instance et contrôle nuls. Aucun échantillon n’a été omis. Les
canaux d’affichage EVO sont distincts de ces canaux FIFO. Après retrait
de simpledrm et vidange PCIe, la tête 0 passe par les lignes 358, 366,
683 et 692. Le balayage se poursuit. Les trois autres têtes renvoient
des lignes nulles, sans preuve de leur arrêt.

**[D]** Le code de `_nv024397rm` décompose les totaux de balayage en
deux champs de 15 bits et sépare le bit d’ajustement de l’horloge.
L’horloge non ajustée de 285 050 000 Hz divisée par 2 080 × 1 142
donne un rapport nominal de 120,003 Hz. Les totaux incluent les
intervalles de suppression. La taille visible n’en découle pas.

**[E]** Le rejeu compare les fonctions Rust de `display_channels.rs`
aux instructions NVIDIA pour les six entrées EVO de `_nv006053rm`
de 0x02040000 à 0x02090000. Le chemin `_nv030825rm` passe les
propriétaires RM puis GPU à `_nv005909rm` qui rejoint `_nv005910rm`.
Les classes Core, Base et Overlay donnent les mêmes fenêtres pour les
instances valides sur les six entrées. Les codes de refus divergent
entre les deux familles pour l’instance 4 de Base et Overlay. Le rejeu
contrôle ces différences et la conservation des sorties en cas de refus.

Ce premier parcours `scan-observe` ne lisait ni la version du contrôleur
à `0x610018` ni les fenêtres Base et Overlay. L’essai `surface-observe`
ci-dessus a complété ces mesures.

### Ce que mesure le mode écran et canaux

Le paramètre `gp104_scan_observe` dépend du mode DMA privé. Le pilote
alloue les deux zones de travail CPU avant le retrait de la console.
Après la vidange PCIe et le premier relevé FIFO, chaque passage vérifie
de nouveau le bus master et les transactions en attente avant et après
les lectures. Le pilote ne réarme pas les transferts. Les deux passages
sont espacés d’au moins 2,3 ms. Le premier refus interrompt les lectures
BAR0. Les contrôles PCI et la consignation de l’erreur restent possibles.

| Champ du rapport | Interprétation et limite |
|---|---|
| `SCAN_OBSERVATION=PASS` | Les deux relevés sont complets. Une activité observée est un résultat valide de cet essai. |
| `RUNLIST_PENDING_MASK` | Un bit par liste ayant présenté une demande en attente sur au moins un passage. Zéro ne prouve aucune exclusivité. |
| `CHANNEL_BOUND_1/2`, `CHANNEL_CHANGED` | Instances liées et nombre de couples instance/contrôle différents entre les deux parcours. La comparaison couvre tous les canaux, y compris au-delà de la limite du journal. |
| `CHANNEL_UNPRINTED` | Nombre d’entrées omises au total au-delà des huit premières liaisons et huit autres couples non nuls de chaque passage. Si ce nombre est positif, le rejeu intégral est refusé. |
| `RASTER_MOVING_MASK` | Une ligne de balayage a varié sur les têtes indiquées. Un zéro ne certifie pas l’arrêt. |
| `HEAD_*_CORE_RELATIVE_*` | Pour un format reconnu, décalage et empreinte en octets dans le contexte DMA de la couche principale. La couche visible et la traduction physique restent à déterminer. |
| `VRAM_REUSE=REFUSEE` | Aucun droit sur les anciennes allocations, l’image, le curseur, les tables ou les protections WPR/VPR. |

La sonde ne désactive ni liste ni tête d’affichage. Elle ne modifie aucun
sélecteur, ne réserve ni n’écrit de VRAM et ne démarre aucun Falcon.
Le retrait de simpledrm et la désactivation du bus master PCI sont les
changements matériels de cette procédure. Un écran noir ne prouve pas
un arrêt du balayage.

### Sources et preuves du relevé

- **[D] NVIDIA 580.178.04**. La table GP104 sélectionne
  `OBJFIFO+0x1a8` → `_nv027729rm` pour la capacité réelle. Les chemins
  `+0x360` et `+0x480` utilisent le mot d’instance. Les chemins
  `+0x390` et `+0x5e8` utilisent le mot de contrôle. Les appelants
  `_nv027839rm`, `_nv027673rm` et `_nv027701rm` interrogent respectivement
  les masques 1, 8 et 32 séparément, puis 0x28 avec correspondance partielle.
  Leurs objets logiciels ne peuvent être reconstitués à partir de ces
  seuls bits. En particulier, les bits 19 à 16 ne servent pas à attribuer
  un propriétaire GP104. `_nv028191rm` teste le bit 20 du statut de liste.
- **[D] Affichage**. `_nv040140rm` sépare les deux demi-mots du relevé de
  balayage. `_nv024397rm` et `_nv024568rm` avec `_nv013148rm` accèdent au
  banc de méthodes armées. `_nv000297kms` encode l’origine en unités de
  256 octets et le champ du pas. Le routage GP102 vers
  [core917d](https://github.com/torvalds/linux/blob/v6.18/drivers/gpu/drm/nouveau/dispnv50/core.c),
  les [méthodes de tête](https://github.com/torvalds/linux/blob/v6.18/drivers/gpu/drm/nouveau/dispnv50/head907d.c)
  et le [curseur](https://github.com/torvalds/linux/blob/v6.18/drivers/gpu/drm/nouveau/dispnv50/head917d.c)
  permettent de recouper les champs. Une adresse BOOTFB dans BAR3 ne
  donne aucune base de contexte DMA.
- **[E] Rejeu**. Les lectures Rust du module lié sont rejouées dans Unicorn
  avec un accès PCI simulé. Les fonctions originales sont appelées sur
  des objets synthétiques pour la capacité, les positions de ligne et les
  prédicats de canal. Aucune commande de soumission ou d’arrêt n’est exécutée.
  Le calculateur Rust vérifie séparément le refus d’attribution et un
  modèle d’exclusion des premières pages d’instance vidéo et des marges
  VGA et VBIOS. La taille complète de chaque instance reste inconnue.

### Historique des essais précédents

**Essai de vidange PCI et observation FIFO terminé le 14 décembre 2026.**
Les deux relevés sont disponibles pour le rejeu hors ligne. Garder les
rapports DMA et PMU dans leurs copies d’origine. Ne pas répéter ces essais
ni lancer `inventory`. La procédure de console ci-dessous décrit l’essai passé.

### Vidange PCI et observation des moteurs

Utiliser uniquement la copie validée pour ce mode. Avant de quitter la
session ordinaire, enregistrer son travail. Après démarrage manuel sur
l’entrée texte NVDRIVER Laboratory, lancer depuis la console locale avec
le compte habituel, sans ajouter sudo.

```bash
./tools/gp104/laboratory.sh dma-observe
```

Le script contrôle le reçu hors ligne 35/35 et effectue le contrôle 36
avec une cible PCI vide. La suite exige deux allumages distincts de
Verr. Maj et la confirmation exacte **OUI DMA**. Entrée seule annule.
La reprise peut couper l’écran et rendre la carte indisponible jusqu’au
redémarrage manuel, qui peut lui-même se bloquer. Aucun redémarrage
automatique. Ne rien taper à l’aveugle et ne pas refaire l’essai.

Le service enregistre le rapport avant les quatre allumages de fin,
en deux paires séparées par quatre secondes. Ils signalent la sauvegarde,
y compris en cas d’échec. La relecture des voyants est ajoutée ensuite
si le service a pu finir. Après retour en session ordinaire, utiliser
`./tools/gp104/laboratory.sh status`. Un signal incertain ne justifie
aucune relance.

Le paramètre `gp104_dma_observe` impose la reprise ciblée, sans IRQ,
ReBAR, initialisation du moteur, sonde PMU ou diagnostic WPR/VPR. Le pilote
garde les ressources PCI privées jusqu’au retrait. Il ne publie aucun
propriétaire GPU et ne crée aucun nœud d’ouverture pour la carte. Après
reprise des deux BAR, il désactive le bus master et attend une seule fois
la fin des transactions PCIe en cours. Un refus coupe la séquence avant
la lecture FIFO. La commande PCI et le statut PCIe sont enregistrés avant,
après et à la fin de la collecte. Une liaison réussie ne valide aucune
mesure à elle seule.

| Champ du rapport | Interprétation et décision |
|---|---|
| `PCI_DMA_DRAIN=PASS` | Le contrôle Linux a réussi. Le bit bus master de COMMAND et le bit Transactions Pending de DEVSTA sont nuls aux deux contrôles suivants. Cela ne couvre pas les transferts internes à la carte. |
| `PCI_DMA_DRAIN=FAIL` ou `UNVERIFIED` | Examiner les six valeurs PCI et les codes de retour. Arrêter la qualification. |
| `FIFO_OBSERVATION=FAIL` | Conserver la première adresse refusée si disponible et les mots partiels. La vidange PCI peut avoir réussi indépendamment. |
| `FIFO_DECISION=ACTIVITE_OBSERVEE` | Utiliser les masques de bits pour localiser les moteurs et canaux à examiner avec les listes correspondantes. |
| `ETAT_VARIABLE` ou `AUCUN_BIT_ACTIF_SUR_DEUX_LECTURES` | L’exclusivité des listes, l’arrêt continu, l’arrêt de l’affichage et les plages VRAM restent à prouver. |

`FIFO_ROUTES` associe chaque identifiant moteur T à sa liste R et aux
canaux PBDMA P. Les mots moteur suivent l’ordre des identifiants T croissants.
Les masques de bits sont indexés par identifiant matériel. Les mots bruts
d’ordonnancement et de préemption sont conservés sans tentative d’écriture.
Une mesure complète peut se terminer par `LAB_EXIT=0` avec des moteurs actifs.
Dans tous les cas, ce mode interdit l’attribution de VRAM, les accès aux
sélecteurs WPR/VPR, le chargement du firmware et le démarrage du PMU.

**[A/E] Vérifications hors ligne.** Les liaisons GP104 de 580.178.04
associent les deux sorties de `_nv027871rm` aux bits 31 et 15 du mot
moteur. La troisième sortie testée séparément vient de `_nv027923rm`
et correspond au bit 15 du mot PBDMA. Le banc
`tools/nvi3_gp104_fifo_status_oracle.py` couvre 128 cas. Le script
`tools/gp104/emulate_dma.py` exécute la fonction Rust du module compilé
dans Unicorn avec des lectures simulées. Il vérifie les refus, les
adresses et l’ordre du journal. Après un essai complet, le script
`tools/gp104/replay_dma.py` contrôle le reçu, le démarrage, l’empreinte
des mesures puis rejoue ces valeurs sur le même module et le pilote de
référence. Le premier passage vérifie chaque couple moteur et voie
sur une ligne simulée. Ensuite, `replay_engine_cache.py` soumet les
registres de topologie à toute la chaîne de construction GP104
`_nv040242rm` et `_nv027760rm`, avec des allocations simulées initialisées
à zéro. `replay_dma.rs` construit indépendamment la table Rust et vérifie
sa cohérence avec NVDEC. Chaque ligne de 100 octets est comparée, y compris
la dernière ligne logicielle. Seuls les octets de la seconde voie et de
son identifiant de faute sont comptés séparément si le nombre de voies
vaut un. Une différence sur un champ actif interrompt le rejeu.

Les appels émulés à `_nv027871rm` et au prédicat moteur `_nv028037rm`
utilisent successivement les deux tables, avec un témoin positif pour
chaque moteur. Sur le GP104, le créneau OBJFIFO +0x410 sélectionne
`_nv028057rm`, qui émet le diagnostic 0x120c puis renvoie zéro sans
lire de registre. Cette sortie ne démontre aucune absence de référence
PBDMA. La lecture distincte de l’état brut au créneau +0x3e8 reste valide.
Une liste reconstituée sur hôte ne fournit aucun titre de propriété sur
les files et canaux qui ont pu être actifs avant la reprise.

### Ancien essai limité aux BAR

Démarrer sur l’entrée texte NVDRIVER Laboratory. Dans la copie préparée,
lancer la commande suivante avec le compte habituel, sans préfixe sudo.

```bash
./tools/gp104/laboratory.sh local
```

Le script demande les droits sudo. Il vérifie les 35 résultats hors ligne
du module puis exécute le contrôle `live` avec une cible PCI vide. Il vérifie
entre autres le déchargement du module et la stabilité des liaisons PCI.
Un contrôle déjà réussi sur ce démarrage est réutilisable uniquement avec
le même reçu et le même rapport valide. Tout échec bloque la reprise.

Après `LIVE=PASS`, le rétroéclairage du clavier ASUS clignote deux fois.
**Taper OUI uniquement si les deux clignotements sont visibles** et si la
perte possible de l’affichage est acceptée. Entrée seule annule la reprise.
Un service systemd transitoire indépendant du terminal exécute alors le
probe et la collecte. Il enregistre un rapport privé avant le chargement,
contrôle les deux BAR et s’arrête sans ouvrir le GPU. Il n’installe aucun
service permanent. Aucun accès SSH n’est nécessaire.

**Quatre clignotements indiquent la sauvegarde du rapport**, y compris en
cas d’échec. La luminosité initiale est rétablie. Le script ne redémarre
jamais la machine. Si l’écran reste noir, laisser la collecte se terminer
avant de décider du redémarrage manuel. Ne pas saisir de commandes à
l’aveugle. En cas de blocage ou de délai dépassé, ne pas réessayer.

Depuis le même dépôt après le retour à la session habituelle, consulter le
résultat sans sudo avec `./tools/gp104/laboratory.sh status`. Les fichiers
`target/gp104-laboratory/last/launch.log` et `result.log` conservent les
étapes et le verdict. Le premier est ouvert avant les vérifications de
session. `PROBE=PENDING` seul indique une collecte inachevée. Un succès
requiert `LAB_EXIT=0`, `DISPLAY_HANDOFF=PASS` et `HOST_APERTURES=PASS`.
Les étapes suivantes restent `NON_ATTEINT`. Conserver les rapports bruts
en privé.

## Choix de la reprise au probe

[Linux](https://docs.kernel.org/driver-api/aperture.html) et
[Nouveau](https://github.com/torvalds/linux/blob/master/drivers/gpu/drm/nouveau/nouveau_drm.c)
placent la reprise dans le probe. Le [helper PCI](https://github.com/torvalds/linux/blob/master/drivers/video/aperture.c)
désactive sysfb pour le périphérique, détache les propriétaires des apertures
mémoire et traite le VGA historique si nécessaire. [simpledrm](https://github.com/torvalds/linux/blob/master/drivers/gpu/drm/sysfb/simpledrm.c)
enregistre une aperture et tente de réserver sa ressource mémoire.
Le code source local NVIDIA 580.178.04, `nvidia-drm/nvidia-drm-drv.c`,
appelle également le helper lors de la prise en charge DRM avec modeset.
Une console texte détachée de fbcon peut laisser en place le pilote et sa
réservation. Le script ne modifie ni vtconsole ni GRUB.

Ici la demande explicite `gp104_display_handoff=1` impose une cible unique,
ReBAR désactivé et le mode de diagnostic. Après validation de BAR0 et avant
publication du propriétaire, le probe appelle le helper sans conserver de
verrou d’accès du pilote. Les noyaux sans helper actif refusent la reprise.
Chaque demande exclusive est journalisée. Un refus sur BAR3 restitue BAR1.
Pour les modes qui publient un propriétaire, la première ouverture
vérifie que les deux plages sont inchangées et
consomme le droit d’utiliser les réservations une seule fois. La dernière
référence PCI libère les deux plages.

## Observations sur la Max-Q

- **Exécution physique du pilote de remplacement, essai DMA du 14 décembre 2026.**
  La commande PCI passe de 0x0007 à 0x0003 et conserve cette valeur en fin
  de mesure. DEVSTA reste à 0x0009, sans transaction signalée en attente.
  Les indicateurs d’erreur corrigible et de requête non prise en charge
  sont présents dès la première lecture, avant la vidange. Leur origine
  et leur ancienneté restent inconnues. Deux relevés FIFO identiques
  couvrent neuf moteurs et quatre voies. Aucun arrêt n’a été commandé.
- **[E] Rejeu de la capture DMA.** Sept listes sont déclarées. Sur la liste 0,
  les moteurs graphique, CE0 et CE1 partagent les mêmes voies possibles.
  Après normalisation, le cache conserve les deux voies pour le moteur
  graphique, la voie 0 pour CE0 et la voie 1 pour CE1. Les 13 octets
  différents concernent uniquement des secondes voies inactives. Les
  champs d’état 15 à 13 sont nuls sur les 18 lectures moteur. La continuité
  de l’arrêt, le scanout, les anciens mappages et les exclusions VRAM
  restent à établir avant admission du firmware.

- **Exécution physique du pilote de remplacement, 14 décembre 2026**.
  Après le contrôle isolé 36/36, la reprise des deux BAR et la lecture PMU
  se sont terminées avec `LAB_EXIT=0 PHASE=after`. CPUCTL vaut deux fois
  `0x20`, DMACTL et IDLE valent zéro. Le bit d’arrêt manque aux deux
  lectures. Les tailles DMEM sont de 64 Kio et la variante NVDEC vaut 1.
  Le pilote n’a demandé ni arrêt des moteurs, ni reset, ni démarrage du PMU.
- **Exécution physique du pilote de remplacement, 13 décembre 2026 à 13 h 06**.
  Après les 36 contrôles, le noyau a renvoyé zéro pour la reprise et les
  deux réservations. La relecture des captures montre que le framebuffer
  Linux a disparu et que `nvidia_rs_gp104_fb` occupait intégralement BAR1
  (256 Mio) et BAR3 (32 Mio). Le collecteur a pris une partie de l’adresse
  PCI pour le nom du paramètre `pci_target`. La vérification d’identité
  est restée incomplète et le verdict enregistré reste `LAB_EXIT=1` en
  phase `after`. La première ouverture reste à qualifier.
- **Exécution physique du pilote de remplacement, 12 décembre 2026**. Le journal place le framebuffer
  à l’offset `0x01000000` dans BAR3 `0xc0000000–0xc1ffffff`. BAR1 couvre
  `0xb0000000–0xbfffffff`. Le refus global `-16` ne permet pas de désigner
  la première demande refusée. Le nouveau rapport conserve les propriétaires
  de chaque plage avant et après le probe.
- **Exécution physique du pilote de remplacement, 2 décembre 2026**. WPR1 présente des bornes inversées.
  WPR2 et VPR donnent la même plage candidate
  `[0x1d300000, 0x1f0000000)` de 7 469 Mio. Le mot VPR `0x3a` est refusé
  par `require_vpr_ready` avec `VprScrubRequired`. Aucune plage libre ne
  peut être déduite de ce démarrage antérieur.
- **[E] Oracle hors ligne**. La sélection du HAL `0x1f` dans
  `tools/check_gpu_acr_wpr_region_binary.py` exécute le binder et les deux
  fonctions OBJACR de 580.178.04. Les données de registres, le contrôle
  d’accès `_nv031156rm` et la journalisation sont simulés. Les 4 081 cas
  vérifient le décodage WPR et les refus. Ils ne valident pas la sûreté
  d’un accès indexé physique.

## Déchargement ACR par le PMU hors ligne

**[A] Appels dans 580.178.04.** Dans `_nv016731rm`, l’appel à
`.text+0xa3ae6a` passe le mode 6 et la sortie `OBJACR+0x3c0` à
`_nv016905rm`. L’oracle entre directement dans ce dernier. Il ne valide
pas les conditions d’entrée du constructeur. Pour le déchargement,
`_nv016962rm` appelle la méthode `OBJACR+0x130`. Le chemin étudié passe
par `_nv016925rm` pour WPR1 puis par `_nv016965rm` pour la signature.

**[E] Exécution des instructions CPU sous Unicorn.** Le HAL GP104
`0x1f`, RM 2, sélectionne deux groupes de descripteurs pour le mode 6
aux emplacements `+0x2d0` et `+0x2e0`. L’oracle compare les six sorties
au décodage indépendant. Il vérifie 36 mots de lecture PMU, puis deux
préparations de 5 376 octets. Chaque préparation donne lieu à 26 appels
menés jusqu’au retour et 20 appels interrompus avant la lecture de
`0x10a3c0`. Le compteur `unload_cases` regroupe les 52 appels terminés.
La seconde lecture du bit 20 de `0x10ac08` sélectionne la source
`0x3d` ou `0x39`, y compris quand les deux lectures simulées diffèrent.

| Cas simulé | Retour de la fonction externe | Observation |
|---|---|---|
| Sortie anticipée GPU, PMU ou ACR | `0` | Aucun appel au lanceur |
| Contrôle WPR refusé avec `0x56` ou bornes inversées donnant une fin nulle | `0` | `OBJACR+0x37d` passe de 1 à 0 sans déchargement |
| Données WPR nulles ou bornes inversées donnant une fin non nulle | `0x51` injecté | La création du descripteur est atteinte |
| Échec de l’allocation ou du mappage | `0x1a` | `PMU+0xf60` vaut `0x14` avant la libération du descripteur |
| Objet MC absent | `0x56` | Copie vérifiée en mémoire simulée, entrée dans `_nv052043rm` avec index DMA 4 et type 6, puis refus et nettoyage |
| État PMU non signé supérieur à 1 | `0x63` | 12 refus avant toute sauvegarde de la boîte aux lettres |
| État 0 ou 1 et pointeur d’en-tête ou de code absent | `0x3d` | 16 refus après sauvegarde de `0x10a040` ou conservation de la valeur en cache |

**[A] Chargeur du PMU.** Le constructeur `_nv051982rm` cherche les
étiquettes `0x12` et `0x23` dans le groupe renvoyé par `PMU+0x370`.
Il range les pointeurs décodés en `+0x17d0` et `+0x17d8`. Le code
occupe 768 octets après décompression. Le champ à l’offset 12 de
l’en-tête indique 512 octets pour le transfert en mémoire d’instructions.
Le lanceur lit ce champ à `.text+0xa1b261` et le transmet à
`_nv028523rm` à `.text+0xa1b588`.

**[E] Entrée dans la séquence de réinitialisation.** L’oracle fournit les
deux pointeurs à partir d’un décodage indépendant en mémoire. Les 40 cas
croisent les deux préparations, les états 0 et 1, la présence de la
sauvegarde et cinq configurations du contrôleur MC. Les instructions
d’origine exécutent `_nv043581rm` et `_nv043589rm` avec des services de
registre et de temporisation simulés. Unicorn s’arrête à
`.text+0xa1cb6b`, juste avant l’appel de lecture de `0x10a3c0`.
Le rapport inscrit `status: null` pour ces appels interrompus, dont le
résultat reste inconnu.

**[E] Vérification séparée du résultat.** Le chemin de déchargement
n’appelle `_nv016730rm` qu’après un retour réussi du lanceur. L’oracle
appelle cette fonction isolément avec 261 valeurs de la boîte 0 sur SEC2
(`OBJACR+0x37f = 1`), puis 261 sur le PMU en forçant cet octet à zéro.
Les bases des deux moteurs sont fournies par le simulateur. La fonction
lit les boîtes 0 et 1 dans cet ordre. Seule la valeur zéro de la boîte 0
donne un succès. La valeur `0x0b` entraîne une nouvelle lecture de la
boîte 1 et le statut reste `0xffff`.

Les services de registre et de mémoire sont simulés. Le rapport ne
contient aucun octet de firmware. Un retour nul ne prouve ni le démarrage
du PMU, ni la libération de WPR, ni la quiescence. La suite exige toujours
une preuve indépendante pour chaque condition. Aucun résultat de cette
simulation ne permet d’attribuer la VRAM à un moteur.

### Cycle de déchargement et récupération

**[E] Comparaison complète côté hôte.** Avec `--pmu-cycle`, le binaire
580.178.04 exécute la configuration GP104 sélectionnée par `PMU+0x308`
jusqu’à `.text+0x579031`. Le Falcon a alors les champs `+0x621` et
`+0x650` à 1. Les accès au registre de limite DMEM font partie de la
trace comparée. Les services de mémoire, registres, horloge, journal et
diagnostic sont simulés. Les tables et les objets nécessaires sont
reconstitués en mémoire. Aucun accès à la carte.

| Appel original | Cas | Contrôle effectué |
|---|---:|---|
| Déchargement ACR `_nv016962rm` | 24 | Image de 5 376 octets en mémoire hôte, 21 mots du descripteur DMEM, 128 mots du chargeur IMEM, vecteur, demande de démarrage et attente de l’arrêt simulé |
| Réinitialisation `_nv052253rm` | 18 | Attente initiale, mise en réinitialisation puis levée si la première phase réussit, sans transfert ni redémarrage |

Dans huit cas, `_nv052043rm` ignore une erreur de `_nv052192rm`
aux retours `.text+0xa1b303` ou `.text+0xa1b31a`. Le déchargement
renvoie ensuite zéro avec les réponses simulées. L’appel distinct
`_nv052253rm` propage les erreurs des deux phases, mais peut lui aussi
ignorer l’expiration de l’attente initiale. Conserver le résultat de
chaque phase. Un succès final isolé ne qualifie aucune récupération.
Une expiration pendant l’exécution simulée du chargeur donne `0x65`
et laisse `PMU+0x42f` à 1. Le chemin saute le contrôle des boîtes SEC2,
positionne `PMU+0xf60` à `0x14` et libère la mémoire simulée.

**[E] Échéances.** Les cinq sites observés utilisent les arguments
`(0, 0)` du service de temporisation. Un essai séparé exécute
`_nv059509rm` et `_nv059505rm` pour chaque site, trois résultats
du service du fil d’exécution et trois instants autour de l’échéance.
Les 17 µs du modèle proviennent de `tools/generate_timeout_oracle.py`.
La date limite locale est incluse dans l’expiration si le service du
fil renvoie `0x40`. Avec `0` ou `0x65`, le service du fil décide.
La durée effective sur le portable reste inconnue.

Le test Rust compare les états, retours intermédiaires, empreintes des
images et traces de service pour les 42 cas. Il compare séparément les
45 vecteurs d’échéance. Le code Falcon, ses lectures DMA et son
authentification ne s’exécutent pas dans Unicorn. Le démarrage du
gestionnaire PMU résident et le chemin complet de détachement restent
à vérifier indépendamment du déchargement ACR.

Pour reproduire la vérification avec un répertoire privé neuf, définir
`NV_RS_580_BINARY` et `REA_PYTHON` comme indiqué ci-dessous.

```bash
out=$(mktemp -d)
"$REA_PYTHON" -B tools/nvi3_gp104_firmware_provenance.py \
  --rm-object "$NV_RS_580_BINARY" --chip gp104 --json-out "$out/candidates.json"
"$REA_PYTHON" -B tools/nvi3_gp104_acr_selector_oracle.py \
  --rm-object "$NV_RS_580_BINARY" --candidate-json "$out/candidates.json" \
  --json-out "$out/selector.json"
"$REA_PYTHON" -B tools/nvi3_gp104_acr_parent_oracle.py --pmu-unload \
  --rm-object "$NV_RS_580_BINARY" --candidate-json "$out/candidates.json" \
  --selector-json "$out/selector.json" --json-out "$out/gp104-pmu-unload.json"
"$REA_PYTHON" -B tools/nvi3_gp104_acr_parent_oracle.py --pmu-cycle \
  --rm-object "$NV_RS_580_BINARY" --candidate-json "$out/candidates.json" \
  --selector-json "$out/selector.json" --json-out "$out/cycle.json" \
  --cycle-vectors "$out/cycle.txt"
NV_RS_RM_OBJECT="$NV_RS_580_BINARY" NV_RS_GP104_PMU_ORACLE="$out/cycle.txt" \
  cargo test --offline --locked -p nv-rs-core --lib -- \
  gpu::acr_unload::tests::gp104_mode6_ gp104_pmu_default_deadlines_match_binary --include-ignored
```

**Tests Rust sur hôte.** Les tests `gp104_mode6_` utilisent les mêmes
empreintes que l’oracle pour les six sorties, les deux images après
signature, le code du chargeur, les 40 traces de lancement partielles et
les 522 contrôles du résultat. Ils comparent aussi le refus et le nettoyage
des 14 cas où MC manque ou le PMU est occupé. Le test utilise directement
`prepare_tagged` avec les deux groupes GP104. La fonction publique
`acr_unload::prepare` conserve sa sélection GV100. L’arrêt injecté avant
la lecture de `0x10a3c0` ne concerne que les 40 comparaisons partielles.
Les 16 cas de pointeurs manquants relèvent uniquement de l’émulation
du binaire original.

`gp104_unload_gate_matches_emulated_wpr_cases`
recoupe cinq décisions du contrôle WPR. Dans `gp104_first_open_inputs`,
`incomplete_engine_and_vram_evidence_never_grants_a_reservation` vérifie
25 refus dans le code de réservation du noyau avec des objets simulés.
Le même identifiant de capture reste disponible après ces refus.

## Arrêt d’une file et réservations simulées

**[A/E]** Le banc `nvi3_gp104_fifo_stop_oracle.py` exécute la fonction
`_nv027771rm` de 580.178.04 avec les liaisons GP104, un moteur graphique
simulé et deux tampons de liste d’exécution. Le test Rust compare les
statuts et les accès dans 54 scénarios. Sans forçage, le bit 31 de
l’état moteur entraîne le refus `0x3f` avant toute écriture. Le premier
état PBDMA est lu, mais son bit 31 seul ne provoque pas ce refus.
Après désactivation de l’ordonnancement, une expiration de préemption
ou un propriétaire manquant peuvent laisser la liste désactivée.
Ce chemin suppose une liste déjà gérée. Il ne prouve ni l’arrêt de
l’affichage, ni celui des autres moteurs, ni la vidange du DMA PCI.

Le calcul Rust `gp104_pmu::layout::plan` part d’une projection VRAM
fournie par l’appelant. Il vérifie les marges VGA et VBIOS, réserve
dans le modèle deux régions de 896 Kio alignées sur 128 Kio et réduit
la plage graphique pour exclure aussi le code et l’instance ACR,
l’instance PMU, six pages de tables, la surface et les intervalles
d’alignement. Cet ordre de placement est un choix local.

| Plage sur le modèle de 8 Gio | Adresse de début |
|---|---|
| Surface PMU arrondie à `0x208000` octets | `0x1ffb11000` |
| Racine de l’espace PMU | `0x1ffd1e000` |
| Instance PMU | `0x1ffd1f000` |
| Copie de travail WPR | `0x1ffd20000` |
| Région WPR principale | `0x1ffe00000` |
| Limite exclusive avant la marge VBIOS | `0x1fff00000` |

L’ancienne base de test `0x1ffea0000` ferait entrer 512 Kio dans la
marge VBIOS du modèle. Elle reste une entrée de comparaison isolée du
constructeur ACR. Aucune de ces adresses n’a été attribuée sur la carte.
Le rejeu utilise une zone interne simulée de 16 Mio. Les propriétaires
existants, l’affichage et les protections WPR/VPR du démarrage réel
doivent être établis indépendamment.

## Démarrage du PMU résident côté hôte

**[A/E]** Le profil `--pmu-resident` utilise les instructions x86 de
580.178.04 et les tables de fonctions du GP104. La sélection normale
du PMU résident passe par `_nv052119rm` et `_nv052142rm`. Les fonctions
`_nv052098rm` et `_nv052124rm` donnent le groupe `0x1143768` et la
signature directe `0x114b120`. Le descripteur de révision 4 occupe
940 octets, l’image 300 288 octets et la signature 192 octets.
Le décodeur original, le décodage indépendant et le lecteur Rust
`gp104_pmu::prepare` produisent les mêmes empreintes. Le lecteur Rust
contrôle aussi la taille et le CRC32 en fin de chaque flux compressé.
Ces contrôles locaux ne prouvent aucune authentification.

### Sélection du PMU et limites de l’authentification

L’émulateur interrompt la configuration à `.text+0x579072` après le
choix de la liste des emplacements. Il fournit une liste réduite au PMU.
`_nv028614rm` et `_nv052184rm` préparent les données d’origine.
Le gestionnaire LS `_nv043236rm` décide du sort du client. L’émulateur
n’impose plus le bit de gestion à `Falcon+0x3a7`. Les variantes de test
de signature ne modifient que la mémoire de l’émulateur.

| 11 cas de sélection LS | Décision du code x86 et du modèle Rust |
|---|---|
| 5 demandes de zone protégée | `_nv016949rm` enregistre 384 Kio pour 300 Kio utiles. Le descripteur reste nul et le gestionnaire retourne zéro |
| 4 exclusions | Aucun client en cas de masque PMU, d’ACR désactivé, d’emplacement refusé ou de signature absente, malgré un retour nul |
| 2 signatures actives vides | Retour `0x57` en production et en débogage, gestion et exclusion toutes deux signalées |

Dans les lignes `ls`, l’avant-dernier champ indique si la demande a
été enregistrée. Le dernier champ est le statut de retour x86. Les cinq
couples demande et enregistrement figurent dans `resident.json`.
`gp104_pmu::Resident::review` exige un seul client PMU
retenu sans erreur pour fournir les mots au modèle de chargement.
Cette sélection laisse ouverte la vérification cryptographique.

### Mappage et demande de démarrage

Un essai indépendant reprend le cas nominal pour un chargement à froid
avec une seule surface virtuelle, sans GCX, tampon auxiliaire ou enfant
Lpwr. `_nv051860rm` appelle la boucle `_nv052584rm`. Le mappage passe
par `_nv052610rm`, `_nv052346rm` et `_nv052341rm`. Si le service de
taille de page renvoie `0x56`, ce chemin rend `0x1f` avant la liaison.
Le profil `--pmu-resident` isole les retours du fournisseur DMA pour
tester les refus. Le banc complémentaire `nvi3_gp104_pmu_dma_oracle.py`
appelle `_nv052584rm` sur des descripteurs construits par le binaire
NVIDIA. Le cas nominal Rust relie les deux traces à la première liaison.

Le binaire écrit l’adresse de surface à `+0x10600`, programme les
indices de transfert puis appelle `_nv051841rm`. L’émulateur contrôle
la seconde liaison `_nv052272rm`, la construction des arguments
`_nv051947rm` et la copie `_nv051929rm` de douze mots en DMEM simulée.

| Cas du chargement résident | Résultat dans le modèle |
|---|---|
| 42 demandes de démarrage | État 2, 48 octets transférés, commande de démarrage émise |
| 4 échecs du second cycle de réinitialisation | Arrêt avant le mappage, état 0 |
| 6 échecs de taille de page, de mappage, d’instance, de première liaison ou d’accès CPU | Arrêt avant les écritures des indices, état 0 |
| 5 échecs de seconde liaison, d’horloge ou de fusible | État 1, aucun transfert des arguments ni démarrage |

Le premier cycle ignore quatre erreurs injectées. Dans un cinquième
scénario, l’expiration de l’attente intermédiaire laisse le second
cycle se poursuivre. Le diagnostic et le code de retour final doivent
donc être examinés ensemble. Le dernier contrôle d’occupation appelle
encore le service d’interruptions si le moteur reste occupé.
`pmu_ls_start::load_gp104_resident` reproduit les traces de ces
57 scénarios. Les trois sites de délai `0x56`, `0x72` et `0x16b`
ont 27 contrôles séparés avec une horloge synthétique.

### Espace d’adressage du PMU GP104

**[A/E]** Le banc DMA réutilise le chargeur ELF et les services BAR2 du
dépôt. Le binaire configure les objets avec le HAL GP104 `0x1f` et le
HAL RM 2. La disposition des 8 Gio, les adresses des allocations, le
cache de mappages BAR2, l’itérateur de surface et les réponses des
registres proviennent du banc. Le binaire crée l’espace via `_nv052643rm`,
alloue le mappage via `_nv026096rm`, initialise le bloc d’instance via
`_nv040832rm` et écrit les deux mots de l’adresse physique à `+0x10600`.
Il retire ensuite le mappage via `_nv026107rm` et détruit l’espace.
La liaison et son retrait sont des marqueurs dans le banc DMA.
Le banc de chargement contrôle séparément les registres de liaison.

| Point vérifié | GP104 | GV100 |
|---|---|---|
| `KernelBus+0x1c0` | `_nv039578rm`, synchronisation par registre | `_nv039577rm`, page de synchronisation |
| Méthode de l’espace à `+0x78` | `_nv052296rm`, retour zéro sans écriture | `_nv052298rm`, écritures des sous-contextes et du mot à `+0x298` |
| `KernelGmmu+0x178` | `_nv040946rm`, invalidation `0x80000081` puis une synchronisation | `_nv040947rm`, invalidation `0x800000c1` puis deux synchronisations |

Quand les octets GPU `+0x914` et `+0x52fc` sont nuls, la branche vidéo
de `_nv052522rm` à `.text+0xa0b3de` donne l’attribut de cache 1.
Après `_nv052601rm`, le descripteur mémoire porte 1 à `+0x7c`.
`_nv052341rm` passe alors zéro au sixième argument de `_nv026096rm`.
L’ancien descripteur initialisé à zéro produisait `0x10`. Le scénario
`cache_zero` conserve cette variante comme contrôle distinct.

Les neuf cas couvrent aussi les limites de 1 et 2 Mio, trois tables
de pages, une surface qui franchit 4 Gio et des réponses MMU tardives.
Dans le cas nominal, `pmu_bar2::Space::gp104` fournit à Rust l’adresse
`0x04000000` calculée pour une surface de `0x207a00` octets. L’essai
vérifie les arguments du démarrage, le retrait et la libération de
la racine. Aucune adresse de cet essai ne vaut réservation matérielle.

### Depuis InitLocked jusqu’au traitement de la réponse INIT

**[E]** Le banc `nvi3_gp104_pmu_init_oracle.py` reprend la configuration
à cinq clients. Après `_nv051858rm`, le chargement du gestionnaire LS
par `_nv043238rm` fait passer `Falcon+0x3a4` de 1 à 0 et laisse
`Falcon+0x3a7` à 1. Le banc conserve ces valeurs produites par le code
x86. Cette classification ne vérifie pas la signature.

Le descripteur supplémentaire de `0x19d0` octets concerne la mémoire
système. Trois cas DMA couvrent ses deux pages, dont un franchissement
de 4 Gio. Le rejeu Rust compare 5 904 événements et la libération des
deux mappages. Dans le cas nominal, la surface reçoit l’adresse virtuelle
`0x04000000` et le tampon de journalisation `0x04208000`.
Les deux autres cas de chargement injectent séparément `0x56` à la
demande de taille de page ou au mappage de ce tampon. Dans les deux
cas, `_nv052321rm` rend zéro et le chargement atteint l’état 2.
Il faut donc examiner aussi le résultat du mappage.

Le banc restaure cet état après un chargement nominal pour chaque
scénario. Cinq messages testent directement le lecteur de file, dont
un statut d’échec et trois entrées invalides. Cinq attentes bornées
appellent `_nv051854rm`. Un message simulé au premier, deuxième ou
troisième passage déclenche le gestionnaire `_nv052477rm` puis le
lecteur `_nv052433rm`. Le code x86 publie l’état 4 et le bit prêt.
Le troisième passage est le dernier contrôle après expiration.
Une livraison prévue au quatrième passage ou l’absence de message
laisse l’état 2 et produit `0x65`. Le modèle Rust compare le détail
des lectures, écritures, interruptions et délais. Aucun code Falcon
n’est exécuté et aucun message n’a été reçu de la carte.

### Attente de la réponse du PMU et réinitialisation explicite

Sur l’état de sortie nominal de `Load`, `_nv051854rm` ne reçoit aucun
signal INIT et renvoie `0x65` après trois passages dans le service
d’interruptions simulé. Les 48 variantes suivantes repartent chacune
du même état sauvegardé. Le total inclut 39 disponibilités simulées,
5 expirations et 5 retours `0x3f`. Un état de défaut à `provider+0x48`
empêche de conclure à la disponibilité avec le seul octet `Falcon+0x583`.

L’émulateur appelle séparément `_nv052253rm` sur huit copies de l’état
après expiration sans INIT. Quatre appels renvoient zéro, quatre
échouent. Aucun ne relance le PMU. Cette expérience ne démontre ni
une récupération automatique par le pilote ni la reprise physique.

### Reproduction hors ligne

Pour reproduire la comparaison après la création des fichiers
`candidates.json` et `selector.json` ci-dessus, utiliser le même
répertoire privé. Le profil explicite `gp104-pmu` ne change aucun des
conteneurs existants. Garder le fichier extrait local et temporaire.

```bash
NV_RS_580_BINARY="$NV_RS_580_BINARY" "$REA_PYTHON" -B \
  tools/nvi3_gp104_pmu_dma_oracle.py --out "$out/dma"
NV_RS_580_BINARY="$NV_RS_580_BINARY" "$REA_PYTHON" -B \
  tools/nvi3_gp104_pmu_init_oracle.py --gp104-init-out "$out/host"
NV_RS_580_BINARY="$NV_RS_580_BINARY" "$REA_PYTHON" -B \
  tools/nvi3_gp104_fifo_stop_oracle.py "$out/fifo.txt"
"$REA_PYTHON" -B tools/nvi3_gp104_acr_parent_oracle.py --pmu-resident \
  --rm-object "$NV_RS_580_BINARY" --candidate-json "$out/candidates.json" \
  --selector-json "$out/selector.json" --json-out "$out/resident.json" \
  --cycle-vectors "$out/resident.txt" --lifecycle-vectors "$out/lifecycle.txt"
"$REA_PYTHON" -B tools/extract_gv100_firmware.py --family gp104-pmu \
  --rm-object "$NV_RS_580_BINARY" --out "$out/gp104-pmu.fw"
NV_RS_GP104_PMU_PACK="$out/gp104-pmu.fw" NV_RS_GP104_RESIDENT_ORACLE="$out/resident.txt" \
  NV_RS_GP104_LIFECYCLE="$out/lifecycle.txt" \
  NV_RS_GP104_DMA_ORACLE="$out/dma/dma.txt" \
  NV_RS_GP104_LOGGER_ORACLE="$out/dma/logger.txt" NV_RS_GP104_FIFO_STOP="$out/fifo.txt" \
  NV_RS_GP104_LOAD_ORACLE="$out/host/load.txt" NV_RS_GP104_INIT_ORACLE="$out/host/init.txt" \
  cargo test --offline --locked -p nv-rs-core --lib -- \
  gp104_resident gp104_pmu_dma gp104_pmu_logger gp104_pmu_default_deadlines_match_binary \
  gp104_stop gp104_host_init gp104_pmu::layout --include-ignored
```

### Enregistrement et composition WPR du GP104

La [PR amont #758](https://github.com/nvdriver/nvdriver/pull/758) à
[`aab894d7`](https://github.com/forkymcforkface/nvdriver/commit/aab894d710805574fe5b7dc3a34892d3bc5a723a)
fournit le compositeur, les deux réservations dans `InternalHeap` et leurs
tests. Cette copie reprend ce code et adapte son extracteur en conservant
`gp104-pmu` et les sorties habituelles de `--family all`. La famille
explicite `gp104-runtime` contient 34 enregistrements.

Les nouveaux contrôles comparent le Rust aux instructions x86 de 580.178.04
sous Unicorn. Le HAL vaut `0x1f`, l’architecture `0x130` et la variante 4.
Les registres, l’ordre d’inscription, les adresses et les services de
descripteurs sont simulés. Le choix de la liste de clients sur la Max-Q
reste à établir.

| Profil fourni | Taille utile | Taille enregistrée par région |
|---|---:|---:|
| PMU seul | 300 Kio | 384 Kio |
| NVDEC, GPCCS, FECS, PMU, SEC2 | 792 Kio | 896 Kio |

L’oracle WPR exécute `_nv043236rm`, `_nv016949rm`, `_nv043238rm` et
`_nv043215rm`. Après enregistrement, il fournit un descripteur simulé au
rédacteur d’image. Il compare deux sélections NVDEC et le PMU isolé à
chacune des trois adresses `0x1defe0000`, `0xffea0000` et `0x1ffea0000`.
Le test Rust contrôle les neuf SHA-256, le contenu exact du PMU, les
octets après la fin utile et la séparation des allocations graphiques.
À froid, ignorer NVDEC et PMU via `+0x3a8` produit `0x57`. Le masque
`LSFM+0x198 = 0x11` laisse SEC2 seul. Ces deux contrôles ne reproduisent
pas l’image locale FECS, GPCCS et SEC2.

L’oracle ACR exécute séparément `_nv016955rm` sur la demande des cinq
clients. Il vérifie la table ACR du GP104, notamment `+0x1f0` lié à
`_nv016888rm`. Les valeurs initiales `+0x385` et `+0x386` valent 1.
Les trois succès et douze échecs de création ou d’attribution comparent
l’ordre des appels, les retours et les libérations au modèle `acr_load`.

L’oracle du constructeur ACR exécute `_nv016731rm` sur onze cas GP104.
À `.text+0xa3ab5d`, le binaire écrit l’octet bas du réglage
`RMAcrUseCeForShadowCopy`. À `.text+0xa3ab66`, il applique un masque de 1.
Les deux lecteurs du noyau et le modèle Rust utilisent désormais le même
bit de sélection. Une lecture réussie avec 2 sélectionne le CPU et 3 le
moteur de copie. Avec une clé absente, le constructeur simulé conserve 1.
Les lecteurs du noyau refusent toujours de sélectionner la copie CPU
sans lecture explicite réussie. Le profil de test GV100 a imposé 0 pour
la copie CPU. Les deux puces ont la même valeur initiale pour ce champ.
Le modèle `acr_load` refuse encore le chemin par moteur lors de la copie.
Ces essais n’exécutent ni le transfert ni le code Falcon.

Avec le même répertoire privé et les variables de la section précédente,
créer les deux dossiers de résultats en lançant les commandes suivantes.
Choisir un nouveau répertoire pour chaque reproduction.

```bash
NV_RS_580_BINARY="$NV_RS_580_BINARY" "$REA_PYTHON" -B \
  tools/check_gpu_wpr_blob_binary.py --gp104-out "$out/wpr"
NV_RS_580_BINARY="$NV_RS_580_BINARY" "$REA_PYTHON" -B \
  tools/check_gpu_acr_load_binary.py --gp104-init-out "$out/acr"
NV_RS_580_BINARY="$NV_RS_580_BINARY" "$REA_PYTHON" -B \
  tools/check_gpu_lsfm_mask_binary.py --gp104-shadow-out "$out/shadow.json"
sh tools/test_pf_software.sh
sh tools/test_wpr_shadow_owner.sh
"$REA_PYTHON" -B tools/extract_gv100_firmware.py --family gp104-runtime \
  --rm-object "$NV_RS_580_BINARY" --out "$out/gp104-runtime.fw"
NV_RS_GP104_WPR_FIRMWARE="$out/gp104-runtime.fw" NV_RS_GP104_PMU_PACK="$out/gp104-pmu.fw" \
  NV_RS_GP104_WPR_VECTORS="$out/wpr/wpr.txt" NV_RS_GP104_ACR_INIT="$out/acr/init.txt" \
  cargo test --offline --locked -p nv-rs-core --lib -- \
  gpu::wpr_blob::tests::gp104 gp104_acr_init --include-ignored
```

Le transport matériel `gp10x_secure_transport` conserve sa région de
256 Kio. Les nouveaux tests refusent cette taille pour les cinq clients
et restituent les deux réservations en cas d’erreur de décompression.
Changer la constante seule serait incorrect. Le placement existant
utilise la taille comme alignement avec un masque de bits, alors que
896 Kio ne sont pas une puissance de deux. Le chemin à cinq clients
exige un alignement de 128 Kio et deux régions de 896 Kio. La propriété
réelle de la VRAM, les protections, l’authentification, les transferts,
le signal INIT du PMU et la récupération restent à démontrer sur la carte.
Le chemin existant de `gp104_residency::start_acr` prépare SEC2 pour le
chargeur ACR signé avant la relecture WPR. Cette dépendance de démarrage
est distincte de la mise en service ultérieure de SEC2. Le test simulé
ne permet pas de franchir cette étape.

## Essai PMU à la console locale

### Avant de redémarrer

Le premier lancement du 14 décembre a été annulé avant la confirmation.
Le suivant a produit le rapport complet décrit plus haut. La procédure
ci-dessous est conservée pour référence. Aucun nouvel essai n’est demandé.

Sur ce portable, lancer `~/tmp/gp104-pmu signal` dans un terminal local
avec le compte habituel. Le mot de passe sudo éventuel reste sur cette
console. Cette commande appelle uniquement le programme des voyants.
Elle peut être utilisée sous le bureau habituel sans charger de module.
Elle ne crée aucune tentative PMU et ne remplace pas le dernier rapport.

Regarder le clavier pendant les huit secondes du test sans appuyer sur les
touches. Compter les allumages sur **un seul** indicateur. Saisir le
nombre réellement observé. Sans visibilité certaine, Entrée seule puis
arrêt. Conserver le fichier `target/gp104-laboratory/signal-*.log`. Le
test conserve les mesures dans ce fichier et affiche la synthèse après
la réponse. La relecture logicielle ne prouve pas que le voyant est visible.

Le programme cible le rétroéclairage ASUS et les voyants Verr. Maj des
deux interfaces internes identifiées sur le GX501VIK. Il mémorise les
niveaux et les déclencheurs, demande deux secondes éteintes puis deux
secondes allumées par cycle et relit chaque niveau. Une relecture ASUS
supplémentaire a lieu après 350 ms. Le 14 décembre, la première demande
au niveau 3 a été relue à zéro dans les deux journaux. Le programme
retirait alors le rétroéclairage avant la deuxième impulsion.
Dans ce cas précis, les cycles sont maintenant envoyés en entier et ce
voyant est exclu des séquences vérifiées. Toute erreur d’écriture ou de
lecture retire le voyant concerné. Sans deux allumages visibles sur le
même indicateur, rester en session normale. Le programme tente de
restaurer les réglages même en cas
d’interruption. Si la restauration échoue ou si aucune séquence ne
peut être vérifiée, la confirmation est bloquée.

### Dans le démarrage texte NVDRIVER Laboratory

Le mode distinct `pmu-observe` prépare un premier relevé. L’option
`gp104_pmu_observe` est désactivée par défaut. Le mode `local` demeure
limité à la reprise de l’affichage et au contrôle des BAR. Le module
utilisé pour le relevé doit provenir d’un commit intégrant la sonde,
avec son propre reçu, 35 validations hors ligne et le contrôle isolé
du même module. Ne pas réutiliser le reçu d’un ancien module.

La relecture du précédent essai retrouve les revendications complètes
des deux BAR malgré l'erreur du collecteur sur les deux-points du BDF.
Le nouveau module exige que la reprise et les deux réservations
aboutissent avant sa première lecture PMU. Le collecteur contrôle aussi
les ressources Linux après la sonde. Le test appartient à l’utilisateur,
sur une console texte locale du démarrage Laboratory, avec son compte
habituel et sans préfixe sudo. Sauvegarder son travail avant tout
redémarrage. Après `LIVE=PASS VALIDATION=36/36`, une fois les deux
clignotements à nouveau observés sur un même indicateur physique, le
mode dédié exige la confirmation explicite
`OUI PMU`. La reprise peut laisser l’écran noir. Les quatre
clignotements de fin indiquent la sauvegarde du rapport, y compris si
l’essai échoue. Entrée seule annule à la demande de confirmation.
Ne rien taper à l’aveugle. Si l’écran reste noir, le retour peut
exiger un redémarrage manuel qui peut lui-même se bloquer. En cas
d’échec ou d’expiration, ne pas réessayer ni réinitialiser le bus PCI.

Après la reprise des BAR, la sonde lit `0x10a3c0`, `0x10a3c4`,
puis CPUCTL, DMACTL et IDLESTATE aux adresses `0x10a100`, `0x10a10c`,
`0x10a04c`. Elle relève ensuite HWCFG PMU, mode de signature, choix
NVDEC, HWCFG SEC2 et capacité aux adresses `0x10a108`, `0x10ac08`,
`0x21644`, `0x87108` et `0x100ce0`. Elle relit les trois états et
`0x10a3c0`. BOOT0 et BOOT42 viennent de l’identification initiale.
Arrêt au premier refus d’accès, mot invalide, reset maintenu, bit
d’autorisation absent ou changement du premier mot. Aucune écriture
PMU, ouverture du nœud GPU, réinitialisation ou commande de démarrage
dans cette sonde. Le transfert d’affichage lui-même modifie l’état
de la machine.

Après retour au démarrage habituel, lancer `~/tmp/gp104-pmu status`.
Exiger ensemble `LAB_EXIT=0 PHASE=after`, `DISPLAY_HANDOFF=PASS`,
`HOST_APERTURES=PASS` et `PMU_OBSERVATION=PASS`. Le dernier rapport donne
`HALT_NOT_OBSERVED` et `MATCH_PROFILE`. `PMU_RESET` et `PMU_START` restent à
`NON_ATTEINT`, de même que la quiescence des moteurs. Aucun enchaînement
automatique vers un essai actif. Qualifier d’abord la quiescence, la
propriété de la VRAM, les protections WPR/VPR et une procédure de
récupération. Aucun retour nul du lanceur ne remplace ces preuves.

| Champ du rapport | Interprétation et suite hors ligne |
|---|---|
| `PMU_STOP_OFFSET` et `PMU_STOP_RC` | La sonde a refusé la lecture ou la condition de poursuite. Examiner l’adresse et le retour avant toute autre tentative. |
| `PMU_DECISION=SCRUB_BUSY` ou `PMU_BUSY` | Au moins un relevé indique un effacement de mémoire ou une occupation. Aucun arrêt établi. |
| `HALT_CHANGED` ou `HALT_NOT_OBSERVED` | Le bit d’arrêt varie ou manque. Ces relevés ne démontrent ni exécution du firmware ni disponibilité. |
| `HALTED_IDLE_SAMPLES` | Bit d’arrêt présent et absence d’occupation aux deux instants observés. Cela ne couvre ni l’intervalle ni les autres moteurs. |
| `WPR_INPUTS=INVALID` | Mémoire insuffisante pour au moins un bloc d’arguments. Rejeu refusé. |
| `MATCH_PROFILE` ou `REPLAY_REQUIRED` | Comparaison des tailles DMEM, du mode de signature et de la capacité au profil simulé. Les deux sélections NVDEC sont couvertes. Rejouer les valeurs brutes dans les deux cas. |

`~/tmp/gp104-pmu rejouer` reste lié à la copie et au reçu du module de
l’essai. Le lecteur refuse tout rapport incomplet, incohérent ou associé
à un autre module. Ne pas déplacer le reçu vers une révision du pilote
différente. L’ancienne copie conserve sa propre base de simulation.

Pour le contrôle de cette révision, les valeurs décodées du rapport
validé du 14 décembre ont été fournies séparément à la comparaison
hors ligne. Le calcul du placement donne `0x1ffe00000` pour la région
principale. Le binaire NVIDIA 580.178.04 sous Unicorn et le compositeur
Rust donnent 811 008 octets identiques. Le profil de simulation NVDEC 1
de `tools/gp104/replay_wpr.py --self-test` reproduit ces entrées.
La comparaison porte sur
la demande de région, l’image à cinq clients octet par octet, les deux
descripteurs d’arguments et le contenu du PMU extrait séparément. Les
conteneurs temporaires sont supprimés à la fin du rejeu. Ne pas déduire
de leur accord une authentification, un droit d’accès VRAM ou un signal INIT.

## Préparation et contrôle

Exécuter `tools/gp104/laboratory.sh prepare` sans sudo dans un dépôt de
confiance. La préparation utilise une copie propre du commit courant sous
`target/gp104-laboratory/`. Elle ne réapplique aucun patch. Elle exécute la
validation hors ligne, les tests du rapport et les tests avec firmwares
Linux. Les variables de référence `NV_RS_580_BINARY`, `REA_PYTHON`,
`OPEN_GPU_DOC_COMPUTE` et `OPEN_GPU_ROOT` doivent être des chemins absolus
si elles sont utilisées. Pour l’oracle GP104, fournir le binaire 580.178.04
et un Python avec Unicorn et pyelftools. Le reçu associe le commit, le noyau
et le SHA-256 du module. Le fichier privé passé à insmod est vérifié puis
son identifiant ELF est comparé à celui du module chargé.

Le mode `check` vérifie hors ligne le reçu, le module et les preuves de
validation, puis compile la sonde 32 bits. Le module conserve son commit
d’origine. Seules les modifications enregistrées dans Git sous `tools/gp104/`
ou dans ce document sont permises depuis sa construction. Toute autre
modification requiert une nouvelle préparation. Le mode `live` seul
s’arrête après le contrôle isolé. Avant tout essai matériel, respecter
les règles de sécurité applicables de `AGENTS.md`. Le script refuse la
session graphique, les pilotes concurrents, le mauvais identifiant PCI,
une absence de groupe IOMMU ou une deuxième tentative dans le même démarrage.

Le mode `handoff` accepte la console locale ou une connexion SSH externe.
Le mode `inventory` reste distinct et nécessite une connexion SSH externe.
Ne l’utiliser qu’une fois les préconditions d’accès aux sélecteurs WPR/VPR
qualifiées, sur un démarrage dédié. Il écrit les sélecteurs et draine le
DMA PCI. Le résultat attendu de l’ouverture est
`EOPNOTSUPP` (95) après capture et restauration. Cet errno seul ne valide
rien. En cas de blocage ou de délai dépassé, ne pas réessayer.

Les preuves sous `/var/log/nvdriver-gp104/<boot>/handoff-*/` comprennent
`before.iomem`, `after.iomem`, les ressources PCI, les framebuffers, le
journal continu, `kernel.log`, `verdict` et `session.log`. Le décodeur
hors ligne utilise `tools/gp104/laboratory.sh decode < kernel.log` sur une
copie lisible sans sudo. Il refuse les captures partielles ou multiples.

## Limites d’admission

`DISPLAY_HANDOFF` porte sur le framebuffer Linux. `PRIMARY_DISPLAY` ne
décrit pas le scanout. La désactivation du bus master et le drainage PCI
ne prouvent ni l’arrêt des moteurs autonomes ni la retraite des anciens
mappages. Les adresses hôtes de BAR3 ne sont pas des offsets de VRAM.

Le propriétaire par adaptateur conserve l’exclusion du haut de la plage
interne en cas d’échec de copie ou de SEC2. Chaque génération admise est
consommée une seule fois. Il reste à obtenir une génération physique sous
alimentation continue, la preuve de quiescence, la carte complète des
réservations firmware et d’affichage, l’état d’activation des protections,
la publication des tables et la récupération PMU. Ne pas fabriquer
`Confirmed`, `DisabledVerified` ou des listes vides à partir des notes.
Aucune activation RM, UVM ou modeset n’est autorisée par cet inventaire.

Sur la branche [#545 du 13 décembre](https://github.com/nvdriver/nvdriver/blob/f02a6f4661e447c83ac38f7f5a2a280ca138a5b1/src/nvidia/src/gpu/legacy_hal.rs#L228-L266),
le démarrage à froid de la GTX 1080 de bureau `1b80` entre dans le chemin
signé. La Max-Q `1be0` reste à qualifier. Les essais hors ligne avec
[l’extracteur GR de #1475](https://github.com/nvdriver/nvdriver/pull/1475)
montrent que dix des douze fichiers GR extraits de 580.178.04 diffèrent du
[manifeste Linux de #897](https://github.com/nvdriver/nvdriver/blob/bf401c8beb2688baf65e16455304e2748a245c25/tools/firmware/gp104-linux-firmware.sha256).
L’image WPR à trois clients change de contenu tout en conservant sa taille.
Le choix du firmware et la taille de contexte FECS doivent être vérifiés
sur la carte. La procédure locale n’installe aucun firmware.

Les pistes [#358](https://github.com/nvdriver/nvdriver/pull/358) et
[#554](https://github.com/nvdriver/nvdriver/pull/554) concernent d’autres
cartes. Ni la taille de contexte, ni les horloges, ni la séquence de reprise
FIFO de ces cartes ne sont reprises ici. Le sens de l’acquittement TLB
signalé dans [#611](https://github.com/nvdriver/nvdriver/pull/611) reste à
vérifier dans la séquence effective de publication SEC2 avant tout lancement.
