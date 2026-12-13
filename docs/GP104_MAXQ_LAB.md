# GP104 Max-Q sur ASUS GX501VIK

## Portée

Le mode Laboratory cible uniquement `0000:01:00.0`, `10de:1be0`, sous-système
`1043:1bf0`. La reprise peut **éteindre la console locale jusqu’au prochain
démarrage**, y compris en cas d’échec ultérieur du probe. Le module ne
reconstitue pas le framebuffer firmware. Il ne faut ni réinitialiser la
carte ni la rattacher au pilote propriétaire pendant cette session.

## Depuis le clavier du portable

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
La première ouverture vérifie que les deux plages sont inchangées et
consomme le droit d’utiliser les réservations une seule fois. La dernière
référence PCI libère les deux plages.

## Observations sur la Max-Q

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
