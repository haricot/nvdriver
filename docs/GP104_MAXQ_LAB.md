# GP104 Max-Q sur ASUS GX501VIK

## Portée

Le mode Laboratory cible uniquement `0000:01:00.0`, `10de:1be0`, sous-système
`1043:1bf0`. La reprise peut **éteindre la console locale jusqu’au prochain
démarrage**, y compris en cas d’échec ultérieur du probe. Le module ne
reconstitue pas le framebuffer firmware. Il ne faut ni réinitialiser la
carte ni la rattacher au pilote propriétaire pendant cette session.

Le script propose deux essais distincts. `handoff` s’arrête après le probe.
`inventory` inclut ce probe puis tente une seule ouverture de diagnostic.
Il ne s’agit pas d’un démarrage CUDA. Les deux modes exigent une session
Laboratory dédiée et un accès SSH indépendant. Ne pas les enchaîner sur un
même démarrage.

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

## Traces disponibles avant ce changement

- **Exécution physique du pilote de remplacement, 12 décembre 2026**, démarrage
  `6965c56c-ef8c-4abf-89d4-98797ce7f1c5`. Le journal place le framebuffer
  à l’offset `0x01000000` dans BAR3 `0xc0000000–0xc1ffffff`. BAR1 couvre
  `0xb0000000–0xbfffffff`. Le refus global `-16` ne permet pas de désigner
  la première demande refusée. Le nouveau rapport conserve les propriétaires
  de chaque plage avant et après le probe.
- **Exécution physique du pilote de remplacement, 2 décembre 2026**, démarrage
  `d9919256-70a4-4f6a-ac72-a66453976818`. WPR1 présente des bornes inversées.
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

Avant **tout essai matériel**, satisfaire la validation et les conditions
de sécurité de `AGENTS.md`. Une exécution hors ligne omet le contrôle
`live`. Elle ne vaut pas autorisation matérielle. Prévoir un second shell
root déjà ouvert sur une autre connexion SSH. Vérifier la persistance de
`/var/log` et la disponibilité du journal noyau. Le script refuse la session
graphique, les pilotes concurrents, le mauvais identifiant PCI, une absence
de groupe IOMMU ou une deuxième tentative dans le même démarrage.

Pour le seul transfert, le mode prévu est `tools/gp104/laboratory.sh handoff`
depuis un autre ordinateur en SSH. Ne sélectionner `inventory` qu’une fois
les préconditions d’accès aux sélecteurs WPR/VPR qualifiées. Ce mode écrit
les sélecteurs et draine le DMA PCI. Le résultat attendu de l’ouverture est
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

Les pistes [#358](https://github.com/nvdriver/nvdriver/pull/358) et
[#554](https://github.com/nvdriver/nvdriver/pull/554) concernent d’autres
cartes. Ni la taille de contexte, ni les horloges, ni la séquence de reprise
FIFO de ces cartes ne sont reprises ici. Le sens de l’acquittement TLB
signalé dans [#611](https://github.com/nvdriver/nvdriver/pull/611) reste à
vérifier dans la séquence effective de publication SEC2 avant tout lancement.
