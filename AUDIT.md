# Audit Assist français belge

## Constat

- L'instance interrogée en lecture seule utilise Home Assistant Core
  2026.12.1. Son manifeste Conversation référence Hassil 3.13.1 et
  `home-assistant-intents` 2026.12.1.
- L'inventaire observé comprend notamment 35 `light`, 120 `switch`,
  288 `sensor`, 2 `climate`, 101 `media_player`, 4 `script`, 65 `scene`
  et 11 zones. Une entité visible n'est pas nécessairement exposée à Assist.
- L'interface Assist affiche 330 entités exposées et l'activation de
  l'exposition automatique des nouvelles entités compatibles. Ce nombre ne
  constitue pas un inventaire vérifié utilisable par le générateur.
- L'éditeur Home Assistant montre le fichier actif
  `custom_sentences/fr/assist_fr_be.yaml` ; son identité complète avec
  l'export local n'a pas été vérifiée. Le dossier `custom_sentences/fr`
  affichait un fichier lors de la consultation.
- L'assistant « Assistant local complet » utilise l'agent Home Assistant,
  faster-whisper pour la transcription et Piper pour la synthèse vocale.
- Le module existant est une bibliothèque de propositions fournies par
  l'hôte, pas un générateur autonome à partir de l'installation. Il ne
  contrôle pas les phrases natives ni les cibles réelles.

## Vérifications et risques de l'export local

L'export existant est un fichier local ignoré par Git. Son analyse avec le
parseur YAML et Hassil versionnés n'a détecté aucune erreur de syntaxe ni
liste inconnue dans les vérifications actuellement implémentées. Six
phrases utilisent un ciblage `name: all`, dont le périmètre doit être
validé explicitement. Les contrôles ne prouvent ni l'exposition, ni les
types de tous les slots, ni la présence des handlers chargés, ni l'absence
de tous les conflits.

Pour « allume toutes les lumières », l'export local fournit `HassTurnOn`
avec `name: all` et `domain: light`. Le handler Core traite `all` comme
absence de filtre de nom : sans zone ni étage, cette formulation peut donc
viser tous les éclairages correspondants exposés, pas uniquement une pièce.
Son inclusion exige une revue explicite du périmètre. La grammaire native
simplifiée utilisée hors ligne n'a pas produit de candidat pour cette phrase ;
cela ne prouve pas l'absence d'une correspondance native dans le contexte réel.

En test hors ligne avec le nom synthétique `salon`, « allume salon » a
produit plusieurs candidats natifs (`area` et `floor`) et, avec l'export,
un candidat supplémentaire `name`. Le choix réel dépend du contexte, des
entités et du moteur Home Assistant ; ce test ne prouve aucun ciblage réel.

Le code Core 2026.12.1 confirme notamment que
`HassClimateSetTemperature` exige `temperature` numérique et sélectionne
un thermostat compatible. `HassMediaSearchAndPlay` exige `search_query` et
un lecteur prenant en charge recherche et lecture. Ces constats ne
certifient pas les autres intentions ou leurs slots.

## Changements et limites restantes

- Parseur YAML réel et refus des clés dupliquées ; audit Hassil optionnel.
- Sauvegarde ciblée `.bak` avant écrasement explicitement autorisé ; une
  sauvegarde existante n'est pas remplacée.
- Sélection interactive de switches exposés, individuelle, complète ou
  vide par défaut. Elle ne crée aucune commande et ne prouve pas qu'une
  cible sera résolue sans ambiguïté.
- Propositions déterministes limitées à des entités dont le nom Assist,
  l'exposition et les contraintes ont été vérifiés dans un inventaire
  complet. Elles restent des aperçus et ne peuvent pas être exportées
  directement.
- Tests de reconnaissance Hassil hors ligne avec tableau de résultats et
  vérification partielle de schémas de slots de Core 2026.12.1.
- Diagnostic distinct de la transcription, de l'intention, de la cible et
  de l'exécution lorsque les observations nécessaires sont fournies.
- Inventaire incomplet : les propositions précédentes sans correspondance
  restent dans les éléments conservés.

La collecte d'un inventaire complet de l'installation, la validation complète
des intentions et des slots, la détection exhaustive d'ambiguïtés et un
nouvel export réel sûr ne sont pas encore disponibles. En particulier,
les expositions individuelles et la nature des cibles n'ont pas encore été
vérifiées complètement pour produire des commandes ciblées conformes au choix
de l'utilisateur.
Aucun fichier actif n'a été remplacé, rechargé ou testé par action.

## Phrases testées sans action

Tests avec `conversation/agent/homeassistant/debug`, langue `fr`, sans
identifiant de satellite ni appareil. Ce débogage ne lance pas d'action ;
ses cibles prédites ne prouvent pas le résultat d'une exécution.

| Phrase | Attendu | Débogage sur l'instance |
| --- | --- | --- |
| Quelle température fait-il dans le salon | `HassClimateGetTemperature` | Aucune correspondance retournée |
| Éteins le sapin | `HassTurnOff` | Correspondance native ; le débogueur prédit une cible de domaine `switch`, non autorisée par le générateur |
| Coupe le son de la télévision | `HassMediaPlayerMute` | Intention native approchée, mais nom non résolu et `match: false` |
| Allume toutes les lumières | `HassTurnOn` | Correspondance personnalisée, `name: all`, domaine `light` ; aucune cible explicite retournée par le débogueur |
| Mets en pause | `HassMediaPause` | Intention native approchée, nom non résolu et `match: false` |
| Monte le son | `HassSetVolumeRelative` | Intention native approchée, `volume_step: up`, mais `match: false` ; motif à vérifier |
| Quelle heure est-il | `HassGetCurrentTime` | Correspondance native |

Le test réel du sapin illustre que les phrases natives peuvent déjà cibler
un interrupteur, indépendamment des restrictions du générateur. Aucune
conclusion sur l'autorisation ou la sécurité de cet interrupteur n'en découle.
Le test hors ligne « allume salon » a produit plusieurs candidats ; le
choix et les cibles réels restent à vérifier.

## Sources

- https://github.com/home-assistant/core/blob/2026.12.1/homeassistant/components/conversation/manifest.json
- https://github.com/home-assistant/core/blob/2026.12.1/homeassistant/components/conversation/http.py
- https://github.com/home-assistant/core/blob/2026.12.1/homeassistant/components/climate/intent.py
- https://github.com/home-assistant/core/blob/2026.12.1/homeassistant/components/media_player/intent.py
- https://github.com/home-assistant/core/blob/2026.12.1/homeassistant/helpers/intent.py
- https://www.home-assistant.io/voice_control/custom_sentences_yaml/
