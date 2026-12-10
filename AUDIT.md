# Audit Assist français belge

## Constat

- L'instance interrogée en lecture seule utilise Home Assistant Core
  2026.12.1. Son manifeste Conversation référence Hassil 3.13.1 et
  `home-assistant-intents` 2026.12.1.
- L'inventaire observé comprend notamment 35 `light`, 120 `switch`,
  288 `sensor`, 2 `climate`, 101 `media_player`, 4 `script`, 65 `scene`
  et 11 zones. Une entité visible n'est pas nécessairement exposée à Assist.
- L'exposition effective n'est pas fournie par les outils disponibles. Le
  fichier actif, les autres fichiers personnalisés et les intentions
  configurées ne sont pas accessibles : l'export local n'est pas une copie
  vérifiée de la configuration active.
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
l'exposition inconnue interdit ici
la production de commandes ciblées conformes au choix de l'utilisateur.
Aucun fichier actif n'a été remplacé, rechargé ou testé par action.

## Phrases à tester sans action

| Phrase | Attendu | Vérification |
| --- | --- | --- |
| Quelle température fait-il dans le salon | `HassClimateGetTemperature` | Aucune correspondance hors ligne avec le contexte synthétique ; non vérifié sur l'instance |
| Allume salon | `HassTurnOn`, cible éclairage autorisée | Candidats multiples hors ligne ; cible réelle non vérifiée |
| Éteins le sapin | `HassTurnOff` | Correspondance native hors ligne avec un nom synthétique ; cible réelle non vérifiée |
| Coupe le son de la télévision | `HassMediaPlayerMute` | Correspondance native hors ligne avec un nom synthétique ; lecteur réel non vérifié |

Core 2026.12.1 propose la commande WebSocket de débogage non exécutante
`conversation/agent/homeassistant/debug`, mais elle n'est pas exposée par
les outils MCP disponibles. Une reconnaissance hors ligne et une réponse
de débogage ne prouvent pas la réussite d'une action.

## Sources

- https://github.com/home-assistant/core/blob/2026.12.1/homeassistant/components/conversation/manifest.json
- https://github.com/home-assistant/core/blob/2026.12.1/homeassistant/components/conversation/http.py
- https://github.com/home-assistant/core/blob/2026.12.1/homeassistant/components/climate/intent.py
- https://github.com/home-assistant/core/blob/2026.12.1/homeassistant/components/media_player/intent.py
- https://github.com/home-assistant/core/blob/2026.12.1/homeassistant/helpers/intent.py
- https://www.home-assistant.io/voice_control/custom_sentences_yaml/
