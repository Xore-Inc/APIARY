# arcane/home

What is left here is read by stacks that stay in this repository, or runs as an Arcane project:

| Folder | Used by |
|---|---|
| `honeypot-elk/` | Elasticsearch setup, Filebeat, Arkime and Zeek settings of the `elk`, `elasticsearch` and `edge-arkime` stacks |
| `honeypot-init/` | one-time jobs that prepare the homeserver |
| `honeypot-keycloak/` | the realm and the scripts that set up sign-in |
| `honeypot-utilities/` | the reporter and other small services of the `utilities` stack |

The sensors are in [apiary-sensors](https://github.com/Xore-Inc/apiary-sensors), the backend in
[apiary-backend](https://github.com/Xore-Inc/apiary-backend). How the parts fit together:
[docs/MODULES.md](../../docs/MODULES.md).
