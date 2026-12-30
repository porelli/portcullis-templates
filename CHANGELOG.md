# Changelog

Notable changes to the default templates, newest first. Templates are not
versioned individually; entries are dated by the commit that lands on `main`.

## Unreleased (app instances and extra domains)

### Logo lint: 256 KiB cap, at most 64 namespace declarations

User ruling 2026-12-28: the logo lint's size cap (contract §3) is 256 KiB (262144 bytes), up
from 64 KiB, in `tests/svgsafe.py` (reason "over 256 KiB"), `tests/validate.py` and the
schema. One rule is new: at most 64 namespace declarations (`xmlns`, `xmlns:*`) in a logo
("more than 64 namespace declarations"; shipped logos have at most 2), so a large logo of
re-declared prefixes can't make the Hub's check slow; shared vectors added. Every other rule
is unchanged. The Hub and the docs generator use the same rules.

### Nine more ArtCraft logos

With the 256 KiB cap above, the nine ArtCraft templates whose official icons are traced drawings
ship them: each is upstream's `assets/app-icon/<app>-small.svg` at a commit, losslessly
optimised with svgo 4.1.0 `--multipass` and precision 2 (98-198 KB, 0 pixels differ from
upstream with rsvg-convert at 256 and 64 px), with a REUSE sidecar. Sources:

- `designcraft`: <https://github.com/storytold/designcraft/blob/401d0d1788f54e631b8b5a15951e1016dfd7f0f2/assets/app-icon/designcraft-small.svg> (MIT OR Apache-2.0)
- `effectcraft`: <https://github.com/storytold/effectcraft/blob/abfcc7cae8fd67f0f3cbaec04b14806ced3eb0cd/assets/app-icon/effectcraft-small.svg> (MIT OR Apache-2.0)
- `figcraft`: <https://github.com/storytold/figcraft/blob/65740434d8d753db6ef353f7dc76c609207dfff3/assets/app-icon/figcraft-small.svg> (MIT OR Apache-2.0)
- `filmcraft`: <https://github.com/storytold/filmcraft/blob/ac0624ea55d7bb2b5992c8e3d0504b272f6c3985/assets/app-icon/filmcraft-small.svg> (MIT OR Apache-2.0)
- `lightcraft`: <https://github.com/storytold/lightcraft/blob/061a81786abcf329e36ac10b6005fd00718387cb/assets/app-icon/lightcraft-small.svg> (MIT OR Apache-2.0)
- `pdfcraft`: <https://github.com/storytold/pdfcraft/blob/958a19d8f0a3d418a2e5f22d94bcd54d2f7681df/assets/app-icon/pdfcraft-small.svg> (MIT OR Apache-2.0)
- `photocraft`: <https://github.com/storytold/photocraft/blob/072a1e96fe28c203818ac1e7cf00fcc3ad1ce6c0/assets/app-icon/photocraft-small.svg> (MIT OR Apache-2.0)
- `texturecraft`: <https://github.com/storytold/texturecraft/blob/74f6d77023c32594246cec1b06353d44fab1d40b/assets/app-icon/texturecraft-small.svg> (MIT OR Apache-2.0)
- `vectorcraft`: <https://github.com/storytold/vectorcraft/blob/a3b022d2ba7d52dd26e117f49e9627a29191d0dc/assets/app-icon/vectorcraft-small.svg> (MIT OR Apache-2.0)

### Logos everywhere unless forbidden

User ruling 2026-12-28: a template gets its project's official logo unless the project's own
licence or trademark terms explicitly forbid showing it to identify the app in a catalog
(terms against modification or implied endorsement are followed, not a reason to skip). This
replaces the ux3 rule (logos only where the mark's terms are clear). 27 logos added, each the
original mark from the project's repository at a commit or its press kit / brand page, with
the lint's minimal cleaning (metadata, comments, hidden layers; CSS written as presentation
attributes) and a REUSE sidecar; every one renders pixel-identical to upstream with
rsvg-convert, except firefly-iii, whose upstream file has no viewBox (the drawing's bounding
box was added). Marks with brand terms only use `LicenseRef-<Project>-Trademark` in
`LICENSES/`. Home Assistant and ESPHome are CC BY-NC-SA 4.0 (non-commercial). Sources:

- `adguard`: <https://github.com/AdguardTeam/AdGuardHome/blob/6da9aec3b54d59fa7f2dad2027e26fae820c9700/client_v2/public/assets/favicon.svg> (GPL-3.0-only)
- `ai-chat`: <https://github.com/danny-avila/LibreChat/blob/8f20fb28e549949b05e8b164d8a504bc14c0951a/client/public/assets/logo.svg> (LicenseRef-LibreChat-Trademark)
- `cloudbeaver`: <https://github.com/dbeaver/cloudbeaver/blob/45329334f3b0f33c1b21a1e954f12f8516ce42bf/webapp/packages/core-app/public/favicon.svg> (Apache-2.0)
- `deckcraft`: <https://github.com/storytold/deckcraft/blob/322d85074e07aef96e297e3d0505e26fc5a645e8/assets/app-icon/hicolor/scalable/apps/ai.storyteller.deckcraft.svg> (MIT OR Apache-2.0)
- `docs`: <https://github.com/squidfunk/mkdocs-material/blob/56b96b4d799174d48d36613d70ffac9b964171cc/src/templates/.icons/logo.svg> (MIT)
- `dokuwiki`: <https://github.com/dokuwiki/dokuwiki/blob/b54fc5824810f2709b1221caf784143874a10a3d/lib/tpl/dokuwiki/images/logo.svg> (GPL-2.0-only)
- `esphome`: <https://github.com/esphome/esphome.io/blob/a0ea70c657e37901fc6c6cdf39ebe0ec304924d9/public/images/logo.svg> (CC-BY-NC-SA-4.0)
- `firefly-iii`: <https://github.com/firefly-iii/docs/blob/9cfdd883c2a2b6e66050d6569faf5cab0bca7df7/docs/docs/images/explanation/more-information/logo/logo.svg> (CC-BY-SA-4.0)
- `gitea`: <https://github.com/go-gitea/gitea/blob/f8a668ab0c098476a47b9d96fb061fa31fec78ef/assets/logo.svg> (MIT)
- `gridcraft`: <https://github.com/storytold/gridcraft/blob/5f7137ca01f4147913f3ddff728e2853d9f9bf3d/assets/app-icon/gridcraft.svg> (MIT OR Apache-2.0)
- `homeassistant`: <https://github.com/home-assistant/assets/blob/557331a847ba4d9b91d29a12b2951ea078c896d7/logo/home-assistant-logo.zip> (member home-assistant-logomark-color-on-light.svg) (CC-BY-NC-SA-4.0)
- `immich`: <https://github.com/immich-app/immich/blob/2de9a92fba52ee20795a4b03a9ffad5d129a5aa9/design/immich-logo.svg> (AGPL-3.0-only)
- `kanboard`: <https://github.com/kanboard/kanboard/blob/a88788f3fca9a30c0373a0e4a21a2318c1ee4b4c/assets/img/inkscape-optimized-icon.svg> (MIT)
- `litellm`: <https://www.litellm.ai/live/cdn.prod.website-files.com/69eb241da3f923869c226875/6abe9abc2367e992580e9e96_litellm-monogram-blue.svg> (LiteLLM brand assets, retrieved 2026-12-28) (LicenseRef-LiteLLM-Trademark)
- `matrix`: <https://github.com/matrix-org/matrix.org/blob/88ea24fb7df69a6f7bd6d9d6590a9d10c1d2a70a/static/branding/icons/matrix-icon.svg> (LicenseRef-Matrix-Trademark)
- `mealie`: <https://github.com/mealie-recipes/mealie/blob/d3e41582ae7e7c2fdcfa53fbdaefbbf8cce481a7/frontend/public/icons/safari-pinned-tab.svg> (AGPL-3.0-only)
- `motioneye`: <https://github.com/motioneye-project/motioneye/blob/601bcfb8cd7066f04e001d51bb8de2d7db892682/logo/logo-simple.svg> (GPL-3.0-or-later)
- `netbird`: <https://netbird.io/media/press/netbird-logomark-orange.svg> (Netbird press kit, retrieved 2026-12-28) (LicenseRef-Netbird-Trademark)
- `nextcloud`: <https://github.com/nextcloud/server/blob/f2afccfd569b7c6de0234514a321409dc238dc2a/core/img/favicon.svg> (LicenseRef-Nextcloud-Trademark)
- `oxicloud`: <https://github.com/AtalayaLabs/OxiCloud/blob/54639d466af20334e1bab38d39133b3df14ab16e/frontend/static/logo/logo-plain.svg> (MIT)
- `pihole`: <https://github.com/pi-hole/graphics/blob/6e9d354cd452a3df7bbace9da3a9501ef354a099/Vortex/Vortex.svg> (MIT)
- `samba`: <https://www.samba.org/samba/images/samba_logo_2010_grey.svg> (retrieved 2026-12-28; Last-Modified 2016-10-20) (LicenseRef-Samba-Trademark)
- `scrutiny`: <https://github.com/AnalogJ/scrutiny/blob/8482272d45aaf4a6a32a1585b03e07a3c79a0682/webapp/frontend/src/assets/images/logo/scrutiny-logo-dark.svg> (CC-BY-3.0 AND MIT)
- `soundcraft`: <https://github.com/storytold/soundcraft/blob/04d222069dc7ccc4425beaf9fcbcd2f46124bfb5/assets/app-icon/icon.svg> (MIT OR Apache-2.0)
- `stalwart`: <https://github.com/stalwartlabs/stalwart/blob/a4e3b1edebb6ed321292b273f7e09c186f39aa1c/img/logo-red.svg> (AGPL-3.0-only)
- `wiki`: <https://github.com/requarks/wiki/blob/fe38f4c7e5a2e0a97020c03911791ec53e42fea1/frontend/public/_assets/logo-wikijs.svg> (AGPL-3.0-only)
- `wordcraft`: <https://github.com/storytold/wordcraft/blob/435194f7c2f1ed009e9ada47bdcf7b4780807c60/assets/app-icon/wordcraft.svg> (MIT OR Apache-2.0)

Not shipped (checked 2026-12-28): Mattermost, GitLab, Grafana, Plex, Guacamole (ASF) and
Firefox Sync (Mozilla) need written permission for this use of their logos; the ArtCraft
shared raven (craft-anything) is under brand terms that need written permission; Actual
Budget (white-only SVG); CADCraft (no SVG).

### firefox-sync: admin UI on its own host; syncstorage-rs 0.25.1

syncstorage-rs 0.24.0 → 0.25.1 (no schema change; its new FxA delete-data
endpoint stays off). porelli/firefox-sync's admin UI (`firefox-sync-admin`) on
its own host (`firefox-sync-admin.<domain>`): Portcullis sign-in with the
instance's admin group required on every path (`admin_paths: ["/"]`), then its
own OIDC sign-in (Keycloak client `firefox-sync-admin`, admin group only, no
password). It runs in upstream's *access managed elsewhere* mode
(`ADMIN_ACCESS_EXTERNAL`): max users, the allowlist and sign-ups are read-only
and refused server side. porelli's init (`firefox-sync-db-init`) now runs before
`revoke.sql` (its own transaction: no role but the owner may run porelli's
SECURITY DEFINER functions or write the allowlist, even when the guard then
fails) and `guard.sql`, which keeps the only allowlist trigger, writes the list and narrows
the admin UI's grants (no allowlist functions, no max-users write). Only the
Sync role and the admin UI's reader may connect to the Sync database. Exactly
`/` of the sync host redirects to the admin host. `tests/validate.py`: a custom
template may put `portcullis-auth@docker,portcullis-groups@docker` on a router
only where `auth.admin_paths` covers every path it serves.

### Relative binds stay in the template's own files (ux2)

A template's relative bind sources are now only `./templates/<id>/…` and
`./certs/ca-bundle.crt` (contract §3; `tests/validate.py` and the Hub agree):
the core checkout holds every instance's data, so `./appfiles/…`, `./secrets`,
`..` and symlinked escapes are refused, and no volume entry may use `$`
interpolation in any form (no shipped template did). Round 4: a bind source without `./` is
relative too, `~` sources are refused, the CA bundle binds read-only only,
an unreadable volume entry is refused, and top-level volumes may not set
`driver` / `driver_opts` (none of the 52 did). The data-file name
`mail-admin` is reserved. **docs** no longer serves core's `./docs` directory: it serves its
own placeholder page (`docs/docs/index.md`), pointing at the published
documentation.

### Marketplace fields: long descriptions, logos, minimum resources (ux3)

Every template gets a `long_description` (Markdown, the `auth.notes` rules; contract §3
"Catalog fields"), shown in the Hub's Marketplace drawer. `resources` is set only where the
project's own documentation states a minimum: immich (6 GB RAM), gitlab (8 GB: its
installation requirements say a single node "can run with at least 8 GB of memory" in
memory-constrained environments, 16 GB being the baseline), netbird (2 GB), mattermost (2 GB, its smallest single-server
size), wiki (1 GB), grafana (512 MB) and pihole (512 MB RAM, 2 GB disk). No template has
`screenshots` yet. `category` is now one of 16 fixed slugs; mattermost moves from
`productivity` to `communication`, next to matrix.

`logo.svg` ships only where the project publishes an SVG logo in its own repository under a
licence that allows redistribution and no company holds the mark without published terms.
Each file is the upstream file with editor metadata, comments, `version` / `xml:space` and
hidden paths removed and `style` / CSS class properties written as presentation attributes
(`tests/svgsafe.py`, the logo lint); the drawing is unchanged. Each logo has a REUSE sidecar
`logo.svg.license` (copyright holder, SPDX licence, source, changes; contract §3), and the
licence texts are in `LICENSES/`. The logos identify their projects; any trademark stays its
owner's. Sources:

- `headscale`: <https://github.com/juanfont/headscale/blob/f00c412cde4a000cc091037f926519b99ceb7626/docs/assets/logo/headscale3-dots.svg> (BSD-3-Clause)
- `jellyfin`: <https://github.com/jellyfin/jellyfin-ux/blob/9e27258e873f64edaa9c5955e753978975ed5589/branding/SVG/icon-transparent.svg> (CC-BY-SA-4.0)
- `paperless`: <https://github.com/paperless-ngx/paperless-ngx/blob/fbadc2e1b8c34f80b48be0766cae7168e0e8ec24/docs/assets/logo_leaf.svg> (GPL-3.0-only)
- `vaultwarden`: <https://github.com/dani-garcia/vaultwarden/blob/d57b69952db6eb12987a9668fea6b72df79cfa41/resources/vaultwarden-icon.svg> (AGPL-3.0-only)
- `vikunja`: <https://github.com/go-vikunja/vikunja/blob/5b9d4fcc720fe65548ab6c3f7c974c12b28d13af/frontend/originalMedia/images/logo.svg> (AGPL-3.0-or-later)
- `zigbee2mqtt`: <https://github.com/Koenkk/zigbee2mqtt/blob/9c505fd75f503a91a61244d6f0efa0e37d81a7b0/images/logo_vector.svg> (GPL-3.0-only)

Not shipped (checked 2026-11-20): Gitea (mark held by CommitGo / Gitea Ltd, no published
terms), Immich (FUTO, no published terms), OxiCloud (a trademark notice without terms),
LibreChat (trademark terms not verified), Scrutiny (its glasses come from a Noun Project
icon, terms not verified), Nextcloud (its logo is `LicenseRef-NextcloudTrademarks`), Home
Assistant (CC BY-NC-SA), Actual Budget (white-only mark), DokuWiki and Kanboard (CSS a plain
lint can't keep), and projects whose logo terms are a trademark policy only.

### stalwart: the read-only mail admin view

The `stalwart` template gets the optional `mail.admin_view` (contracts
§3.5, §19.13): a new `admin-view` service (`mailctl admin-view`, the adapter
image) that the Hub routes `mail-admin.<main domain>` to, full
administrators only. The bootstrap job makes the read-only role
`portcullis-viewer` and its account and writes its password to the new
`viewer_key` volume (group 2011, mailview); Stalwart serves its web admin
(the bundle pinned in the mailctl image) at `/admin` on a TLS listener
answered only to `admin-view`. Every write is refused by Stalwart itself.
Needs a mailctl image with `admin-view` (the pin is bumped separately).

### Template contract v3 settings (breaking)

Every template declares its settings in the contract v3 form (`settings:
{sections, options}`, typed options with lowercase keys, scopes, explicit
deliveries; contracts §13), validated by `tests/validate.py` as the Hub does.
No installs exist, so nothing is migrated: settings saved under v2 are not
carried over and have to be entered again.

- Typed options instead of free text: user pickers (guacamole, kanboard
  admin), lists (matrix federation peers, scrutiny disks, motionEye
  cameras), a multi-choice (paperless OCR languages), secrets (headscale API
  key, Plex claim token, Zigbee2MQTT MQTT password), time zones, IP
  addresses, device paths, and the Craft release version / SHA-256 pair.
- Plex runs as the "Plex user id / group id" settings (default 1001:1001, the image's own plex user);
  Jellyfin and Plex mount the library folders read-only.
- Pilots: Immich storage quota and role per group (token claims, at the
  next sign-in), trash days and machine learning; Grafana role per group
  (Viewer / Editor / Admin, header on every request: Admin is no longer a
  manual promotion, and a role changed in Grafana's UI is overwritten);
  Nextcloud default quota and trash retention applied live through occ;
  Firefox Sync's allowlist from the account ids people enter themselves.
- Firefox Sync: the "Allowed accounts" setting is gone. Members of
  `users_firefox-sync` (created on enable) enter their Mozilla account id
  on My apps; ids not tied to a person go in "Other allowed accounts".

### New templates

- **Firefox Sync** (`firefox-sync`): Mozilla's syncstorage-rs 0.24.0 (the
  porelli/firefox-sync PostgreSQL build) for Mozilla accounts. The host is
  open (Firefox's Sync requests carry no cookie or client certificate), and
  only Mozilla account ids on its allowlist can sync (empty = nobody): the
  ids members of `users_firefox-sync` enter themselves on My apps, plus the
  instance's "Other allowed accounts". The public server runs as a database
  role that can't touch the allowlist.
- **Vikunja** (`vikunja`): to-do lists and kanban boards, OIDC only (no
  password login, sign-up or invite links). Sign-in restricted to
  `users_vikunja` by the Hub's Keycloak access role. Link sharing is a
  setting, off by default.
- **Home Assistant** (`homeassistant`): native OIDC through the pinned
  auth_oidc integration, restricted to `users_homeassistant` in Keycloak
  (`keycloak_access_role: true`); the `homeassistant-init` job closes
  onboarding, installs auth_oidc and trusts only Traefik as proxy.
- **OxiCloud** (`oxicloud`): native OIDC only (`OXICLOUD_AUTH_METHODS=oidc`,
  no email account linking), login gated to `users_oxicloud`; the
  `oxicloud-init` job closes the first-run setup endpoint.
- **Mattermost** (`mattermost`, Team Edition): forward-auth gated to
  `users_mattermost` (Team Edition has no usable SSO); e-mail sign-up and
  plugin uploads off, plugin signatures required (pinned bundles signed per
  start by `mattermost-plugins`), bootstrap admin set by `mattermost-init`.

- **ESPHome** (`esphome`): ESPHome Device Builder (ESPHome 2026.10.1) behind
  forward-auth + group-gate and a Traefik-only gate; no dashboard password,
  bridge networking (no mDNS: give devices a fixed address), optional serial
  port setting for flashing from the server.
- **Zigbee2MQTT** (`zigbee2mqtt`): Zigbee2MQTT 2.14.3 and its frontend behind
  the same gate; USB coordinator (device setting) or network coordinator;
  onboarding wizard off; external JS off by default; bundled Mosquitto 2.1
  (no anonymous clients, generated `zigbee2mqtt` / `homeassistant` users,
  allowlist ACL for Home Assistant) with an optional host MQTT port (default
  127.0.0.1), or an existing broker.
- **motionEye** (`motioneye`): motionEye 0.44.0 behind the same gate; its own
  admin/user login stays as a second step with generated passwords (never
  the empty default); up to four local cameras, a storage-folder setting.

### Upgrade notes

- **Nextcloud: admins must be in `users_nextcloud`.** The template now sets
  `auth.keycloak_access_role: true`: Keycloak lets only members of the access
  group (`users_nextcloud`, or `users_<instance-id>`) sign in. A member of
  `admin_nextcloud` who isn't also in `users_nextcloud` was let in before (by
  user_oidc's group whitelist) and is now denied. Before upgrading, add every
  existing Nextcloud admin to `users_nextcloud` (Hub → Users & Groups).
- Paperless-ngx, Vaultwarden and GitLab also set `keycloak_access_role: true`;
  their sign-in already required the access group (login-path gate), so
  nothing changes for their users.
- Vaultwarden runs with `SSO_ONLY`: the email + master password login is off;
  the master password only decrypts the vault after the SSO login.
- Jellyfin: the SSO plugin is pinned (version + sha256) and installed before
  Jellyfin starts; the local `admin` loses its password login (setup moves it
  to the plugin's provider).
- Guacamole: header logins as `guacadmin*` are refused (403); new databases
  name the built-in administrator `guacadmin-<generated suffix>`.
