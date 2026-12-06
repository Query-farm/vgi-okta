# Changelog

## 0.2.1 (2026-12-06)

- Dependency updates:
  - Bump the actions group with 2 updates (#8)
  - Bump the npm group with 4 updates (#9)

## 0.2.0 (2026-11-25)

- VGI protocol 3.4: bump @query-farm/vgi to 0.52.3 and @query-farm/vgi-rpc to 0.30.3. **Requires the
  3.4 vgi extension**: DuckDB 2.0 (`INSTALL vgi FROM query_farm`) or Haybarn 2.0.1+; Haybarn 2.0.0
  still serves the 3.3 extension, which cannot attach this worker.
- The Docker image supports Orchard hosted mode (`VGI_ORCHARD_HOSTED=1`): HTTP only, Orchard Pass
  authentication, large values through the Orchard blob vendor; the HEALTHCHECK uses `HEAD /health`.
- CI and `make` run the SQL tests on haybarn-unittest 2.0.1rc3.

## 0.1.2 (2026-11-16)

- Bump @query-farm/vgi to 0.50.1.
- CI tooling (haybarn-unittest, lint helpers) runs on Python 3.14.

## 0.1.1

- Catalog and schema docs are overviews instead of object lists, and schemas have their own one-line comments (vgi-lint 2.8: VGI173, VGI102).

## 0.1.0

First release: read-only Okta Management API access from DuckDB.

- Table functions: users, user, user_groups, user_factors, groups, group_members,
  group_rules, apps, app_users, app_groups, policy_rules, authorization_servers,
  admin_role_assignments, devices, system_log. Tables: policies, network_zones.
- `okta` secret: ORG_URL plus an SSWS API_TOKEN, or an OAuth 2.0 service app
  (CLIENT_ID + PRIVATE_KEY, private_key_jwt with RS256/ES256).
- Pushdown into Okta search/filter expressions and the System Log since/until window
  (clamped to the 90-day retention). Per-parent collections fan out or narrow on the
  parent id.
- Link-header paging with the cursor in serializable scan state. X-Rate-Limit-aware backoff.
- Entra-aligned column names for UNIONs with the vgi-azure-* workers.

Targets: @query-farm/vgi 0.50 · VGI protocol 3.3 · Haybarn 2.0.1rc3 · vgi-lint-check 2.x (unpinned)
