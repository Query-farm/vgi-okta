<p align="center">
  <a href="https://query.farm">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/logo/wordmark-dark.svg">
      <img src="https://query.farm/media-kit/logo/wordmark-light.svg" alt="Query.Farm" width="300">
    </picture>
  </a>
</p>

<h1 align="center">Query Okta Users, Groups, Apps, Policies and the System Log in DuckDB</h1>

<p align="center">
  <a href="https://github.com/Query-farm/vgi-okta/actions/workflows/ci.yml"><img src="https://github.com/Query-farm/vgi-okta/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/Query-farm/vgi-okta/releases/latest"><img src="https://img.shields.io/github/v/release/Query-farm/vgi-okta?sort=semver&color=45632F" alt="Latest release"></a>
  <a href="https://query.farm/products/orchard/connectors/okta/"><img src="https://img.shields.io/badge/docs-Orchard-D9A441" alt="Documentation on Orchard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-0BSD-blue" alt="License: 0BSD"></a>
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/shields/vgi-worker.svg" alt="vgi worker: query.farm" height="20"></a>
</p>

<p align="center"><b>vgi-okta</b> · a <a href="https://query.farm/vgi/">VGI</a> worker by <a href="https://query.farm">Query.Farm</a></p>

Okta Workforce Identity as SQL, read-only, through the
[Okta Management API](https://developer.okta.com/docs/api/openapi/okta-management/guides/overview/):
who exists, which groups and apps they have, how they sign in, who administers the org,
and what happened in the System Log.

<p align="center">
  <a href="https://query.farm/products/orchard/connectors/okta/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/products/orchard/orchard-banner-dark.png">
      <img src="https://query.farm/media-kit/products/orchard/orchard-banner-light.png" alt="Documentation and hosting on Orchard: every function and table with runnable examples; run it yourself or let Query.Farm host it" width="640">
    </picture>
  </a>
</p>

## Quick start

```sql
SET allow_extension_repositories = 'allowed';

CREATE EXTENSION REPOSITORY IF NOT EXISTS query_farm
    WITH PREFIX 'https://duckdb-extensions.query.farm';

INSTALL vgi FROM query_farm;
LOAD vgi FROM query_farm;

ATTACH 'okta' AS okta (
  TYPE vgi,
  LOCATION 'github-auto://Query-farm/vgi-okta'
);

-- The users() result columns (binds only; attach an okta secret and drop
-- LIMIT 0 for rows)
SELECT id, login, status, account_enabled, last_login
FROM okta.main.users()
LIMIT 0;

-- The system_log() result columns (binds only; attach an okta secret and
-- drop LIMIT 0 for rows)
SELECT published, event_type, actor_alternate_id, outcome_result
FROM okta.main.system_log()
LIMIT 0;

-- Active engineers (both predicates become one Okta search)
SELECT login, display_name, department
FROM okta.main.users()
WHERE status = 'ACTIVE' AND department = 'Engineering'
ORDER BY login;
```

## Documentation

- **[Orchard: Query Okta Users, Groups, Apps, Policies and the System Log](https://query.farm/products/orchard/connectors/okta/)**: every function and table, with examples you can run, and setup for each way to run the worker (release binary, signed Docker image, or your own server).
- [Catalog reference](https://query.farm/products/orchard/connectors/okta/#catalog): the full list of functions and tables with their arguments and columns.
- [What is VGI?](https://query.farm/vgi/): the protocol that connects workers like this one to DuckDB.

<p align="center">
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/products/vgi/vgi-logo.png" alt="VGI: Vector Gateway Interface" width="160"></a>
</p>

## Development

```bash
make test-unit                 # bun unit tests (pushdown translation, JWT signing, paging, backoff)
make test-sql                  # test/sql/okta.test through Haybarn 2.0 (stdio)
make test-sql TRANSPORT=http   # …over HTTP (also: launch)
make check                     # everything CI runs
```

## License

0BSD, see [LICENSE](LICENSE). Written by [Query.Farm](https://query.farm).

Copyright 2026 Query Farm LLC - https://query.farm
