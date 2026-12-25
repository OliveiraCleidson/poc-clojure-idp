CREATE ROLE idp_migrator LOGIN PASSWORD 'synthetic-migration-only';
CREATE ROLE idp_admin LOGIN PASSWORD 'synthetic-admin-only';
CREATE ROLE idp_operator NOLOGIN;
GRANT idp_operator TO idp_admin;
CREATE ROLE idp_runtime LOGIN PASSWORD 'synthetic-runtime-only';
CREATE DATABASE poc_idp_local_test OWNER idp_migrator;
