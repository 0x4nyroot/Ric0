-- Rric00 Evidence-Driven Security Validation Platform
-- PostgreSQL 16+ Plugin Catalog Schema Rollback (Target Port: 5099)

DROP INDEX IF EXISTS idx_plugins_is_active;
DROP INDEX IF EXISTS idx_plugins_category;
DROP INDEX IF EXISTS idx_plugins_mitre_technique_id;
DROP TABLE IF EXISTS plugins;
