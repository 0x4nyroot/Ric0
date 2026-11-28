-- Rric00 Evidence-Driven Security Validation Platform
-- PostgreSQL 16+ Database Migration Rollback (Strict Port: 5099)
-- Rollback: 012_phase18_parti4_lab_validation_report.down.sql

BEGIN;

DROP TABLE IF EXISTS public.validation_reports;

COMMIT;
