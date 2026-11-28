-- deployments/migrations/015_phase21_27_validation_catalog_sync.down.sql
BEGIN;
DELETE FROM public.playbooks WHERE id LIKE 'playbook_%';
DELETE FROM public.plugins WHERE domain_family IN ('weblogic','client','ad','net','cloud','k8s','cicd','proto') AND NOT EXISTS (SELECT 1 FROM public.validation_runs vr WHERE vr.plugin_id = public.plugins.id);
COMMIT;
