-- 081_workspace_podnaloge.sql
-- DELOVNI PROSTOR v2: PODNALOGE IN PRIORITETA (Martin 16. 12. 2026, outly-backend#461; docs/DECISIONS.md 2026-12-16, ARCHITECTURE I75).
-- Glavna naloga (parent_task_id IS NULL) ima pod sabo podnaloge (ena raven; to preverja koda v workspace.js, ne baza); vsaka naloga ima prioriteto
-- 0 = low, 1 = normal, 2 = high, 3 = urgent (API vrne niz). Razdelek podnaloge je enak razdelku glavne (preverja koda).
-- SAMO DODAJANJE: 2 nova stolpca in 2 indeksa na workspace_tasks. Nobenega UPDATE/DELETE obstojecih podatkov: vse obstojece naloge postanejo glavne (parent_task_id NULL)
-- s prioriteto normal (privzeta vrednost 1; ADD COLUMN s konstantnim DEFAULT v PostgreSQL 11+ ne prepise tabele, samo katalog).
-- Tuji kljuc parent_task_id -> workspace_tasks(id) je znotraj workspace_* (ne na `users`, glej 080), pokrit z delnim indeksom z vodilnim stolpcem kljuca (I65).
-- Naloge se brisejo mehko (deleted_at), zato kaskade v bazi ni: DELETE /workspace/tasks/:id v ISTI transakciji mehko izbrise tudi podnaloge.
-- Indeks za razvrscanje glavnih nalog razdelka (prioriteta padajoce, rok narascajoce brez roka zadaj, id): GET /workspace/sections/:id.
-- POT NAZAJ: stolpca in indeksa sta neodvisna od starejse kode (v1 ju ne bere in ne pise; INSERT brez priority dobi privzeto 1); revert kode ali Render Rollback ju pusti pri miru.
--   Po vrnitvi na v1 bi podnaloge (ce so ze nastale) videli kot navadne naloge razdelka; podatki se ne izgubijo.
-- lock_timeout 800 ms kot 068-077 in 080 (migrate.js ob izteku ponovi).

BEGIN;
SET LOCAL lock_timeout = '800ms';

ALTER TABLE workspace_tasks ADD COLUMN IF NOT EXISTS parent_task_id INTEGER REFERENCES workspace_tasks(id);
ALTER TABLE workspace_tasks ADD COLUMN IF NOT EXISTS priority SMALLINT NOT NULL DEFAULT 1 CHECK (priority BETWEEN 0 AND 3);

CREATE INDEX IF NOT EXISTS workspace_tasks_parent_idx ON workspace_tasks (parent_task_id) WHERE parent_task_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS workspace_tasks_section_priority_idx ON workspace_tasks (section_id, priority DESC, due_date NULLS LAST, id) WHERE parent_task_id IS NULL AND deleted_at IS NULL;

COMMENT ON COLUMN workspace_tasks.parent_task_id IS 'Delovni prostor v2 (081, I75): NULL = glavna naloga; sicer podnaloga te glavne (ena raven, isti razdelek; preverja koda). Nastavi se samo ob ustvarjanju.';
COMMENT ON COLUMN workspace_tasks.priority IS 'Delovni prostor v2 (081, I75): 0 low, 1 normal (privzeto), 2 high, 3 urgent; API vrne niz.';

COMMIT;
