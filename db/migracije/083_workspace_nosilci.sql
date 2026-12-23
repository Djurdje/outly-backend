-- 083_workspace_nosilci.sql
-- DELOVNI PROSTOR: VEC NOSILCEV NA NALOGI (Martin 23. 12. 2026 v seji https://claude.ai/code/session_01HirCpXfZvenPJL1cHK5GKM, outly-backend#466; docs/DECISIONS.md 2026-12-23, ARCHITECTURE I75/I76).
--   workspace_task_assignees  nosilci naloge (0-10 na nalogo; mejo preverja koda): (task_id, user_id), kdo je dodal, kdaj. Vrstni red dodajanja = created_at, user_id.
-- workspace_tasks.assignee_user_id OSTANE in je vedno enak PRVEMU nosilcu (ali NULL): za stare odjemalce in obstojece indekse (workspace_tasks_assignee_idx). Ne brisemo ga.
-- SAMO DODAJANJE: nova tabela + 2 indeksa + prepis obstojecih dodelitev z INSERT ... SELECT (brez UPDATE/DELETE obstojecih podatkov; ON CONFLICT DO NOTHING = varen ponovni zagon).
-- BREZ TUJEGA KLJUCA NA users (kot 080): user_id/added_by sta navadna INTEGER; DELETE /me ju ocisti v isti transakciji. Tuji kljuc task_id (znotraj workspace_*) je pokrit s primarnim
-- kljucom (task_id, user_id) z vodilnim stolpcem kljuca (I65). Indeks (user_id): »moje naloge« (GET /workspace/mine, my_open) in ciscenje ob izbrisu racuna; (added_by) za isto ciscenje.
-- POT NAZAJ / DEPLOY: stara koda bere in pise samo assignee_user_id (prvi nosilec) in ne ve za dodatne; tabela je neodvisna, revert kode ali Render Rollback jo pusti pri miru.
-- Zapis stare instance (samo stolpec, tabela prazna) nova koda bere kot EDINEGA nosilca (branje, /mine, my_open, opomnik, obvestila) in ga ob prvi spremembi seznama prepise v tabelo.
-- Neprazna tabela vedno velja: zamenjava nosilca prek stare kode (A -> B v stolpcu, tabela ostane [A]) ostane neopazena, dokler se seznam ne spremeni (past, ARCHITECTURE).
-- lock_timeout 800 ms kot 068-082 (migrate.js ob izteku ponovi).

BEGIN;
SET LOCAL lock_timeout = '800ms';

CREATE TABLE IF NOT EXISTS workspace_task_assignees (
    task_id    INTEGER     NOT NULL REFERENCES workspace_tasks(id),
    user_id    INTEGER     NOT NULL,
    added_by   INTEGER,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (task_id, user_id)
);
CREATE INDEX IF NOT EXISTS workspace_task_assignees_user_idx ON workspace_task_assignees (user_id);
CREATE INDEX IF NOT EXISTS workspace_task_assignees_added_by_idx ON workspace_task_assignees (added_by) WHERE added_by IS NOT NULL;

-- Prenos: vsaka obstojeca dodelitev postane vrstica nosilca (izbrisane naloge tudi: ostanejo skladne).
INSERT INTO workspace_task_assignees (task_id, user_id)
SELECT id, assignee_user_id FROM workspace_tasks WHERE assignee_user_id IS NOT NULL
ON CONFLICT (task_id, user_id) DO NOTHING;

COMMENT ON TABLE workspace_task_assignees IS 'Delovni prostor (083, I75): nosilci naloge (0-10); user_id/added_by brez tujega kljuca na users. workspace_tasks.assignee_user_id = prvi nosilec (created_at, user_id) ali NULL.';

COMMIT;
