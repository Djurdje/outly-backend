-- 080_workspace.sql
-- DELOVNI PROSTOR EKIPE (Workspace) v1 (Martin 12. 12. 2026, outly-backend#455; docs/DECISIONS.md 2026-12-12, ARCHITECTURE »Delovni prostor«, I75).
-- Ekipa Outly (ne ekipa kluba) oddaja delo in oznacuje, kaj je narejeno; vodja (npr. direktor) daje opombe. Razdelki (IT, Sodelovanja, Eventi ...) imajo
-- opis, katere naloge sodijo vanje, in nacela; dostop do razdelka doloci admin v panelu (vrstica v workspace_access), vloga admin vidi vse.
-- 4 NOVE tabele, samo CREATE: nobenega UPDATE/DELETE/ALTER obstojecih podatkov, nobenega zaklepa obstojecih tabel (users, orders, tickets, events se ne dotaknemo).
--   workspace_sections  razdelki (arhiviranje namesto brisanja)
--   workspace_access    kdo vidi razdelek: level member | lead; PK (section_id, user_id)
--   workspace_tasks     naloge (mehko brisanje: deleted_at)
--   workspace_posts     objave pod nalogo: comment | submission | note (samo vodja) | status (sistemska)
-- BREZ TUJEGA KLJUCA NA users (kot DECISIONS 2026-10-23 (3): admin_dejanja.admin_user_id, promo_kode.created_by): REFERENCES users bi vzel SHARE ROW EXCLUSIVE na `users`,
-- kamor pise vsaka prijava. Zato user_id / assignee_user_id / created_by / added_by NISO tuji kljuci; DELETE /me jih ob izbrisu racuna ocisti v ISTI transakciji
-- (dostop se pobrise, dodelitev, avtorstvo, added_by in ID-ja v meta sistemskih objav postanejo NULL = »izbrisan uporabnik«; imena v bazi ni (meta hrani samo ID-je, ime se bere iz users); besedilo objave ostane).
-- Tuji kljuci znotraj workspace_* (section_id, task_id) so pokriti z indeksi z vodilnim stolpcem kljuca (I65): PK (section_id, user_id), (section_id, status), (task_id, id).
-- Dodatni indeksi: workspace_access (user_id) za GET /me in GET /workspace (EXISTS po indeksu), workspace_tasks (assignee_user_id) delni (NOT NULL) za »moje naloge« in ciscenje ob izbrisu racuna,
-- (created_by), workspace_access (added_by), workspace_posts (user_id) in izraza meta->>'from_user_id' / 'to_user_id' (kind = 'status') za ciscenje ob izbrisu racuna.
-- POT NAZAJ: tabele so nove in neodvisne; revert kode ali Render Rollback jih pusti pri miru (nihce jih ne bere). Brez podatkov v produkciji do prve rabe.
-- lock_timeout 800 ms kot 068-077 (migrate.js ob izteku ponovi).

BEGIN;
SET LOCAL lock_timeout = '800ms';

CREATE TABLE IF NOT EXISTS workspace_sections (
    id          SERIAL      PRIMARY KEY,
    name        TEXT        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
    description TEXT        NOT NULL DEFAULT '' CHECK (char_length(description) <= 2000),
    principles  TEXT        NOT NULL DEFAULT '' CHECK (char_length(principles) <= 4000),
    sort_order  INTEGER     NOT NULL DEFAULT 0,
    archived_at TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS workspace_access (
    section_id  INTEGER     NOT NULL REFERENCES workspace_sections(id),
    user_id     INTEGER     NOT NULL,
    level       TEXT        NOT NULL CHECK (level IN ('member', 'lead')),
    added_by    INTEGER,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (section_id, user_id)
);
CREATE INDEX IF NOT EXISTS workspace_access_user_idx ON workspace_access (user_id);
CREATE INDEX IF NOT EXISTS workspace_access_added_by_idx ON workspace_access (added_by) WHERE added_by IS NOT NULL;   -- DELETE /me: added_by izbrisanega -> NULL

CREATE TABLE IF NOT EXISTS workspace_tasks (
    id               SERIAL      PRIMARY KEY,
    section_id       INTEGER     NOT NULL REFERENCES workspace_sections(id),
    title            TEXT        NOT NULL CHECK (char_length(title) BETWEEN 1 AND 200),
    body             TEXT        NOT NULL DEFAULT '' CHECK (char_length(body) <= 5000),
    status           TEXT        NOT NULL DEFAULT 'todo' CHECK (status IN ('todo', 'doing', 'review', 'done')),
    assignee_user_id INTEGER,
    due_date         DATE,
    created_by       INTEGER,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    done_at          TIMESTAMPTZ,
    deleted_at       TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS workspace_tasks_section_status_idx ON workspace_tasks (section_id, status);
CREATE INDEX IF NOT EXISTS workspace_tasks_assignee_idx ON workspace_tasks (assignee_user_id) WHERE assignee_user_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS workspace_tasks_created_by_idx ON workspace_tasks (created_by) WHERE created_by IS NOT NULL;

CREATE TABLE IF NOT EXISTS workspace_posts (
    id         SERIAL      PRIMARY KEY,
    task_id    INTEGER     NOT NULL REFERENCES workspace_tasks(id),
    user_id    INTEGER,
    kind       TEXT        NOT NULL CHECK (kind IN ('comment', 'submission', 'note', 'status')),
    body       TEXT        NOT NULL DEFAULT '' CHECK (char_length(body) <= 5000),
    links      JSONB       NOT NULL DEFAULT '[]'::jsonb,
    images     JSONB       NOT NULL DEFAULT '[]'::jsonb,
    meta       JSONB       NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS workspace_posts_task_idx ON workspace_posts (task_id, id);
CREATE INDEX IF NOT EXISTS workspace_posts_user_idx ON workspace_posts (user_id) WHERE user_id IS NOT NULL;
-- sistemske objave dodelitve hranijo ID-ja v meta (from_user_id, to_user_id; imena se berejo iz users): DELETE /me ju nastavi na null
CREATE INDEX IF NOT EXISTS workspace_posts_meta_from_idx ON workspace_posts ((meta->>'from_user_id')) WHERE kind = 'status';
CREATE INDEX IF NOT EXISTS workspace_posts_meta_to_idx ON workspace_posts ((meta->>'to_user_id')) WHERE kind = 'status';

COMMENT ON TABLE workspace_sections IS 'Delovni prostor ekipe (080, I75): razdelki; arhiviranje namesto brisanja.';
COMMENT ON TABLE workspace_access IS 'Delovni prostor (080, I75): dostop do razdelka; user_id NI tuj kljuc (DELETE /me ga pobrise). Admin vidi vse brez vrstice.';
COMMENT ON TABLE workspace_tasks IS 'Delovni prostor (080, I75): naloge; mehko brisanje (deleted_at); assignee_user_id/created_by brez tujega kljuca.';
COMMENT ON TABLE workspace_posts IS 'Delovni prostor (080, I75): komentar, oddaja dela, opomba vodje, sistemska objava statusa; user_id brez tujega kljuca.';

COMMIT;
