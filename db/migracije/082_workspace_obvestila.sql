-- 082_workspace_obvestila.sql
-- DELOVNI PROSTOR: OBVESTILA (Martin 22. 12. 2026; docs/DECISIONS.md 2026-12-22, ARCHITECTURE I76). ekipa.outly.si dobi zvoncek in potisna obvestila v brskalnik.
--   workspace_notifications       zvoncek: komu, kaj (assigned | comment | submission | note | review | due), katera naloga/objava; besedila tu NI (bere se iz naloge in objave)
--   workspace_push_subscriptions  naprave, na katerih je clan vklopil obvestila (naslov pri Applu/Googlu/Mozilli in kljuca za sifriranje)
-- SAMO DODAJANJE: 2 novi tabeli in 1 indeks na workspace_tasks (majhna tabela). Nobenega UPDATE/DELETE obstojecih podatkov, tabel users/orders/tickets/events se ne dotaknemo.
-- BREZ TUJEGA KLJUCA NA users (kot 080): user_id/actor_user_id sta navadna INTEGER; DELETE /me ju ocisti v isti transakciji. Tuja kljuca task_id in post_id sta znotraj workspace_*
-- in pokrita z indeksoma z vodilnim stolpcem kljuca (I65).
-- workspace_notifications_due_uq: opomnik na rok je najvec EN na (naloga, uporabnik, rok), tudi ce teceta dve instanci hkrati.
-- POT NAZAJ: tabeli in indeks so neodvisni od starejse kode; revert kode ali Render Rollback jih pusti pri miru.
-- lock_timeout 800 ms kot 068-081 (migrate.js ob izteku ponovi).

BEGIN;
SET LOCAL lock_timeout = '800ms';

CREATE TABLE IF NOT EXISTS workspace_notifications (
    id            SERIAL      PRIMARY KEY,
    user_id       INTEGER     NOT NULL,
    kind          TEXT        NOT NULL CHECK (kind IN ('assigned', 'comment', 'submission', 'note', 'review', 'due')),
    task_id       INTEGER     NOT NULL REFERENCES workspace_tasks(id),
    post_id       INTEGER     REFERENCES workspace_posts(id),
    actor_user_id INTEGER,
    due_date      DATE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    read_at       TIMESTAMPTZ,
    CONSTRAINT workspace_notifications_due_chk CHECK ((kind = 'due') = (due_date IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS workspace_notifications_user_idx ON workspace_notifications (user_id, id DESC);
CREATE INDEX IF NOT EXISTS workspace_notifications_task_idx ON workspace_notifications (task_id);
CREATE INDEX IF NOT EXISTS workspace_notifications_post_idx ON workspace_notifications (post_id) WHERE post_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS workspace_notifications_actor_idx ON workspace_notifications (actor_user_id) WHERE actor_user_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS workspace_notifications_due_uq ON workspace_notifications (task_id, user_id, due_date) WHERE kind = 'due';

CREATE TABLE IF NOT EXISTS workspace_push_subscriptions (
    id           SERIAL      PRIMARY KEY,
    user_id      INTEGER     NOT NULL,
    endpoint     TEXT        NOT NULL UNIQUE CHECK (char_length(endpoint) BETWEEN 10 AND 1000),
    p256dh       TEXT        NOT NULL CHECK (char_length(p256dh) = 87),
    auth         TEXT        NOT NULL CHECK (char_length(auth) = 22),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS workspace_push_subscriptions_user_idx ON workspace_push_subscriptions (user_id);

-- Opomnik »jutri potece rok«: odprte naloge po roku.
CREATE INDEX IF NOT EXISTS workspace_tasks_due_idx ON workspace_tasks (due_date) WHERE due_date IS NOT NULL AND status <> 'done' AND deleted_at IS NULL;

COMMENT ON TABLE workspace_notifications IS 'Delovni prostor (082, I76): zvoncek ekipe; brez besedila in brez tujega kljuca na users. Starejse od 90 dni pobrise delavec.';
COMMENT ON TABLE workspace_push_subscriptions IS 'Delovni prostor (082, I76): naprave za Web Push. endpoint je skrivnost (ne v dnevnik, ne v odgovor).';

COMMIT;
