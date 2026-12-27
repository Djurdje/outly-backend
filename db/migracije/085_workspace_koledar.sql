-- 085_workspace_koledar.sql
-- DELOVNI PROSTOR: SKUPNI KOLEDAR EKIPE (naloga »Dodaj koledar v delovni prostor«, Martin 27. 12. 2026: »ja oboje naredi«; docs/DECISIONS.md 2026-12-27, ARCHITECTURE I77).
--   workspace_events  vnosi koledarja: naslov, opis, dan (starts_on), po zelji zadnji dan (ends_on, najvec 90 dni; meja v kodi) in ura (lokalna, Europe/Ljubljana; NULL = cel dan).
-- Koledar je EN za celo ekipo (brez razdelka): vidi ga vsak z dostopom do vsaj enega razdelka. Roki nalog se NE prepisujejo sem, berejo se iz workspace_tasks.due_date.
-- SAMO DODAJANJE: nova tabela + 2 indeksa. BREZ TUJEGA KLJUCA NA users (kot 080): created_by je navaden INTEGER, DELETE /me ga v isti transakciji nastavi na NULL.
-- POT NAZAJ / DEPLOY: stara koda tabele ne pozna; revert kode jo pusti pri miru.
-- lock_timeout 800 ms kot 068-084 (migrate.js ob izteku ponovi).

BEGIN;
SET LOCAL lock_timeout = '800ms';

CREATE TABLE IF NOT EXISTS workspace_events (
    id          SERIAL      PRIMARY KEY,
    title       TEXT        NOT NULL CHECK (char_length(title) BETWEEN 1 AND 200),
    body        TEXT        NOT NULL DEFAULT '' CHECK (char_length(body) <= 5000),
    starts_on   DATE        NOT NULL,
    ends_on     DATE,
    start_time  TIME,
    created_by  INTEGER,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at  TIMESTAMPTZ,
    CONSTRAINT workspace_events_konec_chk CHECK (ends_on IS NULL OR ends_on > starts_on)
);
CREATE INDEX IF NOT EXISTS workspace_events_dan_idx ON workspace_events (starts_on, id) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS workspace_events_created_by_idx ON workspace_events (created_by) WHERE created_by IS NOT NULL;   -- DELETE /me

COMMENT ON TABLE workspace_events IS 'Delovni prostor (085, I77): skupni koledar ekipe; mehko brisanje; created_by brez tujega kljuca. ends_on NULL = en dan, start_time NULL = cel dan (lokalni cas).';

COMMIT;
