-- 086_workspace_agent.sql
-- DELOVNI PROSTOR: CLAUDE ZACNE DELATI, KO MARTIN DOBI NALOGO (Martin 27. 12. 2026: »ja oboje naredi«; docs/DECISIONS.md 2026-12-27, ARCHITECTURE I78).
--   workspace_agent_queue  vrsta za sprozitev: vrstica nastane v ISTI transakciji kot dodelitev, delavec (workspace_agent.js) jo po ~1 min poslje rutini Claude Code.
-- sent_at NULL = se caka; outcome: sent (sprozeno), skipped (naloga medtem narejena, izbrisana ali odvzeta), failed (po vseh poskusih ali zavrnjen zeton), unknown (izid klica neznan, NE ponavljamo).
-- SAMO DODAJANJE: novi tabeli + 2 indeksa. Brez uporabnikov v tabeli (kdo je dodelil, se bere iz workspace_task_assignees.added_by). Tuji kljuc task_id = primarni kljuc (I65).
--   workspace_agent_calls  klici rutine za dnevno mejo sej, LOCENO od vrste: ponovna dodelitev iste naloge vrstico v vrsti ponastavi, klic pa ostane zapisan (pregled PR #473, S1).
--     Vrstica nastane PRED klicem; outcome NULL = v teku; sent/unknown/NULL stejejo v mejo, none (seja gotovo ni nastala) ne. Delavec brise starejse od 30 dni.
-- Brez zetona WORKSPACE_AGENT_ZETON v okolju koda v tabelo NE pise. POT NAZAJ: stara koda tabele ne pozna.

BEGIN;
SET LOCAL lock_timeout = '800ms';

CREATE TABLE IF NOT EXISTS workspace_agent_queue (
    task_id         INTEGER     PRIMARY KEY REFERENCES workspace_tasks(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    attempts        SMALLINT    NOT NULL DEFAULT 0,
    sent_at         TIMESTAMPTZ,
    outcome         TEXT        CHECK (outcome IN ('sent', 'skipped', 'failed', 'unknown')),
    CONSTRAINT workspace_agent_queue_izid_chk CHECK ((sent_at IS NULL) = (outcome IS NULL))
);
CREATE INDEX IF NOT EXISTS workspace_agent_queue_caka_idx ON workspace_agent_queue (next_attempt_at) WHERE sent_at IS NULL;

CREATE TABLE IF NOT EXISTS workspace_agent_calls (
    id        SERIAL      PRIMARY KEY,
    called_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    outcome   TEXT        CHECK (outcome IN ('sent', 'unknown', 'none'))
);
CREATE INDEX IF NOT EXISTS workspace_agent_calls_cas_idx ON workspace_agent_calls (called_at);

COMMENT ON TABLE workspace_agent_calls IS 'Delovni prostor (086, I78): klici rutine Claude Code za dnevno mejo sej.';
COMMENT ON TABLE workspace_agent_queue IS 'Delovni prostor (086, I78): naloge, dodeljene Martinu, ki cakajo na zagon rutine Claude Code (workspace_agent.js).';

COMMIT;
