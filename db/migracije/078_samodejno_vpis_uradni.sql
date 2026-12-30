-- 078_samodejno_vpis_uradni.sql
-- 2. KORAK: VPIS OBSTOJECIH RACUNOV V URADNI PROFIL OUTLY (Martin, 22. 11. 2026: »naredi da vsi profili ki so ustvarjeni folovajo profil outly«; push NE: Martin 23. 11. 2026 »brez pusha«; docs/DECISIONS.md 2026-11-22).
-- POGOJ ZA MERGE (077 in koda, ki bere club_follows.samodejno, ziva v produkciji; sicer bi stara instanca med deployem poslala push vsem sledilcem, S1 pregleda PR #439)
-- je IZPOLNJEN: #439 (b4fa3ff) zivi od 30. 11. 2026 07:06 UTC (docs/INCIDENTI.md, 2026-11-30). Ne mergaj med dogodkom ali < 3 h pred njim (GET /agent/api/danes).
-- MEJA CASA: samo racuni, ustvarjeni pred 30. 11. 2026 07:08 UTC (07:06 live + 2 min za staro instanco). Od takrat vsak nov racun dobi vrstico ze ob nastanku
-- (samodejnoSledenjeUradnim, index.js), zato pri novejsih manjkajoca vrstica pomeni, da je uporabnik Outly odsledil; te ga migracija ne sme prijaviti znova.
-- Uradni profil = klub z is_official = TRUE (037), viden (ne hidden) in ne demo. Za vsak par (racun, uradni klub) vrstica v club_follows s samodejno = TRUE;
-- ON CONFLICT DO NOTHING: obstojece vrstice (prava izbira, samodejno = FALSE) se NE spremenijo. Brez UPDATE, DELETE, ALTER. Obvestil NE ustvari in ne poslje pusha.
-- Brez uradnega kluba vstavi nic. Ponovni zagon ne naredi nic (PK club_id, user_id). Novejsi racuni sledijo ob nastanku (zgoraj).
-- POZOR: zgodovine odsledenja ni, zato tisti z racunom izpred 30. 11. 2026 07:08 UTC, ki so Outly ze odsledili, z migracijo spet sledijo (brez pusha, z zvoncem).
-- POT NAZAJ: najprej migracija `DELETE FROM club_follows WHERE samodejno AND club_id IN (uradni klubi)` (samodejne vrstice so locene od izbranih), SELE NATO revert kode ali Render Rollback:
-- stara koda (brez filtra samodejno) bi namrec poslala push vsem preostalim sledilcem (docs/STATE.md, past 077/078). Kopija baze v R2 ni potrebna (ne spreminja in ne brise).
-- lock_timeout 800 ms kot 068-077 (migrate.js ob izteku ponovi).

BEGIN;
SET LOCAL lock_timeout = '800ms';

DO $$
DECLARE
    n BIGINT;
BEGIN
    INSERT INTO club_follows (club_id, user_id, samodejno)
    SELECT c.id, u.id, TRUE
    FROM clubs c CROSS JOIN users u
    WHERE c.is_official AND NOT c.hidden AND NOT c.is_demo
      AND u.created_at < TIMESTAMPTZ '2026-11-30 07:08:00+00'
    ON CONFLICT (club_id, user_id) DO NOTHING;
    GET DIAGNOSTICS n = ROW_COUNT;
    RAISE NOTICE '078: dodanih vrstic club_follows (uradni profil Outly, samodejno): %', n;
END $$;

COMMIT;
