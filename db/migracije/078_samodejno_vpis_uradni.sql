-- 078_samodejno_vpis_uradni.sql
-- 2. KORAK: VPIS OBSTOJECIH RACUNOV V URADNI PROFIL OUTLY (Martin, 22. 11. 2026: »naredi da vsi profili ki so ustvarjeni folovajo profil outly«; push NE: Martin 23. 11. 2026 »brez pusha«; docs/DECISIONS.md 2026-11-22).
-- POGOJ ZA MERGE (077 in koda, ki bere club_follows.samodejno, ziva v produkciji; sicer bi stara instanca med deployem poslala push vsem sledilcem, S1 pregleda PR #439)
-- je IZPOLNJEN: #439 (b4fa3ff) zivi od 30. 11. 2026 07:06 UTC (docs/INCIDENTI.md, 2026-11-30). Ne mergaj med dogodkom ali < 3 h pred njim (GET /agent/api/danes).
-- MEJA CASA: samo racuni, ustvarjeni pred 30. 11. 2026 07:08 UTC (07:06 live + 2 min za staro instanco). Od takrat koda nov racun prijavi ze ob nastanku
-- (samodejnoSledenjeUradnim, index.js; best-effort: ob napaki ali izteku casa ostane brez vrstice), pri novejsih pa je manjkajoca vrstica lahko odsleditev.
-- ODSLEDITEV: kdor ima v zvoncu obvestilo o dogodku tega uradnega kluba in mu ne sledi, je odsledil, zato ga ne prijavimo. Odsleditve brez prejetega obvestila se ne vidi.
-- Uradni profil = klub z is_official = TRUE (037), viden (ne hidden) in ne demo. Za vsak par (racun, uradni klub) vrstica v club_follows s samodejno = TRUE;
-- ON CONFLICT DO NOTHING: obstojece vrstice (prava izbira, samodejno = FALSE) se NE spremenijo. Brez UPDATE, DELETE, ALTER. Obvestil NE ustvari in ne poslje pusha.
-- Brez uradnega kluba vstavi nic. Ponovni zagon vstavi vse manjkajoce pare, tudi tistim, ki so medtem odsledili brez obvestila: rocno je NE poganjaj.
-- FOR KEY SHARE OF u: racun, izbrisan med migracijo, se preskoci (sicer 23503 in padel deploy).
-- PRED MERGE-OM obvezna rocna »Varnostna kopija baze« (skill podatkovna-migracija, tocka 6).
-- POT NAZAJ (1), umik samo 078 (created_at in uporabljen sta NOW() iste transakcije; po obnovi baze iz kopije ne velja), kot nova migracija:
--   DELETE FROM club_follows f USING schema_migrations m WHERE m.datoteka = '078_samodejno_vpis_uradni.sql' AND f.samodejno AND f.created_at = m.uporabljen;
-- POT NAZAJ (2), umik cele funkcije (#439); izbris vseh samodejnih vrstic zajame tudi nove racune, ki jih vpisuje koda. Vrstni red:
-- (a) v kodi izklopi samodejni vpis, filter pusha ostane; (b) ko je to zivo, migracija `DELETE FROM club_follows WHERE samodejno`; (c) sele nato odstrani filter ali Rollback.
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
      AND NOT EXISTS (SELECT 1 FROM club_event_notifications o JOIN events e ON e.id = o.event_id WHERE o.user_id = u.id AND e.club_id = c.id)
    FOR KEY SHARE OF u
    ON CONFLICT (club_id, user_id) DO NOTHING;
    GET DIAGNOSTICS n = ROW_COUNT;
    RAISE NOTICE '078: dodanih vrstic club_follows (uradni profil Outly, samodejno): %', n;
END $$;

COMMIT;
