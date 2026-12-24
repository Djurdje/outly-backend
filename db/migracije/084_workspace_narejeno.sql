-- 084_workspace_narejeno.sql
-- DELOVNI PROSTOR: OBVESTILO OB »NAREJENO« (Martin 24. 12. 2026 v seji https://claude.ai/code/session_01HirCpUvSZ6SAAb2t5BAcBT: »Obvesti tudi vodjo«, outly-backend#471; ARCHITECTURE I76).
-- workspace_notifications.kind dobi vrednost 'done' (vodja razdelka izve, da je naloga narejena). SAMO SIRITEV pogoja CHECK: noben podatek se ne spremeni in ne izbrise.
-- DEPLOY / POT NAZAJ: stara koda vrste 'done' ne pise; ce jo prebere (revert kode), jo odjemalec pokaze kot »Obvestilo«. Migracije ob vrnitvi kode ni treba razveljaviti.
-- lock_timeout 800 ms kot 068-083 (migrate.js ob izteku ponovi); tabela je majhna (hramba 90 dni), preverba pogoja je hipna.

BEGIN;
SET LOCAL lock_timeout = '800ms';

ALTER TABLE workspace_notifications DROP CONSTRAINT IF EXISTS workspace_notifications_kind_check;
ALTER TABLE workspace_notifications ADD CONSTRAINT workspace_notifications_kind_check
    CHECK (kind IN ('assigned', 'comment', 'submission', 'note', 'review', 'done', 'due'));

COMMIT;
