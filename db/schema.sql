-- =============================================================================
-- Outly — shema podatkovne baze (GENERIRANA, ne urejaj rocno)
-- =============================================================================
-- Vir resnice so migracije v db/migracije/ (poganja jih db/migrate.js ob vsakem
-- deployu). Ta datoteka je izvoz sheme (pg_dump --schema-only) iz baze, na
-- kateri so bile pognane vse migracije 000–086, in sluzi samo za branje:
-- da je struktura vidna na enem mestu in da se baze ne da izgubiti.
--
-- Osvezi po vsaki novi migraciji:
--   pg_dump --schema-only --no-owner --no-privileges "$DATABASE_URL" > db/schema.sql
-- (in ta glava nazaj na vrh). Prejsnja rocna rekonstrukcija je bila zastarela
-- (ni imela orders/tickets/refresh_tokens/...) — zato zdaj izvoz.
-- =============================================================================
--
-- PostgreSQL database dump
--

\restrict vBPYJ0tmPGP2X3wJ547ezLWK4rXMondPX8MlTU8EFVhSNCMIVNLTGVPwOvWfz4e

-- Dumped from database version 16.16 (Ubuntu 16.16-0ubuntu0.24.04.1)
-- Dumped by pg_dump version 16.16 (Ubuntu 16.16-0ubuntu0.24.04.1)

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

--
-- Name: pgcrypto; Type: EXTENSION; Schema: -; Owner: -
--

CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;


--
-- Name: EXTENSION pgcrypto; Type: COMMENT; Schema: -; Owner: -
--

COMMENT ON EXTENSION pgcrypto IS 'cryptographic functions';


--
-- Name: racuni_pdf_varuj(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.racuni_pdf_varuj() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  RAISE EXCEPTION 'racuni_pdf: PDF racuna % ni dovoljeno spreminjati ali brisati (ZDavP-2 38/8, hramba 10 let)', OLD.racun_id USING ERRCODE = 'restrict_violation';
END $$;


--
-- Name: racuni_varuj(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.racuni_varuj() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  -- Nova vrstica je vedno samo dolg (`caka`, brez stevilke, ZOI, EOR): stevilka pride IZKLJUCNO iz stevca ali od ponudnika (spodaj, prehod caka -> izdan).
  IF TG_OP = 'INSERT' THEN
    IF NEW.stanje <> 'caka' OR NEW.stevilka IS NOT NULL OR NEW.zoi IS NOT NULL OR NEW.eor IS NOT NULL OR NEW.ponudnik_id IS NOT NULL OR NEW.naknadno
       OR NEW.vracilo_uspelo IS FALSE OR NEW.stevilka_vir <> 'nas' OR NEW.ponudnik_stevilka IS NOT NULL OR NEW.poslano_at IS NOT NULL
       OR NEW.iskanja_ne <> 0 OR NEW.iskanja_nejasna <> 0 OR NEW.iskanje_ne_at IS NOT NULL THEN
      RAISE EXCEPTION 'racuni: nov racun mora biti v stanju caka brez stevilke, ZOI in EOR' USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
  END IF;
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'racuni: brisanje racuna % ni dovoljeno (ZDavP-2 38/8, hramba 10 let)', OLD.id USING ERRCODE = 'restrict_violation';
  END IF;
  IF NEW.id IS DISTINCT FROM OLD.id OR NEW.order_id IS DISTINCT FROM OLD.order_id OR NEW.vrsta IS DISTINCT FROM OLD.vrsta
     OR NEW.ref_racun_id IS DISTINCT FROM OLD.ref_racun_id OR NEW.vir IS DISTINCT FROM OLD.vir
     OR NEW.znesek_cents IS DISTINCT FROM OLD.znesek_cents OR NEW.valuta IS DISTINCT FROM OLD.valuta
     OR NEW.message_id IS DISTINCT FROM OLD.message_id OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'racuni: osnovnih podatkov racuna % ni dovoljeno spreminjati', OLD.id USING ERRCODE = 'restrict_violation';
  END IF;
  -- Cas izdaje je zamrznjen; izjema: pri ponudniku sme NULL postati cas (enkrat), ko ga ponudnik vrne.
  IF OLD.stevilka IS NOT NULL AND (NEW.prostor IS DISTINCT FROM OLD.prostor OR NEW.naprava IS DISTINCT FROM OLD.naprava
     OR NEW.leto IS DISTINCT FROM OLD.leto OR NEW.stevilka IS DISTINCT FROM OLD.stevilka
     OR (NEW.izdan_at IS DISTINCT FROM OLD.izdan_at AND NOT (OLD.izdan_at IS NULL AND OLD.stevilka_vir = 'ponudnik'))) THEN
    RAISE EXCEPTION 'racuni: stevilke in casa izdaje izdanega racuna % ni dovoljeno spreminjati (ZDavP-2 38/8)', OLD.id USING ERRCODE = 'restrict_violation';
  END IF;
  -- Vir stevilke se sme spremeniti samo v UPDATE-u, ki stevilko dodeli (NULL -> N); potem je zamrznjen.
  IF NEW.stevilka_vir IS DISTINCT FROM OLD.stevilka_vir AND NOT (OLD.stevilka IS NULL AND NEW.stevilka IS NOT NULL) THEN
    RAISE EXCEPTION 'racuni: vira stevilke racuna % ni dovoljeno spreminjati', OLD.id USING ERRCODE = 'restrict_violation';
  END IF;
  -- Dodelitev stevilke (NULL -> N). Vir 'nas': N mora biti trenutna vrednost stevca istega prostora, naprave in leta (stevec se v isti transakciji poveca za 1,
  -- racuni_zaporedje_varuj). Vir 'ponudnik': stevilko je dodelil ponudnik (mora biti znan ponudnik in dokument pri njem); stevec se ne dotakne.
  -- V istem prostoru in napravi ne sme biti hkrati stevilk obeh virov (dve zaporedji se razhajata).
  IF OLD.stevilka IS NULL AND NEW.stevilka IS NOT NULL THEN
    IF NEW.stevilka_vir = 'nas' THEN
      IF NOT EXISTS (SELECT 1 FROM racuni_zaporedje z WHERE z.prostor = NEW.prostor AND z.naprava = NEW.naprava AND z.leto = NEW.leto AND z.zadnja = NEW.stevilka) THEN
        RAISE EXCEPTION 'racuni: stevilka % racuna % ni trenutna vrednost stevca (% % %)', NEW.stevilka, OLD.id, NEW.prostor, NEW.naprava, NEW.leto USING ERRCODE = 'restrict_violation';
      END IF;
    ELSIF NEW.ponudnik IS NULL OR (NEW.ponudnik_id IS NULL AND NEW.ponudnik_stevilka IS NULL) THEN
      RAISE EXCEPTION 'racuni: stevilka racuna % je od ponudnika, zato morata biti znana ponudnik in dokument pri njem (oznaka ali stevilka)', OLD.id USING ERRCODE = 'restrict_violation';
    END IF;
    IF EXISTS (SELECT 1 FROM racuni x WHERE x.prostor = NEW.prostor AND x.naprava = NEW.naprava AND x.stevilka IS NOT NULL AND x.id <> OLD.id AND x.stevilka_vir <> NEW.stevilka_vir) THEN
      RAISE EXCEPTION 'racuni: prostor % naprava % ze ima stevilke drugega vira (dve zaporedji): racun % ne dobi stevilke', NEW.prostor, NEW.naprava, OLD.id USING ERRCODE = 'restrict_violation';
    END IF;
  END IF;
  IF (OLD.zoi IS NOT NULL AND NEW.zoi IS DISTINCT FROM OLD.zoi) OR (OLD.eor IS NOT NULL AND NEW.eor IS DISTINCT FROM OLD.eor)
     OR (OLD.ponudnik IS NOT NULL AND NEW.ponudnik IS DISTINCT FROM OLD.ponudnik) OR (OLD.ponudnik_id IS NOT NULL AND NEW.ponudnik_id IS DISTINCT FROM OLD.ponudnik_id)
     OR (OLD.ponudnik_stevilka IS NOT NULL AND NEW.ponudnik_stevilka IS DISTINCT FROM OLD.ponudnik_stevilka)
     OR (OLD.potrjen_at IS NOT NULL AND NEW.potrjen_at IS DISTINCT FROM OLD.potrjen_at) THEN
    RAISE EXCEPTION 'racuni: ZOI, EOR in podatkov ponudnika racuna % ni dovoljeno spreminjati', OLD.id USING ERRCODE = 'restrict_violation';
  END IF;
  -- Izid vracila (vracilo_uspelo) se sme spremeniti samo, dokler dobropis ni izdan in ni preklican; po izdaji je zamrznjen (izdan dobropis = vracilo izvedeno).
  IF NEW.vracilo_uspelo IS DISTINCT FROM OLD.vracilo_uspelo AND (OLD.stevilka IS NOT NULL OR OLD.stanje <> 'caka') THEN
    RAISE EXCEPTION 'racuni: izida vracila dobropisa % po izdaji ali preklicu ni dovoljeno spreminjati', OLD.id USING ERRCODE = 'restrict_violation';
  END IF;
  -- Dobropis se izda samo za izvedeno vracilo; preklican je koncno stanje in nastane samo iz `caka` (brez stevilke).
  -- Zakaj preklican in ne DELETE: vrstica ni izdan dokument, a hrani sled (kdaj in zakaj je vracilo padlo, vir) in zapre vir (UNIQUE), da ponovljen webhook
  -- ne naredi novega dobropisa za isto zavrnjeno vracilo; brisanje bi oboje izgubilo.
  IF (OLD.stevilka IS NULL AND NEW.stevilka IS NOT NULL AND OLD.vrsta = 'dobropis' AND NEW.vracilo_uspelo IS NOT TRUE)
     OR (NEW.stanje = 'preklican' AND OLD.stanje NOT IN ('caka', 'preklican'))
     OR (OLD.stanje = 'preklican' AND NEW.stanje <> 'preklican') THEN
    RAISE EXCEPTION 'racuni: nedovoljen prehod dobropisa % (% -> %, vracilo %)', OLD.id, OLD.stanje, NEW.stanje, NEW.vracilo_uspelo USING ERRCODE = 'restrict_violation';
  END IF;
  -- Nazaj v `caka` sme samo `napaka` BREZ stevilke (ponudnik izdaje ni sprejel; rocna ponovitev). Vse ostalo ne.
  IF (OLD.stanje <> 'caka' AND NEW.stanje = 'caka' AND NOT (OLD.stanje = 'napaka' AND OLD.stevilka IS NULL))
     OR (OLD.stanje = 'potrjen' AND NEW.stanje <> 'potrjen') OR (OLD.naknadno AND NOT NEW.naknadno) THEN
    RAISE EXCEPTION 'racuni: nedovoljen prehod stanja racuna % (% -> %)', OLD.id, OLD.stanje, NEW.stanje USING ERRCODE = 'restrict_violation';
  END IF;
  RETURN NEW;
END $$;


--
-- Name: racuni_zaporedje_varuj(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.racuni_zaporedje_varuj() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.zadnja <> 0 THEN
      RAISE EXCEPTION 'racuni_zaporedje: nov stevec % % % se zacne z 0 (prva stevilka je 1)', NEW.prostor, NEW.naprava, NEW.leto USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
  END IF;
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'racuni_zaporedje: brisanje stevca ni dovoljeno' USING ERRCODE = 'restrict_violation';
  END IF;
  IF NEW.prostor IS DISTINCT FROM OLD.prostor OR NEW.naprava IS DISTINCT FROM OLD.naprava OR NEW.leto IS DISTINCT FROM OLD.leto
     OR NEW.zadnja NOT IN (OLD.zadnja, OLD.zadnja + 1) THEN
    RAISE EXCEPTION 'racuni_zaporedje: stevec % % % se sme samo povecati za 1 (% -> %)', OLD.prostor, OLD.naprava, OLD.leto, OLD.zadnja, NEW.zadnja USING ERRCODE = 'restrict_violation';
  END IF;
  RETURN NEW;
END $$;


--
-- Name: rezerviraj_zalogo(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.rezerviraj_zalogo() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    zmogljivost INTEGER;
    zasedeno    INTEGER;
BEGIN
    -- VIP miza ima lastno zalogo (I13), navadne vstopnice je ne smejo porabiti ali zaklepati.
    IF NEW.table_id IS NOT NULL THEN
        RETURN NEW;
    END IF;
    -- Guest lista (035, I24): brezplacne vstopnice, dodeljene od admina; ne stejejo v kapaciteto in ne zaklepajo dogodka.
    IF NEW.guest_list_id IS NOT NULL THEN
        RETURN NEW;
    END IF;

    -- FOR UPDATE zaklene vrstico dogodka do konca transakcije.
    SELECT capacity, sold_count INTO zmogljivost, zasedeno
    FROM events WHERE id = NEW.event_id FOR UPDATE;

    IF zmogljivost IS NOT NULL AND zasedeno + NEW.quantity > zmogljivost THEN
        RAISE EXCEPTION 'Ni dovolj vstopnic: na voljo %, zahtevano %',
            zmogljivost - zasedeno, NEW.quantity
            USING ERRCODE = 'check_violation';
    END IF;

    UPDATE events SET sold_count = sold_count + NEW.quantity WHERE id = NEW.event_id;
    RETURN NEW;
END;
$$;


--
-- Name: sprosti_zalogo(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.sprosti_zalogo() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF OLD.table_id IS NOT NULL OR OLD.guest_list_id IS NOT NULL THEN
        RETURN NEW;
    END IF;
    IF NEW.status IN ('cancelled','refunded','failed')
       AND OLD.status NOT IN ('cancelled','refunded','failed') THEN
        UPDATE events SET sold_count = GREATEST(0, sold_count - OLD.quantity)
        WHERE id = OLD.event_id;
    END IF;
    RETURN NEW;
END;
$$;


--
-- Name: starost(date); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.starost(rojstvo date) RETURNS integer
    LANGUAGE sql IMMUTABLE
    AS $$
    SELECT CASE WHEN rojstvo IS NULL THEN NULL
                ELSE EXTRACT(YEAR FROM AGE(CURRENT_DATE, rojstvo))::INTEGER END;
$$;


--
-- Name: zabelezi_odpoved_dogodka(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.zabelezi_odpoved_dogodka() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF OLD.status IS NOT DISTINCT FROM 'cancelled' THEN RETURN NEW; END IF;   -- ze odpovedan: cas prve odpovedi ostane
    END IF;
    INSERT INTO odpovedi_dogodkov (event_id, odpovedan_at) VALUES (NEW.id, NOW())
    ON CONFLICT (event_id) DO UPDATE SET odpovedan_at = EXCLUDED.odpovedan_at;
    RETURN NEW;
END;
$$;


SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: admin_dejanja; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.admin_dejanja (
    id bigint NOT NULL,
    cas timestamp with time zone DEFAULT now() NOT NULL,
    admin_user_id integer,
    dejanje text NOT NULL,
    cilj_tip text NOT NULL,
    cilj_id text NOT NULL,
    prej jsonb,
    potem jsonb,
    razlog text,
    agent_zeton_id integer,
    predlog_id integer,
    nujno boolean DEFAULT false NOT NULL,
    CONSTRAINT admin_dejanja_cilj_id_check CHECK (((char_length(cilj_id) >= 1) AND (char_length(cilj_id) <= 60))),
    CONSTRAINT admin_dejanja_cilj_tip_check CHECK (((char_length(cilj_tip) >= 1) AND (char_length(cilj_tip) <= 30))),
    CONSTRAINT admin_dejanja_dejanje_check CHECK (((char_length(dejanje) >= 1) AND (char_length(dejanje) <= 60))),
    CONSTRAINT admin_dejanja_razlog_check CHECK (((razlog IS NULL) OR (char_length(razlog) <= 500)))
);


--
-- Name: TABLE admin_dejanja; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.admin_dejanja IS 'Dnevnik admin dejanj (055, admin panel faza 1): kdo, kdaj, kaj, prej/potem; vpis v isti transakciji kot sprememba. Brez osebnih podatkov kupcev.';


--
-- Name: COLUMN admin_dejanja.agent_zeton_id; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.admin_dejanja.agent_zeton_id IS 'Zeton agenta, ki je dejanje sprozil (058); NULL = dejanje je naredil admin sam. Brez tujega kljuca.';


--
-- Name: COLUMN admin_dejanja.predlog_id; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.admin_dejanja.predlog_id IS 'Predlog agenta, iz katerega je dejanje nastalo (059); NULL = admin sam. Brez tujega kljuca.';


--
-- Name: COLUMN admin_dejanja.nujno; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.admin_dejanja.nujno IS 'Dejanje je izvedel agent v nujnem nacinu z Martinovo pisno potrditvijo (060, I58); admin_user_id je NULL, razlog = citat in seja.';


--
-- Name: admin_dejanja_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.admin_dejanja_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: admin_dejanja_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.admin_dejanja_id_seq OWNED BY public.admin_dejanja.id;


--
-- Name: agent_zetoni; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.agent_zetoni (
    id integer NOT NULL,
    ime text NOT NULL,
    zeton_sha256 text NOT NULL,
    obseg text[] NOT NULL,
    velja_do timestamp with time zone NOT NULL,
    preklican_at timestamp with time zone,
    zadnja_raba_at timestamp with time zone,
    ustvaril_admin_id integer,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT agent_zetoni_ime_check CHECK (((char_length(ime) >= 1) AND (char_length(ime) <= 60))),
    CONSTRAINT agent_zetoni_obseg_chk CHECK (((cardinality(obseg) >= 1) AND (obseg <@ ARRAY['beri'::text, 'predlagaj'::text, 'nujno'::text]) AND ('beri'::text = ANY (obseg)) AND ((NOT ('nujno'::text = ANY (obseg))) OR ('predlagaj'::text = ANY (obseg))))),
    CONSTRAINT agent_zetoni_zeton_sha256_check CHECK ((zeton_sha256 ~ '^[0-9a-f]{64}$'::text))
);


--
-- Name: TABLE agent_zetoni; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.agent_zetoni IS 'Zetoni agenta (058, #330): samo SHA-256 zetona, obseg (zdaj samo beri), rok, preklic. Zeton odpre samo /agent/api/* (I56). Cistopis zetona se nikjer ne hrani.';


--
-- Name: agent_zetoni_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.agent_zetoni_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: agent_zetoni_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.agent_zetoni_id_seq OWNED BY public.agent_zetoni.id;


--
-- Name: bottle_packages; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.bottle_packages (
    id integer NOT NULL,
    club_id integer NOT NULL,
    name text NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    sort smallint DEFAULT 0 NOT NULL,
    archived_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT bottle_packages_desc_chk CHECK ((char_length(description) <= 200)),
    CONSTRAINT bottle_packages_name_chk CHECK (((char_length(name) >= 1) AND (char_length(name) <= 60)))
);


--
-- Name: bottle_packages_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.bottle_packages_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: bottle_packages_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.bottle_packages_id_seq OWNED BY public.bottle_packages.id;


--
-- Name: club_event_notifications; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.club_event_notifications (
    id integer NOT NULL,
    user_id integer NOT NULL,
    event_id integer NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    seen_at timestamp with time zone
);


--
-- Name: club_event_notifications_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.club_event_notifications_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: club_event_notifications_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.club_event_notifications_id_seq OWNED BY public.club_event_notifications.id;


--
-- Name: club_follows; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.club_follows (
    club_id integer NOT NULL,
    user_id integer NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    samodejno boolean DEFAULT false NOT NULL
);


--
-- Name: COLUMN club_follows.samodejno; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.club_follows.samodejno IS 'TRUE = sledenje vstavil sistem (uradni profil Outly, 077/078), uporabnik ga ni izbral: zvonec da, push ne. PUT /clubs/:id/follow ga nastavi na FALSE.';


--
-- Name: club_invites; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.club_invites (
    id integer NOT NULL,
    club_id integer NOT NULL,
    user_id integer NOT NULL,
    role text NOT NULL,
    status text DEFAULT 'pending'::text NOT NULL,
    invited_by_user_id integer,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    responded_at timestamp with time zone,
    CONSTRAINT club_invites_role_check CHECK ((role = ANY (ARRAY['manager'::text, 'doorman'::text, 'bartender'::text]))),
    CONSTRAINT club_invites_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'accepted'::text, 'declined'::text, 'cancelled'::text])))
);


--
-- Name: club_invites_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.club_invites_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: club_invites_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.club_invites_id_seq OWNED BY public.club_invites.id;


--
-- Name: club_members; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.club_members (
    id integer NOT NULL,
    club_id integer NOT NULL,
    user_id integer NOT NULL,
    role text NOT NULL,
    invited_by_user_id integer,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT club_members_role_check CHECK ((role = ANY (ARRAY['manager'::text, 'doorman'::text, 'bartender'::text])))
);


--
-- Name: club_members_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.club_members_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: club_members_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.club_members_id_seq OWNED BY public.club_members.id;


--
-- Name: club_tables; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.club_tables (
    id integer NOT NULL,
    club_id integer NOT NULL,
    label text NOT NULL,
    x smallint NOT NULL,
    y smallint NOT NULL,
    w smallint NOT NULL,
    h smallint NOT NULL,
    shape text DEFAULT 'round'::text NOT NULL,
    seats smallint NOT NULL,
    price_cents integer NOT NULL,
    archived_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    event_id integer,
    CONSTRAINT club_tables_label_chk CHECK (((char_length(label) >= 1) AND (char_length(label) <= 20))),
    CONSTRAINT club_tables_pos_chk CHECK (((x >= 0) AND (y >= 0) AND (w >= 1) AND (h >= 1))),
    CONSTRAINT club_tables_price_chk CHECK ((price_cents >= 0)),
    CONSTRAINT club_tables_seats_chk CHECK (((seats >= 1) AND (seats <= 20))),
    CONSTRAINT club_tables_shape_chk CHECK ((shape = ANY (ARRAY['round'::text, 'rect'::text])))
);


--
-- Name: COLUMN club_tables.event_id; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.club_tables.event_id IS 'NULL = miza kluba; sicer miza razporeda tega dogodka (039), club_id = events.club_id. event_tables (izjeme) veljajo samo za mize z event_id IS NULL.';


--
-- Name: club_tables_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.club_tables_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: club_tables_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.club_tables_id_seq OWNED BY public.club_tables.id;


--
-- Name: clubs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.clubs (
    id integer NOT NULL,
    owner_user_id integer NOT NULL,
    name text NOT NULL,
    logo_url text DEFAULT ''::text NOT NULL,
    banner_url text DEFAULT ''::text NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    contact_email text DEFAULT ''::text NOT NULL,
    contact_phone text DEFAULT ''::text NOT NULL,
    instagram text DEFAULT ''::text NOT NULL,
    website text DEFAULT ''::text NOT NULL,
    address text DEFAULT ''::text NOT NULL,
    city text DEFAULT ''::text NOT NULL,
    country text DEFAULT ''::text NOT NULL,
    lat double precision,
    lng double precision,
    min_age smallint DEFAULT 18 NOT NULL,
    genres text[] DEFAULT '{}'::text[] NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    stripe_account_id text,
    stripe_charges_enabled boolean DEFAULT false NOT NULL,
    stripe_payouts_enabled boolean DEFAULT false NOT NULL,
    stripe_onboarded_at timestamp with time zone,
    hidden boolean DEFAULT false NOT NULL,
    bar_prices jsonb DEFAULT '[]'::jsonb NOT NULL,
    gallery_urls text[] DEFAULT '{}'::text[] NOT NULL,
    video_url text DEFAULT ''::text NOT NULL,
    floor_plan jsonb,
    commission_bps integer,
    is_organizer boolean DEFAULT false NOT NULL,
    is_official boolean DEFAULT false NOT NULL,
    legal_name text DEFAULT ''::text NOT NULL,
    legal_address text DEFAULT ''::text NOT NULL,
    registration_number text DEFAULT ''::text NOT NULL,
    tax_number text DEFAULT ''::text NOT NULL,
    vat_payer boolean,
    stripe_account_livemode boolean,
    is_demo boolean DEFAULT false NOT NULL,
    CONSTRAINT clubs_bar_prices_chk CHECK ((jsonb_typeof(bar_prices) = 'array'::text)),
    CONSTRAINT clubs_commission_bps_chk CHECK (((commission_bps IS NULL) OR ((commission_bps >= 0) AND (commission_bps <= 5000)))),
    CONSTRAINT clubs_coords_chk CHECK (((lat IS NULL) = (lng IS NULL))),
    CONSTRAINT clubs_gallery_chk CHECK ((cardinality(gallery_urls) <= 3)),
    CONSTRAINT clubs_lat_chk CHECK (((lat IS NULL) OR ((lat >= ('-90'::integer)::double precision) AND (lat <= (90)::double precision)))),
    CONSTRAINT clubs_legal_address_chk CHECK ((char_length(legal_address) <= 300)),
    CONSTRAINT clubs_legal_name_chk CHECK ((char_length(legal_name) <= 200)),
    CONSTRAINT clubs_lng_chk CHECK (((lng IS NULL) OR ((lng >= ('-180'::integer)::double precision) AND (lng <= (180)::double precision)))),
    CONSTRAINT clubs_min_age_chk CHECK (((min_age >= 0) AND (min_age <= 99))),
    CONSTRAINT clubs_name_chk CHECK ((length(TRIM(BOTH FROM name)) > 0)),
    CONSTRAINT clubs_registration_number_chk CHECK ((char_length(registration_number) <= 20)),
    CONSTRAINT clubs_tax_number_chk CHECK ((char_length(tax_number) <= 20))
);


--
-- Name: COLUMN clubs.commission_bps; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.clubs.commission_bps IS 'Provizija Outlyja za ta klub v baznih tockah (100 = 1 %). NULL = privzeta (PROVIZIJA_ODSTOTEK). Nastavi admin.';


--
-- Name: COLUMN clubs.is_organizer; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.clubs.is_organizer IS 'Organizator dogodkov brez lastnega prizorisca (037): isti profil kot klub, brez naslova in pina; vsak njegov dogodek ima prizorisce.';


--
-- Name: COLUMN clubs.is_official; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.clubs.is_official IS 'Uradni profil Outly (037): njegovi prihajajoci dogodki so v razdelku »Organized by Outly« na Home. Nastavi SAMO admin (admin panel).';


--
-- Name: COLUMN clubs.legal_name; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.clubs.legal_name IS 'Firma prodajalca (043, #94). Prazno = javni odgovor uporabi clubs.name. Urejata lastnik in admin.';


--
-- Name: COLUMN clubs.legal_address; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.clubs.legal_address IS 'Sedez prodajalca (043, #94). Prazno = javni odgovor uporabi address, city kluba.';


--
-- Name: COLUMN clubs.registration_number; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.clubs.registration_number IS 'Maticna stevilka prodajalca (043, #94).';


--
-- Name: COLUMN clubs.tax_number; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.clubs.tax_number IS 'Davcna stevilka / ID za DDV prodajalca (043, #94).';


--
-- Name: COLUMN clubs.vat_payer; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.clubs.vat_payer IS 'DDV status prodajalca (043, #94, #101): NULL = ni vpisano, TRUE = zavezanec, FALSE = ni zavezanec. Doloca besedilo o DDV pri odjemalcih in v potrdilu.';


--
-- Name: COLUMN clubs.stripe_account_livemode; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.clubs.stripe_account_livemode IS 'Nacin Stripe Connect racuna kluba (046, #227): TRUE = zivi (sk_live_), FALSE = sandbox, NULL = neznano = sandbox (vsi zapisi pred 046). Racun velja za povezan samo, ce se ujema z kljucem (I36).';


--
-- Name: COLUMN clubs.is_demo; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.clubs.is_demo IS 'Demo klub (050): izmisljen klub za predstavitev. Javno polje `is_demo`; nakup vstopnic/VIP miz za njegove dogodke je 409 demo_club (razen vloge admin). Nastavi SAMO admin (PATCH /admin/api/clubs/:id).';


--
-- Name: clubs_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.clubs_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: clubs_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.clubs_id_seq OWNED BY public.clubs.id;


--
-- Name: creator_applications; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.creator_applications (
    id integer NOT NULL,
    user_id integer,
    business_name text NOT NULL,
    business_type text DEFAULT ''::text NOT NULL,
    business_address text DEFAULT ''::text NOT NULL,
    city text DEFAULT ''::text NOT NULL,
    licence_id text DEFAULT ''::text NOT NULL,
    contact_name text NOT NULL,
    contact_role text DEFAULT ''::text NOT NULL,
    email text NOT NULL,
    phone text DEFAULT ''::text NOT NULL,
    message text DEFAULT ''::text NOT NULL,
    status text DEFAULT 'new'::text NOT NULL,
    decided_at timestamp with time zone,
    decided_by integer,
    decision_note text DEFAULT ''::text NOT NULL,
    club_id integer,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ca_business_name_chk CHECK (((length(TRIM(BOTH FROM business_name)) >= 2) AND (length(TRIM(BOTH FROM business_name)) <= 120))),
    CONSTRAINT ca_contact_name_chk CHECK (((length(TRIM(BOTH FROM contact_name)) >= 2) AND (length(TRIM(BOTH FROM contact_name)) <= 120))),
    CONSTRAINT ca_decided_chk CHECK (((status = 'new'::text) = (decided_at IS NULL))),
    CONSTRAINT ca_email_chk CHECK (((email ~* '^[^@[:space:]]+@[^@[:space:].]+\.[^@[:space:]]+$'::text) AND ((length(email) >= 5) AND (length(email) <= 254)))),
    CONSTRAINT ca_status_chk CHECK ((status = ANY (ARRAY['new'::text, 'approved'::text, 'rejected'::text])))
);


--
-- Name: creator_applications_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.creator_applications_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: creator_applications_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.creator_applications_id_seq OWNED BY public.creator_applications.id;


--
-- Name: device_tokens; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.device_tokens (
    id integer NOT NULL,
    user_id integer NOT NULL,
    token text NOT NULL,
    platform text DEFAULT 'ios'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    invalid_at timestamp with time zone,
    CONSTRAINT device_tokens_platform_chk CHECK ((platform = 'ios'::text)),
    CONSTRAINT device_tokens_token_dolzina_chk CHECK (((char_length(token) >= 64) AND (char_length(token) <= 200)))
);


--
-- Name: TABLE device_tokens; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.device_tokens IS 'Zetoni naprav za potisna obvestila APNs (040). Zeton je skrivnost naprave: nikoli v dnevniku, nikoli v odgovorih API-ja.';


--
-- Name: COLUMN device_tokens.invalid_at; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.device_tokens.invalid_at IS 'Nastavi backend ob odzivu APNs 410 / Unregistered ali 400 BadDeviceToken (DeviceTokenNotForTopic je napaka nastavitve topica in zetona NE oznaci). POST /me/devices ga postavi na NULL.';


--
-- Name: device_tokens_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.device_tokens_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: device_tokens_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.device_tokens_id_seq OWNED BY public.device_tokens.id;


--
-- Name: event_favorites; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.event_favorites (
    user_id integer NOT NULL,
    event_id integer NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: event_interest; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.event_interest (
    user_id integer NOT NULL,
    event_id integer NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: event_tables; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.event_tables (
    event_id integer NOT NULL,
    table_id integer NOT NULL,
    price_cents integer,
    disabled boolean DEFAULT false NOT NULL,
    CONSTRAINT event_tables_price_chk CHECK (((price_cents IS NULL) OR (price_cents >= 0)))
);


--
-- Name: events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.events (
    id integer NOT NULL,
    club_id integer NOT NULL,
    title text NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    poster_url text DEFAULT ''::text NOT NULL,
    start_at timestamp with time zone NOT NULL,
    end_at timestamp with time zone,
    min_age smallint DEFAULT 18 NOT NULL,
    genres text[] DEFAULT '{}'::text[] NOT NULL,
    status text DEFAULT 'published'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    ticket_price_cents integer,
    currency character(3) DEFAULT 'EUR'::bpchar NOT NULL,
    ticket_url text DEFAULT ''::text NOT NULL,
    capacity integer,
    sold_count integer DEFAULT 0 NOT NULL,
    vat_rate numeric(4,3),
    sales_open_at timestamp with time zone,
    sales_close_at timestamp with time zone,
    recap_video_url text DEFAULT ''::text NOT NULL,
    vip_enabled boolean DEFAULT false NOT NULL,
    venue_club_id integer,
    venue_name text DEFAULT ''::text NOT NULL,
    venue_address text DEFAULT ''::text NOT NULL,
    venue_city text DEFAULT ''::text NOT NULL,
    venue_lat double precision,
    venue_lng double precision,
    vip_layout_source text DEFAULT 'club'::text NOT NULL,
    floor_plan jsonb,
    vip_layout_from_club_id integer,
    sales_paused boolean DEFAULT false NOT NULL,
    publish_at timestamp with time zone,
    vip_payment text DEFAULT 'app'::text NOT NULL,
    poster_card_url text DEFAULT ''::text NOT NULL,
    CONSTRAINT events_capacity_chk CHECK (((capacity IS NULL) OR (capacity > 0))),
    CONSTRAINT events_end_chk CHECK (((end_at IS NULL) OR (end_at > start_at))),
    CONSTRAINT events_floor_plan_chk CHECK (((floor_plan IS NULL) OR (jsonb_typeof(floor_plan) = 'object'::text))),
    CONSTRAINT events_min_age_chk CHECK (((min_age >= 0) AND (min_age <= 99))),
    CONSTRAINT events_price_chk CHECK (((ticket_price_cents IS NULL) OR (ticket_price_cents >= 0))),
    CONSTRAINT events_sales_window_chk CHECK (((sales_close_at IS NULL) OR (sales_open_at IS NULL) OR (sales_close_at > sales_open_at))),
    CONSTRAINT events_sold_chk CHECK (((sold_count >= 0) AND ((capacity IS NULL) OR (sold_count <= capacity)))),
    CONSTRAINT events_status_chk CHECK ((status = ANY (ARRAY['draft'::text, 'published'::text, 'cancelled'::text]))),
    CONSTRAINT events_title_chk CHECK ((length(TRIM(BOTH FROM title)) > 0)),
    CONSTRAINT events_vat_chk CHECK (((vat_rate IS NULL) OR ((vat_rate >= (0)::numeric) AND (vat_rate < (1)::numeric)))),
    CONSTRAINT events_venue_club_chk CHECK (((venue_club_id IS NULL) OR (venue_club_id <> club_id))),
    CONSTRAINT events_venue_coords_chk CHECK ((((venue_lat IS NULL) = (venue_lng IS NULL)) AND ((venue_lat IS NULL) OR (((venue_lat >= ('-90'::integer)::double precision) AND (venue_lat <= (90)::double precision)) AND ((venue_lng >= ('-180'::integer)::double precision) AND (venue_lng <= (180)::double precision)))))),
    CONSTRAINT events_vip_layout_source_chk CHECK ((vip_layout_source = ANY (ARRAY['club'::text, 'event'::text]))),
    CONSTRAINT events_vip_payment_chk CHECK ((vip_payment = ANY (ARRAY['app'::text, 'door'::text])))
);


--
-- Name: COLUMN events.venue_club_id; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.events.venue_club_id IS 'Gostiteljski klub z Outlyja (037). Dogodek je viden tudi na njegovi strani (hosted), skenira pa samo ekipa events.club_id. Ob izbrisu gostitelja NULL.';


--
-- Name: COLUMN events.venue_name; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.events.venue_name IS 'Prosto vpisano prizorisce (037); prazno, ce je venue_club_id podan.';


--
-- Name: COLUMN events.vip_layout_source; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.events.vip_layout_source IS 'Vir razporeda VIP miz (039): club = tloris kluba prodajalca, event = razpored dogodka (events.floor_plan + club_tables WHERE event_id = id).';


--
-- Name: COLUMN events.floor_plan; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.events.floor_plan IS 'Tloris razporeda dogodka (039), enaka oblika kot clubs.floor_plan. Pomemben samo pri vip_layout_source = event.';


--
-- Name: COLUMN events.vip_layout_from_club_id; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.events.vip_layout_from_club_id IS 'Klub, iz katerega je kopija razporeda (039; posnetek, poznejse spremembe kluba ne vplivajo). Samo informativno.';


--
-- Name: COLUMN events.sales_paused; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.events.sales_paused IS 'Pavza prodaje (055): TRUE = nakup vstopnic, miz in gosta 409 »Ticket sales are paused.«, cena ostane; odprta placilna okna se zaprejo (I53).';


--
-- Name: COLUMN events.publish_at; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.events.publish_at IS 'Samodejna objava osnutka ob tem casu (062, I59); NULL = ni nacrtovano; ob vsaki spremembi stanja in ob samodejni objavi NULL. Ni v javnih odgovorih.';


--
-- Name: COLUMN events.vip_payment; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.events.vip_payment IS 'Kako se placa VIP miza (067): app = v aplikaciji (narocilo, vstopnice); door = z gotovino na VIP vratih (gost mizo v aplikaciji samo rezervira: table_holds source app).';


--
-- Name: COLUMN events.poster_card_url; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.events.poster_card_url IS 'Majhen banner 3:4 za kartice (074, #400); prazen niz = ni (odjemalec vzame poster_url, velik banner 4:5). Preverjanje URL-ja enako kot poster_url (url_polja.js).';


--
-- Name: events_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.events_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: events_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.events_id_seq OWNED BY public.events.id;


--
-- Name: friend_requests; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.friend_requests (
    id integer NOT NULL,
    from_user_id integer NOT NULL,
    to_user_id integer NOT NULL,
    status text DEFAULT 'pending'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    responded_at timestamp with time zone,
    CONSTRAINT friend_requests_not_self_chk CHECK ((from_user_id <> to_user_id)),
    CONSTRAINT friend_requests_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'accepted'::text, 'declined'::text, 'cancelled'::text])))
);


--
-- Name: friend_requests_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.friend_requests_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: friend_requests_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.friend_requests_id_seq OWNED BY public.friend_requests.id;


--
-- Name: friendships; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.friendships (
    user_a integer NOT NULL,
    user_b integer NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT friendships_order_chk CHECK ((user_a < user_b))
);


--
-- Name: gost_zetoni; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.gost_zetoni (
    token_hash text NOT NULL,
    order_id bigint NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT gost_zetoni_hash_chk CHECK ((token_hash ~ '^[0-9a-f]{64}$'::text))
);


--
-- Name: TABLE gost_zetoni; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.gost_zetoni IS 'Zetoni za pogled gostujocega narocila (GET /guest/order). Samo sha256 zetona (hex, 64 znakov); velja do konca dogodka + 30 dni (preverja poizvedba, ne stolpec).';


--
-- Name: gost_zetoni_vstopnic; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.gost_zetoni_vstopnic (
    token_hash text NOT NULL,
    ticket_id bigint NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT gost_zetoni_vstopnic_hash_chk CHECK ((token_hash ~ '^[0-9a-f]{64}$'::text))
);


--
-- Name: TABLE gost_zetoni_vstopnic; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.gost_zetoni_vstopnic IS 'Zetoni za pogled gostujoce vstopnice (GET /guest/ticket). Samo sha256 zetona (hex); velja do konca dogodka + 30 dni (preverja poizvedba).';


--
-- Name: guest_list_members; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.guest_list_members (
    id bigint NOT NULL,
    guest_list_id bigint NOT NULL,
    user_id integer,
    ticket_id bigint NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    removed_at timestamp with time zone,
    seen_at timestamp with time zone
);


--
-- Name: TABLE guest_list_members; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.guest_list_members IS 'Povabljeni prijatelj na guest listi in njegova vstopnica. Odstranitev = removed_at in vstopnica void.';


--
-- Name: COLUMN guest_list_members.seen_at; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.guest_list_members.seen_at IS 'Povabljenec je obvestilo o vabilu videl (zvonec). NULL = neprebrano; vabila pred 036 so prebrana.';


--
-- Name: guest_list_members_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.guest_list_members_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: guest_list_members_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.guest_list_members_id_seq OWNED BY public.guest_list_members.id;


--
-- Name: guest_lists; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.guest_lists (
    id bigint NOT NULL,
    event_id integer NOT NULL,
    host_user_id integer,
    spots smallint NOT NULL,
    note text DEFAULT ''::text NOT NULL,
    created_by integer,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    revoked_at timestamp with time zone,
    CONSTRAINT guest_lists_note_chk CHECK ((char_length(note) <= 200)),
    CONSTRAINT guest_lists_spots_chk CHECK (((spots >= 0) AND (spots <= 20)))
);


--
-- Name: TABLE guest_lists; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.guest_lists IS 'Guest lista: admin da gostitelju stevilo mest na enem dogodku; gostitelj povabi prijatelje (brez placila). Preklic = revoked_at (vrstica ostane).';


--
-- Name: guest_lists_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.guest_lists_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: guest_lists_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.guest_lists_id_seq OWNED BY public.guest_lists.id;


--
-- Name: help_feedback; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.help_feedback (
    user_id integer NOT NULL,
    article text NOT NULL,
    helpful boolean NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT help_feedback_article_chk CHECK ((article ~ '^[a-z0-9-]{1,40}$'::text))
);


--
-- Name: TABLE help_feedback; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.help_feedback IS 'Odzivi »Was this helpful?« pod clanki pomoci (049): en glas na uporabnika na clanek, ponovni glas prepise. article = id clanka iz aplikacije (brez tujega kljuca). CASCADE ob izbrisu racuna.';


--
-- Name: odpovedi_dogodkov; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.odpovedi_dogodkov (
    event_id integer NOT NULL,
    odpovedan_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: TABLE odpovedi_dogodkov; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.odpovedi_dogodkov IS 'Kdaj je bil dogodek odpovedan (sprozilec na events, 047). Samo dogodki iz te tabele sprozijo samodejna vracila; starejsi odpovedani dogodki ne.';


--
-- Name: omejitve; Type: TABLE; Schema: public; Owner: -
--

CREATE UNLOGGED TABLE public.omejitve (
    kljuc text NOT NULL,
    okno_do timestamp with time zone NOT NULL,
    stevec integer NOT NULL,
    CONSTRAINT omejitve_stevec_check CHECK ((stevec >= 0))
)
WITH (fillfactor='70');


--
-- Name: TABLE omejitve; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.omejitve IS 'Omejevalnik poskusov (issue #24): kljuc = HMAC(pot:meja:okno:IP), stevec poskusov v oknu. Kratkotrajno, UNLOGGED, ni v izvozu baze.';


--
-- Name: orders; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.orders (
    id bigint NOT NULL,
    public_ref text NOT NULL,
    user_id integer,
    event_id integer NOT NULL,
    club_id integer NOT NULL,
    quantity smallint NOT NULL,
    unit_price_cents integer NOT NULL,
    total_cents integer NOT NULL,
    currency character(3) DEFAULT 'EUR'::bpchar NOT NULL,
    application_fee_cents integer DEFAULT 0 NOT NULL,
    vat_rate numeric(4,3),
    status text DEFAULT 'pending'::text NOT NULL,
    stripe_payment_intent_id text,
    stripe_charge_id text,
    stripe_account_id text,
    buyer_email text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    paid_at timestamp with time zone,
    cancelled_at timestamp with time zone,
    refunded_cents integer DEFAULT 0 NOT NULL,
    table_id integer,
    table_label text,
    table_seats smallint,
    package_id integer,
    package_name text,
    package_description text,
    idempotency_key uuid,
    stripe_checkout_session_id text,
    checkout_url text,
    checkout_expires_at timestamp with time zone,
    guest_email text,
    guest_terms_version text,
    guest_terms_accepted_at timestamp with time zone,
    guest_age_min smallint,
    guest_mail_sent_at timestamp with time zone,
    guest_mail_claimed_at timestamp with time zone,
    guest_mail_attempts smallint DEFAULT 0 NOT NULL,
    guest_list_id bigint,
    receipt_mail_attempts smallint,
    receipt_mail_claimed_at timestamp with time zone,
    receipt_mail_sent_at timestamp with time zone,
    terms_version text,
    terms_accepted_at timestamp with time zone,
    promo_code_id integer,
    CONSTRAINT orders_fee_chk CHECK (((application_fee_cents >= 0) AND (application_fee_cents <= total_cents))),
    CONSTRAINT orders_guest_chk CHECK (((guest_email IS NULL) OR ((guest_email = lower(guest_email)) AND (char_length(guest_email) <= 254) AND (POSITION(('@'::text) IN (guest_email)) > 1) AND (table_id IS NULL) AND (guest_terms_version IS NOT NULL) AND (guest_terms_accepted_at IS NOT NULL)))),
    CONSTRAINT orders_guest_lista_chk CHECK (((guest_list_id IS NULL) OR ((status = 'paid'::text) AND (quantity = 1) AND (unit_price_cents = 0) AND (total_cents = 0) AND (application_fee_cents = 0) AND (refunded_cents = 0) AND (table_id IS NULL) AND (package_id IS NULL) AND (guest_email IS NULL) AND (stripe_payment_intent_id IS NULL) AND (stripe_charge_id IS NULL) AND (stripe_checkout_session_id IS NULL) AND (stripe_account_id IS NULL)))),
    CONSTRAINT orders_paid_chk CHECK (((status <> 'paid'::text) OR (paid_at IS NOT NULL))),
    CONSTRAINT orders_price_chk CHECK (((unit_price_cents >= 0) AND (total_cents >= 0))),
    CONSTRAINT orders_qty_chk CHECK (((quantity > 0) AND (quantity <= 20))),
    CONSTRAINT orders_refund_chk CHECK (((refunded_cents >= 0) AND (refunded_cents <= total_cents))),
    CONSTRAINT orders_status_chk CHECK ((status = ANY (ARRAY['pending'::text, 'paid'::text, 'failed'::text, 'cancelled'::text, 'refunded'::text, 'partially_refunded'::text]))),
    CONSTRAINT orders_table_chk CHECK (((table_id IS NULL) OR ((quantity = 1) AND (table_label IS NOT NULL) AND ((table_seats >= 1) AND (table_seats <= 20))))),
    CONSTRAINT orders_terms_par_chk CHECK (((terms_version IS NULL) = (terms_accepted_at IS NULL))),
    CONSTRAINT orders_terms_version_chk CHECK (((terms_version IS NULL) OR (terms_version ~ '^[A-Za-z0-9._:-]{1,40}$'::text))),
    CONSTRAINT orders_total_chk CHECK ((total_cents = (unit_price_cents * quantity)))
);


--
-- Name: COLUMN orders.idempotency_key; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.orders.idempotency_key IS 'Glava Idempotency-Key ob nakupu (UUID, issue #112, I18). NULL = nakup brez kljuca. Unikaten po (user_id, idempotency_key).';


--
-- Name: COLUMN orders.stripe_checkout_session_id; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.orders.stripe_checkout_session_id IS 'Stripe Checkout seja (cs_...), issue #19. NULL pri testnih narocilih.';


--
-- Name: COLUMN orders.checkout_url; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.orders.checkout_url IS 'URL Stripove placilne strani za cakajoce narocilo (ponovitev z Idempotency-Key vrne istega).';


--
-- Name: COLUMN orders.checkout_expires_at; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.orders.checkout_expires_at IS 'Potek Checkout seje; pospravljalec po njem narocilo preveri pri Stripu in preklice.';


--
-- Name: COLUMN orders.guest_email; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.orders.guest_email IS 'E-naslov gosta, ki je kupil brez racuna (user_id NULL do prevzema). Osebni podatek kot buyer_email; ob izbrisu racuna se postavi na NULL.';


--
-- Name: COLUMN orders.guest_list_id; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.orders.guest_list_id IS 'Narocilo guest liste (035, I24): total 0, status paid, brez Stripa. NI prodaja: izlocitev iz sold_count, tickets_sold, bruto, stevila narocil.';


--
-- Name: COLUMN orders.receipt_mail_attempts; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.orders.receipt_mail_attempts IS 'Potrdilo po e-posti kupcu z racunom (042, #95): NULL = ni dolgovano; 0..8 = dolgovano, porabljeni poskusi. Nastavi koda ob prehodu v paid.';


--
-- Name: COLUMN orders.receipt_mail_claimed_at; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.orders.receipt_mail_claimed_at IS 'Cas zadnje rezervacije poskusa posiljanja potrdila (042). Premor do naslednjega poskusa narasca.';


--
-- Name: COLUMN orders.receipt_mail_sent_at; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.orders.receipt_mail_sent_at IS 'Cas uspesno poslanega potrdila kupcu z racunom (042). Zapise se sele po uspehu Resenda.';


--
-- Name: COLUMN orders.terms_version; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.orders.terms_version IS 'Razlicica pogojev uporabe, sprejeta ob nakupu z racunom (044, #215). NULL = odjemalec je ni poslal. Gost: guest_terms_version.';


--
-- Name: COLUMN orders.terms_accepted_at; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.orders.terms_accepted_at IS 'Cas sprejema pogojev ob nakupu z racunom (044, #215): NOT NULL natanko takrat, ko je terms_version NOT NULL.';


--
-- Name: COLUMN orders.promo_code_id; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.orders.promo_code_id IS 'Promo koda, vpisana ob nakupu vstopnic (065, I61); NULL = brez kode. Ne vpliva na ceno, provizijo, Stripe ali zalogo.';


--
-- Name: orders_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.orders_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: orders_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.orders_id_seq OWNED BY public.orders.id;


--
-- Name: predlogi_dejanj; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.predlogi_dejanj (
    id integer NOT NULL,
    agent_zeton_id integer NOT NULL,
    dejanje text NOT NULL,
    cilj_tip text NOT NULL,
    cilj_id integer NOT NULL,
    spremembe jsonb NOT NULL,
    prej jsonb,
    razlog text NOT NULL,
    stanje text DEFAULT 'caka'::text NOT NULL,
    ustvarjen_at timestamp with time zone DEFAULT now() NOT NULL,
    velja_do timestamp with time zone DEFAULT (now() + '24:00:00'::interval) NOT NULL,
    odlocil_admin_id integer,
    odloceno_at timestamp with time zone,
    napaka text,
    nujno_potrditev text,
    nujno_seja text,
    nujno_at timestamp with time zone,
    nujno_pregledano_at timestamp with time zone,
    nujno_pregledal_admin_id integer,
    nujno_mail_poskusi integer DEFAULT 0 NOT NULL,
    nujno_mail_prevzeto_at timestamp with time zone,
    nujno_mail_poslano_at timestamp with time zone,
    nujno_mail_izid_neznan boolean DEFAULT false NOT NULL,
    CONSTRAINT predlogi_dejanj_cilj_id_check CHECK ((cilj_id > 0)),
    CONSTRAINT predlogi_dejanj_cilj_tip_check CHECK ((cilj_tip = ANY (ARRAY['event'::text, 'club'::text]))),
    CONSTRAINT predlogi_dejanj_dejanje_check CHECK ((dejanje = ANY (ARRAY['event.uredi'::text, 'event.okno_prodaje'::text, 'event.objavi'::text, 'event.ustavi_prodajo'::text, 'event.zazeni_prodajo'::text, 'event.nov_osnutek'::text, 'event.podvoji'::text]))),
    CONSTRAINT predlogi_dejanj_napaka_check CHECK (((napaka IS NULL) OR (char_length(napaka) <= 300))),
    CONSTRAINT predlogi_dejanj_nujno_chk CHECK ((((nujno_at IS NULL) = (nujno_potrditev IS NULL)) AND ((nujno_at IS NULL) = (nujno_seja IS NULL)) AND ((nujno_potrditev IS NULL) OR ((char_length(nujno_potrditev) >= 3) AND (char_length(nujno_potrditev) <= 1000))) AND ((nujno_seja IS NULL) OR ((char_length(nujno_seja) >= 1) AND (char_length(nujno_seja) <= 500))) AND ((nujno_at IS NULL) OR (stanje = 'potrjen'::text)) AND ((nujno_pregledano_at IS NULL) OR (nujno_at IS NOT NULL)) AND ((nujno_mail_poskusi = 0) OR (nujno_at IS NOT NULL)) AND (nujno_mail_poskusi >= 0))),
    CONSTRAINT predlogi_dejanj_odloceno_chk CHECK (((stanje = 'caka'::text) = (odloceno_at IS NULL))),
    CONSTRAINT predlogi_dejanj_prej_check CHECK (((prej IS NULL) OR ((jsonb_typeof(prej) = 'object'::text) AND (octet_length((prej)::text) <= 400000)))),
    CONSTRAINT predlogi_dejanj_razlog_check CHECK (((char_length(razlog) >= 1) AND (char_length(razlog) <= 1000))),
    CONSTRAINT predlogi_dejanj_spremembe_check CHECK (((jsonb_typeof(spremembe) = 'object'::text) AND (octet_length((spremembe)::text) <= 40000))),
    CONSTRAINT predlogi_dejanj_stanje_check CHECK ((stanje = ANY (ARRAY['caka'::text, 'potrjen'::text, 'zavrnjen'::text, 'potekel'::text, 'neuspel'::text])))
);


--
-- Name: TABLE predlogi_dejanj; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.predlogi_dejanj IS 'Predlogi agenta (059, #330 2. del): namera brez ucinka; izvede jo admin s potrditvijo po obstojeci poti v isti transakciji (I57). Rok 24 h.';


--
-- Name: COLUMN predlogi_dejanj.nujno_potrditev; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.predlogi_dejanj.nujno_potrditev IS 'Dobesedni citat Martinove pisne potrditve za nujno izvedbo (060, I58); streznik ne more preveriti avtorja: pravila agenta, mail, rdec pas.';


--
-- Name: COLUMN predlogi_dejanj.nujno_at; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.predlogi_dejanj.nujno_at IS 'Cas nujne izvedbe agenta (060, I58); meja 3 na 24 h globalno. NULL = predlog ni bil izveden v nujnem nacinu.';


--
-- Name: predlogi_dejanj_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.predlogi_dejanj_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: predlogi_dejanj_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.predlogi_dejanj_id_seq OWNED BY public.predlogi_dejanj.id;


--
-- Name: promo_code_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.promo_code_events (
    promo_code_id integer NOT NULL,
    event_id integer NOT NULL
);


--
-- Name: TABLE promo_code_events; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.promo_code_events IS 'Dogodki, za katere velja promo koda brez kluba (065).';


--
-- Name: promo_codes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.promo_codes (
    id integer NOT NULL,
    code text NOT NULL,
    label text NOT NULL,
    club_id integer,
    active boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    created_by integer,
    CONSTRAINT promo_codes_code_chk CHECK ((code ~ '^[A-Z0-9_-]{3,32}$'::text)),
    CONSTRAINT promo_codes_label_chk CHECK (((char_length(label) >= 1) AND (char_length(label) <= 80)))
);


--
-- Name: TABLE promo_codes; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.promo_codes IS 'Promo kode (065, I61): SAMO STATISTIKA, koda ne spremeni zneska narocila. code velike crke; club_id = vsi dogodki kluba, sicer promo_code_events.';


--
-- Name: promo_codes_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.promo_codes_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: promo_codes_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.promo_codes_id_seq OWNED BY public.promo_codes.id;


--
-- Name: racuni; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.racuni (
    id bigint NOT NULL,
    order_id bigint NOT NULL,
    vrsta text NOT NULL,
    ref_racun_id bigint,
    vir text,
    stanje text DEFAULT 'caka'::text NOT NULL,
    vracilo_uspelo boolean,
    znesek_cents integer NOT NULL,
    valuta character(3) DEFAULT 'EUR'::bpchar NOT NULL,
    prostor text,
    naprava text,
    leto integer,
    stevilka bigint,
    izdan_at timestamp with time zone,
    zoi text,
    eor uuid,
    message_id uuid DEFAULT gen_random_uuid() NOT NULL,
    ponudnik text,
    ponudnik_id text,
    potrjen_at timestamp with time zone,
    naknadno boolean DEFAULT false NOT NULL,
    poskusi integer DEFAULT 0 NOT NULL,
    naslednji_poskus_at timestamp with time zone DEFAULT now() NOT NULL,
    prevzeto_at timestamp with time zone,
    zadnja_napaka text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    stevilka_vir text DEFAULT 'nas'::text NOT NULL,
    ponudnik_stevilka text,
    poslano_at timestamp with time zone,
    iskanja_ne smallint DEFAULT 0 NOT NULL,
    iskanje_ne_at timestamp with time zone,
    iskanja_nejasna smallint DEFAULT 0 NOT NULL,
    prevzem_zeton text,
    pdf_prejet boolean DEFAULT false NOT NULL,
    pdf_poskusi smallint DEFAULT 0 NOT NULL,
    pdf_naslednji_at timestamp with time zone,
    pdf_napaka text,
    mail_poskusi smallint DEFAULT 0 NOT NULL,
    mail_prevzeto_at timestamp with time zone,
    mail_poslano_at timestamp with time zone,
    mail_izid_neznan boolean DEFAULT false NOT NULL,
    CONSTRAINT racuni_iskanja_ne_check CHECK (((iskanja_ne >= 0) AND (iskanja_ne <= 1000))),
    CONSTRAINT racuni_iskanja_nejasna_check CHECK (((iskanja_nejasna >= 0) AND (iskanja_nejasna <= 1000))),
    CONSTRAINT racuni_leto_check CHECK (((leto IS NULL) OR ((leto >= 2000) AND (leto <= 2999)))),
    CONSTRAINT racuni_mail_poskusi_check CHECK (((mail_poskusi >= 0) AND (mail_poskusi <= 100))),
    CONSTRAINT racuni_naprava_check CHECK (((naprava IS NULL) OR (naprava ~ '^[0-9A-Za-z]{1,20}$'::text))),
    CONSTRAINT racuni_pdf_napaka_check CHECK (((pdf_napaka IS NULL) OR (char_length(pdf_napaka) <= 300))),
    CONSTRAINT racuni_pdf_poskusi_check CHECK (((pdf_poskusi >= 0) AND (pdf_poskusi <= 10000))),
    CONSTRAINT racuni_ponudnik_check CHECK (((ponudnik IS NULL) OR ((char_length(ponudnik) >= 1) AND (char_length(ponudnik) <= 40)))),
    CONSTRAINT racuni_ponudnik_id_check CHECK (((ponudnik_id IS NULL) OR ((char_length(ponudnik_id) >= 1) AND (char_length(ponudnik_id) <= 200)))),
    CONSTRAINT racuni_ponudnik_stevilka_check CHECK (((ponudnik_stevilka IS NULL) OR ((char_length(ponudnik_stevilka) >= 1) AND (char_length(ponudnik_stevilka) <= 100)))),
    CONSTRAINT racuni_potrjen_chk CHECK (((stanje <> 'potrjen'::text) OR ((eor IS NOT NULL) AND (potrjen_at IS NOT NULL)))),
    CONSTRAINT racuni_preklican_chk CHECK (((stanje <> 'preklican'::text) OR ((vrsta = 'dobropis'::text) AND (vracilo_uspelo = false)))),
    CONSTRAINT racuni_prevzem_zeton_check CHECK (((prevzem_zeton IS NULL) OR ((char_length(prevzem_zeton) >= 1) AND (char_length(prevzem_zeton) <= 100)))),
    CONSTRAINT racuni_prostor_check CHECK (((prostor IS NULL) OR (prostor ~ '^[0-9A-Za-z]{1,20}$'::text))),
    CONSTRAINT racuni_stanje_check CHECK ((stanje = ANY (ARRAY['caka'::text, 'izdan'::text, 'potrjen'::text, 'napaka'::text, 'preklican'::text]))),
    CONSTRAINT racuni_stevilka_check CHECK (((stevilka IS NULL) OR (stevilka >= 1))),
    CONSTRAINT racuni_stevilka_chk CHECK ((((stevilka IS NULL) = (prostor IS NULL)) AND ((stevilka IS NULL) = (naprava IS NULL)) AND ((stevilka IS NULL) = (leto IS NULL)) AND (((stevilka_vir = 'nas'::text) AND ((stevilka IS NULL) = (izdan_at IS NULL))) OR ((stevilka_vir = 'ponudnik'::text) AND ((izdan_at IS NULL) OR (stevilka IS NOT NULL)))) AND ((stanje <> ALL (ARRAY['caka'::text, 'preklican'::text])) OR (stevilka IS NULL)) AND ((stanje <> ALL (ARRAY['izdan'::text, 'potrjen'::text])) OR (stevilka IS NOT NULL)))),
    CONSTRAINT racuni_stevilka_vir_check CHECK ((stevilka_vir = ANY (ARRAY['nas'::text, 'ponudnik'::text]))),
    CONSTRAINT racuni_vir_check CHECK (((vir IS NULL) OR ((char_length(vir) >= 1) AND (char_length(vir) <= 120)))),
    CONSTRAINT racuni_vracilo_chk CHECK (((vrsta = 'dobropis'::text) OR (vracilo_uspelo IS NULL))),
    CONSTRAINT racuni_vrsta_check CHECK ((vrsta = ANY (ARRAY['racun'::text, 'dobropis'::text]))),
    CONSTRAINT racuni_vrsta_chk CHECK ((((vrsta = 'racun'::text) AND (ref_racun_id IS NULL) AND (vir IS NULL) AND (znesek_cents > 0)) OR ((vrsta = 'dobropis'::text) AND (ref_racun_id IS NOT NULL) AND (vir IS NOT NULL) AND (znesek_cents < 0)))),
    CONSTRAINT racuni_zoi_check CHECK (((zoi IS NULL) OR (zoi ~ '^[0-9a-f]{32}$'::text)))
);


--
-- Name: TABLE racuni; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.racuni IS 'Davcno potrjeni racuni in dobropisi NEXT DIMENSIONS za lastne dogodke Outly (054, ZDavPR): dolg ob placilu, stevilka A001-1-N in potrditev v ozadju (racuni.js). Brez brisanja (ZDavP-2 38/8).';


--
-- Name: COLUMN racuni.stevilka_vir; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.racuni.stevilka_vir IS 'Kdo je dodelil stevilko (056): nas = racuni_zaporedje, ponudnik = ponudnik (e-racuni.com), stevec se ne dotakne. Zamrznjeno ob dodelitvi.';


--
-- Name: COLUMN racuni.ponudnik_stevilka; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.racuni.ponudnik_stevilka IS 'Stevilka dokumenta pri ponudniku (056), za sklic dobropisa na izvirni racun. Zapise se enkrat.';


--
-- Name: COLUMN racuni.poslano_at; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.racuni.poslano_at IS 'Cas, ko je bil zahtevek za izdajo poslan ponudniku (056). Brez stevilke in s poslano_at je izid lahko neznan: najprej iskanje po referenci, sele nato nova izdaja.';


--
-- Name: COLUMN racuni.prevzem_zeton; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.racuni.prevzem_zeton IS 'Zeton prevzema vrstice (056): zapisi delavca pri e-racuni veljajo samo ob istem zetonu.';


--
-- Name: COLUMN racuni.mail_poslano_at; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.racuni.mail_poslano_at IS 'Cas, ko je Resend sprejel mail z racunom kupcu (057). Racun gre kupcu natanko enkrat; ponovno posiljanje = kopija z oznako KOPIJA (ni izvedeno).';


--
-- Name: COLUMN racuni.mail_izid_neznan; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.racuni.mail_izid_neznan IS 'Izid klica Resenda je neznan (057): mail se ne ponovi samodejno, POZOR, rocni pregled v Resendu.';


--
-- Name: racuni_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.racuni_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: racuni_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.racuni_id_seq OWNED BY public.racuni.id;


--
-- Name: racuni_najem; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.racuni_najem (
    ime text NOT NULL,
    lastnik text NOT NULL,
    potece_at timestamp with time zone NOT NULL,
    CONSTRAINT racuni_najem_ime_check CHECK (((char_length(ime) >= 1) AND (char_length(ime) <= 50))),
    CONSTRAINT racuni_najem_lastnik_check CHECK (((char_length(lastnik) >= 1) AND (char_length(lastnik) <= 100)))
);


--
-- Name: TABLE racuni_najem; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.racuni_najem IS 'Najem delavca za ponudnika, ki ne dovoli socasnih zahtevkov (056, e-racuni): en lastnik, potece_at. Brez osebnih podatkov.';


--
-- Name: racuni_pdf; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.racuni_pdf (
    racun_id bigint NOT NULL,
    pdf bytea NOT NULL,
    sha256 text NOT NULL,
    prejeto_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT racuni_pdf_pdf_check CHECK (((octet_length(pdf) >= 100) AND (octet_length(pdf) <= 2097152))),
    CONSTRAINT racuni_pdf_sha256_check CHECK ((sha256 ~ '^[0-9a-f]{64}$'::text))
);


--
-- Name: TABLE racuni_pdf; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.racuni_pdf IS 'PDF izdanega racuna ali dobropisa iz e-racuni (057): samo vstavljanje, hramba 10 let. Brez e-naslova kupca na dokumentu.';


--
-- Name: racuni_zaporedje; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.racuni_zaporedje (
    prostor text NOT NULL,
    naprava text NOT NULL,
    leto integer NOT NULL,
    zadnja bigint DEFAULT 0 NOT NULL,
    CONSTRAINT racuni_zaporedje_leto_check CHECK (((leto >= 2000) AND (leto <= 2999))),
    CONSTRAINT racuni_zaporedje_naprava_check CHECK ((naprava ~ '^[0-9A-Za-z]{1,20}$'::text)),
    CONSTRAINT racuni_zaporedje_prostor_check CHECK ((prostor ~ '^[0-9A-Za-z]{1,20}$'::text)),
    CONSTRAINT racuni_zaporedje_zadnja_check CHECK ((zadnja >= 0))
);


--
-- Name: TABLE racuni_zaporedje; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.racuni_zaporedje IS 'Stevec zaporednih stevilk racunov po prostoru, napravi in poslovnem letu (054). Brez lukenj: vrstica, zaklenjena v transakciji izdaje, ne SEQUENCE.';


--
-- Name: reports; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.reports (
    id integer NOT NULL,
    reporter_id integer,
    target_type text NOT NULL,
    target_id integer NOT NULL,
    reason text NOT NULL,
    details text,
    status text DEFAULT 'open'::text NOT NULL,
    note text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    resolved_at timestamp with time zone,
    resolved_by integer,
    CONSTRAINT reports_details_chk CHECK (((details IS NULL) OR (char_length(details) <= 1000))),
    CONSTRAINT reports_note_chk CHECK (((note IS NULL) OR (char_length(note) <= 1000))),
    CONSTRAINT reports_reason_chk CHECK ((reason = ANY (ARRAY['spam'::text, 'harassment'::text, 'inappropriate'::text, 'impersonation'::text, 'illegal'::text, 'other'::text]))),
    CONSTRAINT reports_resolved_chk CHECK (((status = 'resolved'::text) = (resolved_at IS NOT NULL))),
    CONSTRAINT reports_status_chk CHECK ((status = ANY (ARRAY['open'::text, 'resolved'::text]))),
    CONSTRAINT reports_target_type_chk CHECK ((target_type = ANY (ARRAY['user'::text, 'club'::text, 'event'::text, 'media'::text])))
);


--
-- Name: TABLE reports; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.reports IS 'Prijave zlorabe (041): uporabnik, klub, dogodek ali slika kluba (media: target_id = id kluba). Brez tujega kljuca na cilj. reporter_id SET NULL ob izbrisu racuna.';


--
-- Name: COLUMN reports.target_id; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.reports.target_id IS 'Id cilja glede na target_type (users.id | clubs.id | events.id | clubs.id za media). Polimorfen, brez FK: prijava ostane kot dokaz.';


--
-- Name: reports_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.reports_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: reports_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.reports_id_seq OWNED BY public.reports.id;


--
-- Name: schema_migrations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.schema_migrations (
    datoteka text NOT NULL,
    odtis text NOT NULL,
    uporabljen timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: sken_opozorila_poslana; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.sken_opozorila_poslana (
    event_id integer NOT NULL,
    start_at timestamp with time zone NOT NULL,
    prevzeto_at timestamp with time zone DEFAULT now() NOT NULL,
    poskusi integer DEFAULT 1 NOT NULL,
    poslano_at timestamp with time zone,
    poslanih integer DEFAULT 0 NOT NULL,
    poskusi_skupaj integer DEFAULT 1 NOT NULL,
    zadnji_mail_at timestamp with time zone
);


--
-- Name: TABLE sken_opozorila_poslana; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.sken_opozorila_poslana IS 'Evidenca maila Martinu »sken brez povezave ni pripravljen« na dogodek (076, I71); brez osebnih podatkov.';


--
-- Name: COLUMN sken_opozorila_poslana.poslano_at; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.sken_opozorila_poslana.poslano_at IS 'Cas uspesno poslanega maila za trenutni termin; NULL = prevzeto, a ni potrjeno (ponovitev po premoru; trda meja poskusi_skupaj 10).';


--
-- Name: sken_prenosi; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.sken_prenosi (
    event_id integer NOT NULL,
    club_id integer NOT NULL,
    zadnji_prenos timestamp with time zone NOT NULL,
    prenosov integer DEFAULT 1 NOT NULL
);


--
-- Name: TABLE sken_prenosi; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.sken_prenosi IS 'Zadnji uspesen prenos seznama vstopnic za sken brez povezave na dogodek (075, I71); brez osebnih podatkov.';


--
-- Name: COLUMN sken_prenosi.zadnji_prenos; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.sken_prenosi.zadnji_prenos IS 'Cas zadnjega uspesnega GET /business/events/:id/scan-list (200 ali 304), najvec ena posodobitev na 60 s na dogodek na proces (075).';


--
-- Name: spori; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.spori (
    id text NOT NULL,
    order_id bigint,
    payment_intent_id text,
    charge_id text,
    stanje text NOT NULL,
    razlog text,
    znesek_cents integer DEFAULT 0 NOT NULL,
    valuta character(3),
    rok_dokazov_at timestamp with time zone,
    ustvarjen_at timestamp with time zone DEFAULT now() NOT NULL,
    zaprt_at timestamp with time zone,
    posodobljen_at timestamp with time zone DEFAULT now() NOT NULL,
    mail_odprt_poskusi smallint DEFAULT 0 NOT NULL,
    mail_odprt_prevzeto_at timestamp with time zone,
    mail_odprt_poslano_at timestamp with time zone,
    mail_zaprt_poskusi smallint DEFAULT 0 NOT NULL,
    mail_zaprt_prevzeto_at timestamp with time zone,
    mail_zaprt_poslano_at timestamp with time zone,
    povrnitev_stanje text,
    povrnitev_poskusi smallint DEFAULT 0 NOT NULL,
    povrnitev_naslednji_at timestamp with time zone DEFAULT now() NOT NULL,
    povrnitev_prevzeto_at timestamp with time zone,
    povrnitev_kljuc_gen smallint DEFAULT 0 NOT NULL,
    povrnitev_zelena_cents integer,
    povrnitev_cents integer,
    pristojbina_spora_cents integer,
    reversal_id text,
    povrnitev_napaka text,
    CONSTRAINT spori_povrnitev_chk CHECK (((povrnitev_stanje IS NULL) OR (povrnitev_stanje = ANY (ARRAY['caka'::text, 'v_teku'::text, 'opravljeno'::text, 'ni_uspelo'::text, 'rocno'::text])))),
    CONSTRAINT spori_znesek_chk CHECK ((znesek_cents >= 0))
);


--
-- Name: TABLE spori; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.spori IS 'Stripovi spori (chargeback) iz webhooka charge.dispute.* (047, #190): samo stanje in obvestilo; denarja ne premika, vstopnice ne razveljavi.';


--
-- Name: stripe_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.stripe_events (
    id text NOT NULL,
    type text NOT NULL,
    received_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: TABLE stripe_events; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.stripe_events IS 'Ze obdelani Stripe webhook dogodki (idempotenca, issue #19).';


--
-- Name: stripe_uskladitve; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.stripe_uskladitve (
    dan date NOT NULL,
    stanje text NOT NULL,
    poskusov smallint DEFAULT 1 NOT NULL,
    zacetek_at timestamp with time zone DEFAULT now() NOT NULL,
    izvedeno_at timestamp with time zone,
    stripe_stevilo integer,
    stripe_bruto_cents bigint,
    stripe_vrnjeno_cents bigint,
    stripe_provizija_cents bigint,
    stripe_vracila_stevilo integer,
    stripe_vracila_cents bigint,
    stripe_spori_stevilo integer,
    baza_stevilo integer,
    baza_bruto_cents bigint,
    baza_vrnjeno_cents bigint,
    baza_provizija_cents bigint,
    baza_spori_stevilo integer,
    mejni_stevilo integer DEFAULT 0 NOT NULL,
    razlike_stevilo integer DEFAULT 0 NOT NULL,
    razlike jsonb DEFAULT '[]'::jsonb NOT NULL,
    napaka_koda text,
    CONSTRAINT stripe_uskladitve_razlike_check CHECK ((jsonb_typeof(razlike) = 'array'::text)),
    CONSTRAINT stripe_uskladitve_stanje_check CHECK ((stanje = ANY (ARRAY['tece'::text, 'ok'::text, 'razlike'::text, 'napaka'::text])))
);


--
-- Name: TABLE stripe_uskladitve; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.stripe_uskladitve IS 'Dnevna uskladitev Stripe <-> baza (073, I67): ena vrstica na zaprt dan (Europe/Ljubljana); razlike samo ID-ji in zneski, nikoli osebni podatki.';


--
-- Name: COLUMN stripe_uskladitve.stanje; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.stripe_uskladitve.stanje IS 'tece | ok | razlike | napaka (073). napaka NI »ni razlik«: opozorilo stripe_uskladitev_napaka, ponovni poskus po 3 h.';


--
-- Name: COLUMN stripe_uskladitve.razlike; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.stripe_uskladitve.razlike IS 'JSONB seznam {vrsta, narocilo_id?, charge_id?, ...} (najvec 100), samo ID-ji in centi (073). razlike_stevilo = polno stevilo.';


--
-- Name: table_holds; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.table_holds (
    id integer NOT NULL,
    event_id integer NOT NULL,
    table_id integer NOT NULL,
    guest_name text NOT NULL,
    note text,
    created_by_user_id integer,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    source text DEFAULT 'phone'::text NOT NULL,
    user_id integer,
    package_id integer,
    package_name text,
    package_description text,
    price_cents integer,
    CONSTRAINT table_holds_app_uporabnik_chk CHECK (((source = 'phone'::text) OR (user_id IS NOT NULL))),
    CONSTRAINT table_holds_guest_chk CHECK (((char_length(btrim(guest_name)) >= 1) AND (char_length(btrim(guest_name)) <= 60))),
    CONSTRAINT table_holds_note_chk CHECK (((note IS NULL) OR (char_length(note) <= 200))),
    CONSTRAINT table_holds_price_chk CHECK (((price_cents IS NULL) OR (price_cents >= 0))),
    CONSTRAINT table_holds_source_chk CHECK ((source = ANY (ARRAY['phone'::text, 'app'::text])))
);


--
-- Name: TABLE table_holds; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.table_holds IS 'Rezervacija mize po telefonu (klub jo oznaci sam; ni narocilo, ni prodaja). Osebni podatek: guest_name/note, brise se po koncu dogodka.';


--
-- Name: COLUMN table_holds.guest_name; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.table_holds.guest_name IS 'Ime gosta, ki je poklical klub (prosto besedilo, ne uporabnik Outly). Samo za osebje kluba.';


--
-- Name: COLUMN table_holds.source; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.table_holds.source IS 'Izvor rezervacije (067): phone = klub jo je vpisal po telefonu (032); app = gost jo je rezerviral v aplikaciji (events.vip_payment = door), placa na vratih.';


--
-- Name: COLUMN table_holds.user_id; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.table_holds.user_id IS 'Kdo je rezerviral v aplikaciji (067); NULL pri phone. ON DELETE CASCADE: izbris racuna sprosti mizo.';


--
-- Name: COLUMN table_holds.price_cents; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.table_holds.price_cents IS 'Cena mize ob rezervaciji v aplikaciji (067, celi centi); pri phone NULL. Rezervacija NI narocilo: ne steje v prodajo, finance, provizijo, racune.';


--
-- Name: table_holds_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.table_holds_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: table_holds_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.table_holds_id_seq OWNED BY public.table_holds.id;


--
-- Name: table_service; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.table_service (
    id integer NOT NULL,
    event_id integer NOT NULL,
    order_id integer NOT NULL,
    club_id integer NOT NULL,
    table_label text NOT NULL,
    table_seats integer NOT NULL,
    package_name text,
    package_description text,
    scanned_at timestamp with time zone NOT NULL,
    delivered_at timestamp with time zone,
    delivered_by_user_id integer,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: TABLE table_service; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.table_service IS 'Strezba VIP mize (038): nastane ob prvem uspesnem skenu vstopnice VIP narocila. Brez kupca: natakar ne sme videti osebnih podatkov (I27).';


--
-- Name: COLUMN table_service.order_id; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.table_service.order_id IS 'UNIQUE: drugi in naslednji skeni vstopnic istega narocila strezbe ne podvojijo (ON CONFLICT DO NOTHING).';


--
-- Name: COLUMN table_service.delivered_at; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.table_service.delivered_at IS 'NULL = nedostavljeno. PUT /business/table-service/:id { delivered } nastavi/razveljavi.';


--
-- Name: table_service_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.table_service_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: table_service_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.table_service_id_seq OWNED BY public.table_service.id;


--
-- Name: ticket_transfers; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.ticket_transfers (
    id bigint NOT NULL,
    ticket_id bigint NOT NULL,
    from_user_id integer,
    to_user_id integer,
    to_email text NOT NULL,
    old_serial uuid NOT NULL,
    new_serial uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    seen_at timestamp with time zone,
    to_guest boolean DEFAULT false NOT NULL,
    age_confirmed_min smallint,
    allow_guest boolean DEFAULT false NOT NULL,
    to_email_norm text
);


--
-- Name: ticket_transfers_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.ticket_transfers_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: ticket_transfers_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.ticket_transfers_id_seq OWNED BY public.ticket_transfers.id;


--
-- Name: tickets; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.tickets (
    id bigint NOT NULL,
    order_id bigint NOT NULL,
    event_id integer NOT NULL,
    serial uuid DEFAULT gen_random_uuid() NOT NULL,
    status text DEFAULT 'valid'::text NOT NULL,
    used_at timestamp with time zone,
    used_by_user_id integer,
    scan_device text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    holder_user_id integer,
    holder_is_guest boolean DEFAULT false NOT NULL,
    holder_guest_email text,
    holder_guest_mail_sent_at timestamp with time zone,
    holder_guest_mail_claimed_at timestamp with time zone,
    holder_guest_mail_attempts smallint DEFAULT 0 NOT NULL,
    CONSTRAINT tickets_gost_imetnik_chk CHECK ((((NOT holder_is_guest) AND (holder_guest_email IS NULL)) OR (holder_is_guest AND (holder_user_id IS NULL) AND ((holder_guest_email IS NULL) OR ((holder_guest_email = lower(holder_guest_email)) AND (char_length(holder_guest_email) <= 254) AND (POSITION(('@'::text) IN (holder_guest_email)) > 1)))))),
    CONSTRAINT tickets_status_chk CHECK ((status = ANY (ARRAY['valid'::text, 'used'::text, 'void'::text, 'refunded'::text]))),
    CONSTRAINT tickets_used_chk CHECK (((status <> 'used'::text) OR (used_at IS NOT NULL)))
);


--
-- Name: COLUMN tickets.holder_is_guest; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.tickets.holder_is_guest IS 'Vstopnico drzi gost (prenos na e-naslov brez racuna). Ostane TRUE tudi po anonimizaciji e-naslova; po prevzemu v racun FALSE.';


--
-- Name: COLUMN tickets.holder_guest_email; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.tickets.holder_guest_email IS 'E-naslov gosta imetnika. Osebni podatek; NULL po prevzemu v racun ali konec dogodka + 30 dni.';


--
-- Name: tickets_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.tickets_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: tickets_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.tickets_id_seq OWNED BY public.tickets.id;


--
-- Name: user_blocks; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.user_blocks (
    blocker_id integer NOT NULL,
    blocked_id integer NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT user_blocks_not_self_chk CHECK ((blocker_id <> blocked_id))
);


--
-- Name: TABLE user_blocks; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.user_blocks IS 'Bloki med uporabniki (041): blocker_id je blokiral blocked_id. Velja v obe smeri; blokirani ne izve. Izbris racuna pobrise (CASCADE).';


--
-- Name: users; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.users (
    id integer NOT NULL,
    email text NOT NULL,
    password_hash text,
    username text NOT NULL,
    role text DEFAULT 'user'::text NOT NULL,
    avatar_url text,
    email_verified boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    failed_login_count smallint DEFAULT 0 NOT NULL,
    locked_until timestamp with time zone,
    phone text,
    phone_verified boolean DEFAULT false NOT NULL,
    date_of_birth date,
    country character(2),
    genres text[] DEFAULT '{}'::text[] NOT NULL,
    onboarded_at timestamp with time zone,
    supabase_uid uuid,
    share_plans_with_friends boolean DEFAULT false NOT NULL,
    CONSTRAINT users_country_chk CHECK (((country IS NULL) OR (country ~ '^[A-Z]{2}$'::text))),
    CONSTRAINT users_dob_chk CHECK (((date_of_birth IS NULL) OR ((date_of_birth < CURRENT_DATE) AND (date_of_birth > (CURRENT_DATE - '120 years'::interval))))),
    CONSTRAINT users_email_chk CHECK ((POSITION(('@'::text) IN (email)) > 1)),
    CONSTRAINT users_phone_chk CHECK (((phone IS NULL) OR (phone ~ '^\+[1-9][0-9]{7,14}$'::text))),
    CONSTRAINT users_role_chk CHECK ((role = ANY (ARRAY['user'::text, 'business'::text, 'admin'::text, 'backup'::text])))
);


--
-- Name: COLUMN users.share_plans_with_friends; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.users.share_plans_with_friends IS 'Ali prijatelji vidijo, na katere dogodke gre uporabnik (016). Od 045 je privzeto FALSE za nove uporabnike (privolitev zahteva pritrdilno dejanje); obstojece vrstice nespremenjene.';


--
-- Name: CONSTRAINT users_role_chk ON users; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON CONSTRAINT users_role_chk ON public.users IS 'Dovoljene vloge: user, business, admin, backup (backup = samo GET /admin/api/export, issue #116).';


--
-- Name: users_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.users_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: users_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.users_id_seq OWNED BY public.users.id;


--
-- Name: view_counts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.view_counts (
    club_id integer NOT NULL,
    event_id integer,
    day date NOT NULL,
    count integer DEFAULT 0 NOT NULL
);


--
-- Name: vracila; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.vracila (
    id bigint NOT NULL,
    order_id bigint NOT NULL,
    event_id integer NOT NULL,
    razlog text NOT NULL,
    stanje text DEFAULT 'caka'::text NOT NULL,
    znesek_cents integer,
    payment_intent_id text,
    checkout_session_id text,
    stripe_livemode boolean,
    stripe_vracilo_id text,
    stripe_stanje text,
    kljuc_gen smallint DEFAULT 0 NOT NULL,
    application_fee_id text,
    provizija_za_vrnitev_cents integer,
    provizija_vracilo_id text,
    stripe_pristojbina_cents integer,
    brez_stripa boolean DEFAULT false NOT NULL,
    poskusi smallint DEFAULT 0 NOT NULL,
    naslednji_poskus_at timestamp with time zone DEFAULT now() NOT NULL,
    prevzeto_at timestamp with time zone,
    napaka text,
    mail_odpoved_po_at timestamp with time zone,
    mail_odpoved_poskusi smallint DEFAULT 0 NOT NULL,
    mail_odpoved_prevzeto_at timestamp with time zone,
    mail_odpoved_poslano_at timestamp with time zone,
    mail_poskusi smallint DEFAULT 0 NOT NULL,
    mail_prevzeto_at timestamp with time zone,
    mail_poslano_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    opravljeno_at timestamp with time zone,
    ni_izvedeno_od_at timestamp with time zone,
    mail_ni_izvedeno_poskusi smallint DEFAULT 0 NOT NULL,
    mail_ni_izvedeno_prevzeto_at timestamp with time zone,
    mail_ni_izvedeno_poslano_at timestamp with time zone,
    valuta text,
    CONSTRAINT vracila_provizija_chk CHECK (((provizija_za_vrnitev_cents IS NULL) OR (provizija_za_vrnitev_cents >= 0))),
    CONSTRAINT vracila_razlog_chk CHECK ((razlog = ANY (ARRAY['event_cancelled'::text, 'inactive_order'::text]))),
    CONSTRAINT vracila_stanje_chk CHECK ((stanje = ANY (ARRAY['caka'::text, 'v_teku'::text, 'potrditev'::text, 'opravljeno'::text, 'ni_uspelo'::text, 'rocno'::text, 'preklicano'::text]))),
    CONSTRAINT vracila_znesek_chk CHECK (((znesek_cents IS NULL) OR (znesek_cents >= 0)))
);


--
-- Name: TABLE vracila; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.vracila IS 'Vrsta vracil (047, #190): odpoved dogodka in placilo za neaktivno naroceno. Obdelovalec vracila_stripe.js; Stripe reverse_transfer, idempotentni kljuc outly-vracilo-<id> (I37).';


--
-- Name: COLUMN vracila.ni_izvedeno_od_at; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.vracila.ni_izvedeno_od_at IS 'Kdaj je vrstica vstopila v ni_uspelo/rocno ali je Stripe zavrnil vracilo vrstice v teh stanjih (051). Admin retry pocisti. Mail kupcu `ni_izvedeno` gre sele VRACILA_NI_IZVEDENO_PO_MS po tem.';


--
-- Name: COLUMN vracila.mail_ni_izvedeno_poslano_at; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.vracila.mail_ni_izvedeno_poslano_at IS 'Mail kupcu `ni_izvedeno` (Stripe je vracilo zavrnil, kupec denarja se ni dobil, uredimo rocno) poslan (051). Natanko enkrat.';


--
-- Name: COLUMN vracila.valuta; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.vracila.valuta IS 'Valuta znesek_cents (052, #285), velike crke; NULL = valuta naroceno (orders.currency). Pri inactive_order zaradi neujemanja valute seje = valuta SEJE.';


--
-- Name: vracila_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.vracila_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: vracila_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.vracila_id_seq OWNED BY public.vracila.id;


--
-- Name: vracila_iz_stripa; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.vracila_iz_stripa (
    vracilo_id text NOT NULL,
    charge_id text NOT NULL,
    order_id bigint NOT NULL,
    znesek_cents integer NOT NULL,
    skupaj_vrnjeno_cents integer NOT NULL,
    valuta text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    mail_poskusi smallint DEFAULT 0 NOT NULL,
    mail_prevzeto_at timestamp with time zone,
    mail_poslano_at timestamp with time zone,
    CONSTRAINT vracila_iz_stripa_check CHECK ((skupaj_vrnjeno_cents >= znesek_cents)),
    CONSTRAINT vracila_iz_stripa_znesek_cents_check CHECK ((znesek_cents > 0))
);


--
-- Name: TABLE vracila_iz_stripa; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.vracila_iz_stripa IS 'Vracila, narejena zunaj Outlyja (Stripova nadzorna plosca), iz webhooka charge.refunded (053, #309): mail kupcu natanko enkrat na vsako Stripovo vracilo.';


--
-- Name: workspace_access; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.workspace_access (
    section_id integer NOT NULL,
    user_id integer NOT NULL,
    level text NOT NULL,
    added_by integer,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT workspace_access_level_check CHECK ((level = ANY (ARRAY['member'::text, 'lead'::text])))
);


--
-- Name: TABLE workspace_access; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.workspace_access IS 'Delovni prostor (080, I75): dostop do razdelka; user_id NI tuj kljuc (DELETE /me ga pobrise). Admin vidi vse brez vrstice.';


--
-- Name: workspace_agent_calls; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.workspace_agent_calls (
    id integer NOT NULL,
    called_at timestamp with time zone DEFAULT now() NOT NULL,
    outcome text,
    CONSTRAINT workspace_agent_calls_outcome_check CHECK ((outcome = ANY (ARRAY['sent'::text, 'unknown'::text, 'none'::text])))
);


--
-- Name: TABLE workspace_agent_calls; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.workspace_agent_calls IS 'Delovni prostor (086, I78): klici rutine Claude Code za dnevno mejo sej.';


--
-- Name: workspace_agent_calls_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.workspace_agent_calls_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: workspace_agent_calls_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.workspace_agent_calls_id_seq OWNED BY public.workspace_agent_calls.id;


--
-- Name: workspace_agent_queue; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.workspace_agent_queue (
    task_id integer NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    next_attempt_at timestamp with time zone DEFAULT now() NOT NULL,
    attempts smallint DEFAULT 0 NOT NULL,
    sent_at timestamp with time zone,
    outcome text,
    CONSTRAINT workspace_agent_queue_izid_chk CHECK (((sent_at IS NULL) = (outcome IS NULL))),
    CONSTRAINT workspace_agent_queue_outcome_check CHECK ((outcome = ANY (ARRAY['sent'::text, 'skipped'::text, 'failed'::text, 'unknown'::text])))
);


--
-- Name: TABLE workspace_agent_queue; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.workspace_agent_queue IS 'Delovni prostor (086, I78): naloge, dodeljene Martinu, ki cakajo na zagon rutine Claude Code (workspace_agent.js).';


--
-- Name: workspace_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.workspace_events (
    id integer NOT NULL,
    title text NOT NULL,
    body text DEFAULT ''::text NOT NULL,
    starts_on date NOT NULL,
    ends_on date,
    start_time time without time zone,
    created_by integer,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone,
    CONSTRAINT workspace_events_body_check CHECK ((char_length(body) <= 5000)),
    CONSTRAINT workspace_events_konec_chk CHECK (((ends_on IS NULL) OR (ends_on > starts_on))),
    CONSTRAINT workspace_events_title_check CHECK (((char_length(title) >= 1) AND (char_length(title) <= 200)))
);


--
-- Name: TABLE workspace_events; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.workspace_events IS 'Delovni prostor (085, I77): skupni koledar ekipe; mehko brisanje; created_by brez tujega kljuca. ends_on NULL = en dan, start_time NULL = cel dan (lokalni cas).';


--
-- Name: workspace_events_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.workspace_events_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: workspace_events_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.workspace_events_id_seq OWNED BY public.workspace_events.id;


--
-- Name: workspace_notifications; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.workspace_notifications (
    id integer NOT NULL,
    user_id integer NOT NULL,
    kind text NOT NULL,
    task_id integer NOT NULL,
    post_id integer,
    actor_user_id integer,
    due_date date,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    read_at timestamp with time zone,
    CONSTRAINT workspace_notifications_due_chk CHECK (((kind = 'due'::text) = (due_date IS NOT NULL))),
    CONSTRAINT workspace_notifications_kind_check CHECK ((kind = ANY (ARRAY['assigned'::text, 'comment'::text, 'submission'::text, 'note'::text, 'review'::text, 'done'::text, 'due'::text])))
);


--
-- Name: TABLE workspace_notifications; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.workspace_notifications IS 'Delovni prostor (082, I76): zvoncek ekipe; brez besedila in brez tujega kljuca na users. Starejse od 90 dni pobrise delavec.';


--
-- Name: workspace_notifications_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.workspace_notifications_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: workspace_notifications_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.workspace_notifications_id_seq OWNED BY public.workspace_notifications.id;


--
-- Name: workspace_posts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.workspace_posts (
    id integer NOT NULL,
    task_id integer NOT NULL,
    user_id integer,
    kind text NOT NULL,
    body text DEFAULT ''::text NOT NULL,
    links jsonb DEFAULT '[]'::jsonb NOT NULL,
    images jsonb DEFAULT '[]'::jsonb NOT NULL,
    meta jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone,
    CONSTRAINT workspace_posts_body_check CHECK ((char_length(body) <= 5000)),
    CONSTRAINT workspace_posts_kind_check CHECK ((kind = ANY (ARRAY['comment'::text, 'submission'::text, 'note'::text, 'status'::text])))
);


--
-- Name: TABLE workspace_posts; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.workspace_posts IS 'Delovni prostor (080, I75): komentar, oddaja dela, opomba vodje, sistemska objava statusa; user_id brez tujega kljuca.';


--
-- Name: workspace_posts_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.workspace_posts_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: workspace_posts_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.workspace_posts_id_seq OWNED BY public.workspace_posts.id;


--
-- Name: workspace_push_subscriptions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.workspace_push_subscriptions (
    id integer NOT NULL,
    user_id integer NOT NULL,
    endpoint text NOT NULL,
    p256dh text NOT NULL,
    auth text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT workspace_push_subscriptions_auth_check CHECK ((char_length(auth) = 22)),
    CONSTRAINT workspace_push_subscriptions_endpoint_check CHECK (((char_length(endpoint) >= 10) AND (char_length(endpoint) <= 1000))),
    CONSTRAINT workspace_push_subscriptions_p256dh_check CHECK ((char_length(p256dh) = 87))
);


--
-- Name: TABLE workspace_push_subscriptions; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.workspace_push_subscriptions IS 'Delovni prostor (082, I76): naprave za Web Push. endpoint je skrivnost (ne v dnevnik, ne v odgovor).';


--
-- Name: workspace_push_subscriptions_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.workspace_push_subscriptions_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: workspace_push_subscriptions_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.workspace_push_subscriptions_id_seq OWNED BY public.workspace_push_subscriptions.id;


--
-- Name: workspace_sections; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.workspace_sections (
    id integer NOT NULL,
    name text NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    principles text DEFAULT ''::text NOT NULL,
    sort_order integer DEFAULT 0 NOT NULL,
    archived_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT workspace_sections_description_check CHECK ((char_length(description) <= 2000)),
    CONSTRAINT workspace_sections_name_check CHECK (((char_length(name) >= 1) AND (char_length(name) <= 80))),
    CONSTRAINT workspace_sections_principles_check CHECK ((char_length(principles) <= 4000))
);


--
-- Name: TABLE workspace_sections; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.workspace_sections IS 'Delovni prostor ekipe (080, I75): razdelki; arhiviranje namesto brisanja.';


--
-- Name: workspace_sections_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.workspace_sections_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: workspace_sections_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.workspace_sections_id_seq OWNED BY public.workspace_sections.id;


--
-- Name: workspace_task_assignees; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.workspace_task_assignees (
    task_id integer NOT NULL,
    user_id integer NOT NULL,
    added_by integer,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: TABLE workspace_task_assignees; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.workspace_task_assignees IS 'Delovni prostor (083, I75): nosilci naloge (0-10); user_id/added_by brez tujega kljuca na users. workspace_tasks.assignee_user_id = prvi nosilec (created_at, user_id) ali NULL.';


--
-- Name: workspace_tasks; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.workspace_tasks (
    id integer NOT NULL,
    section_id integer NOT NULL,
    title text NOT NULL,
    body text DEFAULT ''::text NOT NULL,
    status text DEFAULT 'todo'::text NOT NULL,
    assignee_user_id integer,
    due_date date,
    created_by integer,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    done_at timestamp with time zone,
    deleted_at timestamp with time zone,
    parent_task_id integer,
    priority smallint DEFAULT 1 NOT NULL,
    CONSTRAINT workspace_tasks_body_check CHECK ((char_length(body) <= 5000)),
    CONSTRAINT workspace_tasks_priority_check CHECK (((priority >= 0) AND (priority <= 3))),
    CONSTRAINT workspace_tasks_status_check CHECK ((status = ANY (ARRAY['todo'::text, 'doing'::text, 'review'::text, 'done'::text]))),
    CONSTRAINT workspace_tasks_title_check CHECK (((char_length(title) >= 1) AND (char_length(title) <= 200)))
);


--
-- Name: TABLE workspace_tasks; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE public.workspace_tasks IS 'Delovni prostor (080, I75): naloge; mehko brisanje (deleted_at); assignee_user_id/created_by brez tujega kljuca.';


--
-- Name: COLUMN workspace_tasks.parent_task_id; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.workspace_tasks.parent_task_id IS 'Delovni prostor v2 (081, I75): NULL = glavna naloga; sicer podnaloga te glavne (ena raven, isti razdelek; preverja koda). Nastavi se samo ob ustvarjanju.';


--
-- Name: COLUMN workspace_tasks.priority; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN public.workspace_tasks.priority IS 'Delovni prostor v2 (081, I75): 0 low, 1 normal (privzeto), 2 high, 3 urgent; API vrne niz.';


--
-- Name: workspace_tasks_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.workspace_tasks_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: workspace_tasks_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.workspace_tasks_id_seq OWNED BY public.workspace_tasks.id;


--
-- Name: admin_dejanja id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_dejanja ALTER COLUMN id SET DEFAULT nextval('public.admin_dejanja_id_seq'::regclass);


--
-- Name: agent_zetoni id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_zetoni ALTER COLUMN id SET DEFAULT nextval('public.agent_zetoni_id_seq'::regclass);


--
-- Name: bottle_packages id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.bottle_packages ALTER COLUMN id SET DEFAULT nextval('public.bottle_packages_id_seq'::regclass);


--
-- Name: club_event_notifications id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.club_event_notifications ALTER COLUMN id SET DEFAULT nextval('public.club_event_notifications_id_seq'::regclass);


--
-- Name: club_invites id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.club_invites ALTER COLUMN id SET DEFAULT nextval('public.club_invites_id_seq'::regclass);


--
-- Name: club_members id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.club_members ALTER COLUMN id SET DEFAULT nextval('public.club_members_id_seq'::regclass);


--
-- Name: club_tables id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.club_tables ALTER COLUMN id SET DEFAULT nextval('public.club_tables_id_seq'::regclass);


--
-- Name: clubs id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.clubs ALTER COLUMN id SET DEFAULT nextval('public.clubs_id_seq'::regclass);


--
-- Name: creator_applications id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.creator_applications ALTER COLUMN id SET DEFAULT nextval('public.creator_applications_id_seq'::regclass);


--
-- Name: device_tokens id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_tokens ALTER COLUMN id SET DEFAULT nextval('public.device_tokens_id_seq'::regclass);


--
-- Name: events id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.events ALTER COLUMN id SET DEFAULT nextval('public.events_id_seq'::regclass);


--
-- Name: friend_requests id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.friend_requests ALTER COLUMN id SET DEFAULT nextval('public.friend_requests_id_seq'::regclass);


--
-- Name: guest_list_members id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.guest_list_members ALTER COLUMN id SET DEFAULT nextval('public.guest_list_members_id_seq'::regclass);


--
-- Name: guest_lists id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.guest_lists ALTER COLUMN id SET DEFAULT nextval('public.guest_lists_id_seq'::regclass);


--
-- Name: orders id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.orders ALTER COLUMN id SET DEFAULT nextval('public.orders_id_seq'::regclass);


--
-- Name: predlogi_dejanj id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.predlogi_dejanj ALTER COLUMN id SET DEFAULT nextval('public.predlogi_dejanj_id_seq'::regclass);


--
-- Name: promo_codes id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.promo_codes ALTER COLUMN id SET DEFAULT nextval('public.promo_codes_id_seq'::regclass);


--
-- Name: racuni id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.racuni ALTER COLUMN id SET DEFAULT nextval('public.racuni_id_seq'::regclass);


--
-- Name: reports id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.reports ALTER COLUMN id SET DEFAULT nextval('public.reports_id_seq'::regclass);


--
-- Name: table_holds id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.table_holds ALTER COLUMN id SET DEFAULT nextval('public.table_holds_id_seq'::regclass);


--
-- Name: table_service id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.table_service ALTER COLUMN id SET DEFAULT nextval('public.table_service_id_seq'::regclass);


--
-- Name: ticket_transfers id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ticket_transfers ALTER COLUMN id SET DEFAULT nextval('public.ticket_transfers_id_seq'::regclass);


--
-- Name: tickets id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tickets ALTER COLUMN id SET DEFAULT nextval('public.tickets_id_seq'::regclass);


--
-- Name: users id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.users ALTER COLUMN id SET DEFAULT nextval('public.users_id_seq'::regclass);


--
-- Name: vracila id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vracila ALTER COLUMN id SET DEFAULT nextval('public.vracila_id_seq'::regclass);


--
-- Name: workspace_agent_calls id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_agent_calls ALTER COLUMN id SET DEFAULT nextval('public.workspace_agent_calls_id_seq'::regclass);


--
-- Name: workspace_events id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_events ALTER COLUMN id SET DEFAULT nextval('public.workspace_events_id_seq'::regclass);


--
-- Name: workspace_notifications id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_notifications ALTER COLUMN id SET DEFAULT nextval('public.workspace_notifications_id_seq'::regclass);


--
-- Name: workspace_posts id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_posts ALTER COLUMN id SET DEFAULT nextval('public.workspace_posts_id_seq'::regclass);


--
-- Name: workspace_push_subscriptions id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_push_subscriptions ALTER COLUMN id SET DEFAULT nextval('public.workspace_push_subscriptions_id_seq'::regclass);


--
-- Name: workspace_sections id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_sections ALTER COLUMN id SET DEFAULT nextval('public.workspace_sections_id_seq'::regclass);


--
-- Name: workspace_tasks id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_tasks ALTER COLUMN id SET DEFAULT nextval('public.workspace_tasks_id_seq'::regclass);


--
-- Name: admin_dejanja admin_dejanja_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.admin_dejanja
    ADD CONSTRAINT admin_dejanja_pkey PRIMARY KEY (id);


--
-- Name: agent_zetoni agent_zetoni_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_zetoni
    ADD CONSTRAINT agent_zetoni_pkey PRIMARY KEY (id);


--
-- Name: agent_zetoni agent_zetoni_zeton_sha256_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.agent_zetoni
    ADD CONSTRAINT agent_zetoni_zeton_sha256_key UNIQUE (zeton_sha256);


--
-- Name: bottle_packages bottle_packages_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.bottle_packages
    ADD CONSTRAINT bottle_packages_pkey PRIMARY KEY (id);


--
-- Name: club_event_notifications club_event_notifications_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.club_event_notifications
    ADD CONSTRAINT club_event_notifications_pkey PRIMARY KEY (id);


--
-- Name: club_event_notifications club_event_notifications_uniq; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.club_event_notifications
    ADD CONSTRAINT club_event_notifications_uniq UNIQUE (user_id, event_id);


--
-- Name: club_follows club_follows_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.club_follows
    ADD CONSTRAINT club_follows_pkey PRIMARY KEY (club_id, user_id);


--
-- Name: club_invites club_invites_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.club_invites
    ADD CONSTRAINT club_invites_pkey PRIMARY KEY (id);


--
-- Name: club_members club_members_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.club_members
    ADD CONSTRAINT club_members_pkey PRIMARY KEY (id);


--
-- Name: club_tables club_tables_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.club_tables
    ADD CONSTRAINT club_tables_pkey PRIMARY KEY (id);


--
-- Name: clubs clubs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.clubs
    ADD CONSTRAINT clubs_pkey PRIMARY KEY (id);


--
-- Name: creator_applications creator_applications_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.creator_applications
    ADD CONSTRAINT creator_applications_pkey PRIMARY KEY (id);


--
-- Name: device_tokens device_tokens_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_tokens
    ADD CONSTRAINT device_tokens_pkey PRIMARY KEY (id);


--
-- Name: device_tokens device_tokens_token_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_tokens
    ADD CONSTRAINT device_tokens_token_key UNIQUE (token);


--
-- Name: event_favorites event_favorites_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.event_favorites
    ADD CONSTRAINT event_favorites_pkey PRIMARY KEY (user_id, event_id);


--
-- Name: event_interest event_interest_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.event_interest
    ADD CONSTRAINT event_interest_pkey PRIMARY KEY (user_id, event_id);


--
-- Name: event_tables event_tables_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.event_tables
    ADD CONSTRAINT event_tables_pkey PRIMARY KEY (event_id, table_id);


--
-- Name: events events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.events
    ADD CONSTRAINT events_pkey PRIMARY KEY (id);


--
-- Name: friend_requests friend_requests_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.friend_requests
    ADD CONSTRAINT friend_requests_pkey PRIMARY KEY (id);


--
-- Name: friendships friendships_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.friendships
    ADD CONSTRAINT friendships_pkey PRIMARY KEY (user_a, user_b);


--
-- Name: gost_zetoni gost_zetoni_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.gost_zetoni
    ADD CONSTRAINT gost_zetoni_pkey PRIMARY KEY (token_hash);


--
-- Name: gost_zetoni_vstopnic gost_zetoni_vstopnic_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.gost_zetoni_vstopnic
    ADD CONSTRAINT gost_zetoni_vstopnic_pkey PRIMARY KEY (token_hash);


--
-- Name: guest_list_members guest_list_members_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.guest_list_members
    ADD CONSTRAINT guest_list_members_pkey PRIMARY KEY (id);


--
-- Name: guest_lists guest_lists_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.guest_lists
    ADD CONSTRAINT guest_lists_pkey PRIMARY KEY (id);


--
-- Name: help_feedback help_feedback_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.help_feedback
    ADD CONSTRAINT help_feedback_pkey PRIMARY KEY (user_id, article);


--
-- Name: odpovedi_dogodkov odpovedi_dogodkov_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.odpovedi_dogodkov
    ADD CONSTRAINT odpovedi_dogodkov_pkey PRIMARY KEY (event_id);


--
-- Name: omejitve omejitve_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.omejitve
    ADD CONSTRAINT omejitve_pkey PRIMARY KEY (kljuc);


--
-- Name: orders orders_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.orders
    ADD CONSTRAINT orders_pkey PRIMARY KEY (id);


--
-- Name: predlogi_dejanj predlogi_dejanj_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.predlogi_dejanj
    ADD CONSTRAINT predlogi_dejanj_pkey PRIMARY KEY (id);


--
-- Name: promo_code_events promo_code_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.promo_code_events
    ADD CONSTRAINT promo_code_events_pkey PRIMARY KEY (promo_code_id, event_id);


--
-- Name: promo_codes promo_codes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.promo_codes
    ADD CONSTRAINT promo_codes_pkey PRIMARY KEY (id);


--
-- Name: racuni_najem racuni_najem_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.racuni_najem
    ADD CONSTRAINT racuni_najem_pkey PRIMARY KEY (ime);


--
-- Name: racuni_pdf racuni_pdf_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.racuni_pdf
    ADD CONSTRAINT racuni_pdf_pkey PRIMARY KEY (racun_id);


--
-- Name: racuni racuni_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.racuni
    ADD CONSTRAINT racuni_pkey PRIMARY KEY (id);


--
-- Name: racuni racuni_vir_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.racuni
    ADD CONSTRAINT racuni_vir_key UNIQUE (vir);


--
-- Name: racuni_zaporedje racuni_zaporedje_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.racuni_zaporedje
    ADD CONSTRAINT racuni_zaporedje_pkey PRIMARY KEY (prostor, naprava, leto);


--
-- Name: reports reports_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.reports
    ADD CONSTRAINT reports_pkey PRIMARY KEY (id);


--
-- Name: schema_migrations schema_migrations_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.schema_migrations
    ADD CONSTRAINT schema_migrations_pkey PRIMARY KEY (datoteka);


--
-- Name: sken_opozorila_poslana sken_opozorila_poslana_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.sken_opozorila_poslana
    ADD CONSTRAINT sken_opozorila_poslana_pkey PRIMARY KEY (event_id);


--
-- Name: sken_prenosi sken_prenosi_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.sken_prenosi
    ADD CONSTRAINT sken_prenosi_pkey PRIMARY KEY (event_id);


--
-- Name: spori spori_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.spori
    ADD CONSTRAINT spori_pkey PRIMARY KEY (id);


--
-- Name: stripe_events stripe_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.stripe_events
    ADD CONSTRAINT stripe_events_pkey PRIMARY KEY (id);


--
-- Name: stripe_uskladitve stripe_uskladitve_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.stripe_uskladitve
    ADD CONSTRAINT stripe_uskladitve_pkey PRIMARY KEY (dan);


--
-- Name: table_holds table_holds_event_table_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.table_holds
    ADD CONSTRAINT table_holds_event_table_key UNIQUE (event_id, table_id);


--
-- Name: table_holds table_holds_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.table_holds
    ADD CONSTRAINT table_holds_pkey PRIMARY KEY (id);


--
-- Name: table_service table_service_order_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.table_service
    ADD CONSTRAINT table_service_order_id_key UNIQUE (order_id);


--
-- Name: table_service table_service_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.table_service
    ADD CONSTRAINT table_service_pkey PRIMARY KEY (id);


--
-- Name: ticket_transfers ticket_transfers_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ticket_transfers
    ADD CONSTRAINT ticket_transfers_pkey PRIMARY KEY (id);


--
-- Name: tickets tickets_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tickets
    ADD CONSTRAINT tickets_pkey PRIMARY KEY (id);


--
-- Name: user_blocks user_blocks_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_blocks
    ADD CONSTRAINT user_blocks_pkey PRIMARY KEY (blocker_id, blocked_id);


--
-- Name: users users_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_pkey PRIMARY KEY (id);


--
-- Name: vracila_iz_stripa vracila_iz_stripa_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vracila_iz_stripa
    ADD CONSTRAINT vracila_iz_stripa_pkey PRIMARY KEY (vracilo_id);


--
-- Name: vracila vracila_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vracila
    ADD CONSTRAINT vracila_pkey PRIMARY KEY (id);


--
-- Name: workspace_access workspace_access_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_access
    ADD CONSTRAINT workspace_access_pkey PRIMARY KEY (section_id, user_id);


--
-- Name: workspace_agent_calls workspace_agent_calls_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_agent_calls
    ADD CONSTRAINT workspace_agent_calls_pkey PRIMARY KEY (id);


--
-- Name: workspace_agent_queue workspace_agent_queue_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_agent_queue
    ADD CONSTRAINT workspace_agent_queue_pkey PRIMARY KEY (task_id);


--
-- Name: workspace_events workspace_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_events
    ADD CONSTRAINT workspace_events_pkey PRIMARY KEY (id);


--
-- Name: workspace_notifications workspace_notifications_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_notifications
    ADD CONSTRAINT workspace_notifications_pkey PRIMARY KEY (id);


--
-- Name: workspace_posts workspace_posts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_posts
    ADD CONSTRAINT workspace_posts_pkey PRIMARY KEY (id);


--
-- Name: workspace_push_subscriptions workspace_push_subscriptions_endpoint_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_push_subscriptions
    ADD CONSTRAINT workspace_push_subscriptions_endpoint_key UNIQUE (endpoint);


--
-- Name: workspace_push_subscriptions workspace_push_subscriptions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_push_subscriptions
    ADD CONSTRAINT workspace_push_subscriptions_pkey PRIMARY KEY (id);


--
-- Name: workspace_sections workspace_sections_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_sections
    ADD CONSTRAINT workspace_sections_pkey PRIMARY KEY (id);


--
-- Name: workspace_task_assignees workspace_task_assignees_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_task_assignees
    ADD CONSTRAINT workspace_task_assignees_pkey PRIMARY KEY (task_id, user_id);


--
-- Name: workspace_tasks workspace_tasks_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_tasks
    ADD CONSTRAINT workspace_tasks_pkey PRIMARY KEY (id);


--
-- Name: admin_dejanja_cas_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX admin_dejanja_cas_idx ON public.admin_dejanja USING btree (cas DESC);


--
-- Name: admin_dejanja_cilj_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX admin_dejanja_cilj_idx ON public.admin_dejanja USING btree (cilj_tip, cilj_id, cas DESC);


--
-- Name: bottle_packages_club_all_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX bottle_packages_club_all_idx ON public.bottle_packages USING btree (club_id);


--
-- Name: bottle_packages_club_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX bottle_packages_club_idx ON public.bottle_packages USING btree (club_id) WHERE (archived_at IS NULL);


--
-- Name: ca_email_open_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX ca_email_open_key ON public.creator_applications USING btree (lower(email)) WHERE (status = 'new'::text);


--
-- Name: ca_status_created_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ca_status_created_idx ON public.creator_applications USING btree (status, created_at);


--
-- Name: club_event_notifications_event_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX club_event_notifications_event_idx ON public.club_event_notifications USING btree (event_id);


--
-- Name: club_event_notifications_unseen_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX club_event_notifications_unseen_idx ON public.club_event_notifications USING btree (user_id) WHERE (seen_at IS NULL);


--
-- Name: club_follows_user_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX club_follows_user_idx ON public.club_follows USING btree (user_id, created_at DESC);


--
-- Name: club_invites_club_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX club_invites_club_idx ON public.club_invites USING btree (club_id);


--
-- Name: club_invites_invited_by_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX club_invites_invited_by_idx ON public.club_invites USING btree (invited_by_user_id) WHERE (invited_by_user_id IS NOT NULL);


--
-- Name: club_invites_pending_uniq; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX club_invites_pending_uniq ON public.club_invites USING btree (club_id, user_id) WHERE (status = 'pending'::text);


--
-- Name: club_invites_user_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX club_invites_user_idx ON public.club_invites USING btree (user_id);


--
-- Name: club_invites_user_pending_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX club_invites_user_pending_idx ON public.club_invites USING btree (user_id) WHERE (status = 'pending'::text);


--
-- Name: club_members_club_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX club_members_club_idx ON public.club_members USING btree (club_id, role);


--
-- Name: club_members_club_user_uniq; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX club_members_club_user_uniq ON public.club_members USING btree (club_id, user_id);


--
-- Name: club_members_invited_by_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX club_members_invited_by_idx ON public.club_members USING btree (invited_by_user_id) WHERE (invited_by_user_id IS NOT NULL);


--
-- Name: club_members_user_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX club_members_user_idx ON public.club_members USING btree (user_id, created_at);


--
-- Name: club_tables_club_all_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX club_tables_club_all_idx ON public.club_tables USING btree (club_id);


--
-- Name: club_tables_club_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX club_tables_club_idx ON public.club_tables USING btree (club_id) WHERE (archived_at IS NULL);


--
-- Name: club_tables_event_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX club_tables_event_idx ON public.club_tables USING btree (event_id) WHERE (event_id IS NOT NULL);


--
-- Name: club_tables_event_label_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX club_tables_event_label_key ON public.club_tables USING btree (event_id, lower(label)) WHERE ((event_id IS NOT NULL) AND (archived_at IS NULL));


--
-- Name: club_tables_label_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX club_tables_label_key ON public.club_tables USING btree (club_id, lower(label)) WHERE ((event_id IS NULL) AND (archived_at IS NULL));


--
-- Name: clubs_created_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX clubs_created_idx ON public.clubs USING btree (created_at DESC);


--
-- Name: clubs_hidden_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX clubs_hidden_idx ON public.clubs USING btree (hidden) WHERE hidden;


--
-- Name: clubs_owner_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX clubs_owner_idx ON public.clubs USING btree (owner_user_id);


--
-- Name: clubs_stripe_account_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX clubs_stripe_account_key ON public.clubs USING btree (stripe_account_id) WHERE (stripe_account_id IS NOT NULL);


--
-- Name: creator_applications_club_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX creator_applications_club_idx ON public.creator_applications USING btree (club_id) WHERE (club_id IS NOT NULL);


--
-- Name: creator_applications_decided_by_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX creator_applications_decided_by_idx ON public.creator_applications USING btree (decided_by) WHERE (decided_by IS NOT NULL);


--
-- Name: creator_applications_user_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX creator_applications_user_idx ON public.creator_applications USING btree (user_id) WHERE (user_id IS NOT NULL);


--
-- Name: device_tokens_user_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX device_tokens_user_idx ON public.device_tokens USING btree (user_id);


--
-- Name: event_favorites_event_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX event_favorites_event_idx ON public.event_favorites USING btree (event_id);


--
-- Name: event_interest_event_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX event_interest_event_idx ON public.event_interest USING btree (event_id);


--
-- Name: event_tables_table_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX event_tables_table_idx ON public.event_tables USING btree (table_id);


--
-- Name: events_club_start_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX events_club_start_idx ON public.events USING btree (club_id, start_at);


--
-- Name: events_publish_at_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX events_publish_at_idx ON public.events USING btree (publish_at) WHERE ((status = 'draft'::text) AND (publish_at IS NOT NULL));


--
-- Name: events_start_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX events_start_idx ON public.events USING btree (start_at);


--
-- Name: events_venue_club_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX events_venue_club_idx ON public.events USING btree (venue_club_id, start_at) WHERE (venue_club_id IS NOT NULL);


--
-- Name: events_vip_layout_from_club_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX events_vip_layout_from_club_idx ON public.events USING btree (vip_layout_from_club_id) WHERE (vip_layout_from_club_id IS NOT NULL);


--
-- Name: friend_requests_from_user_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX friend_requests_from_user_idx ON public.friend_requests USING btree (from_user_id);


--
-- Name: friend_requests_pending_uniq; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX friend_requests_pending_uniq ON public.friend_requests USING btree (LEAST(from_user_id, to_user_id), GREATEST(from_user_id, to_user_id)) WHERE (status = 'pending'::text);


--
-- Name: friend_requests_to_pending_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX friend_requests_to_pending_idx ON public.friend_requests USING btree (to_user_id) WHERE (status = 'pending'::text);


--
-- Name: friend_requests_to_user_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX friend_requests_to_user_idx ON public.friend_requests USING btree (to_user_id);


--
-- Name: friendships_user_b_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX friendships_user_b_idx ON public.friendships USING btree (user_b);


--
-- Name: gost_zetoni_order_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX gost_zetoni_order_idx ON public.gost_zetoni USING btree (order_id, created_at DESC);


--
-- Name: gost_zetoni_vstopnic_ticket_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX gost_zetoni_vstopnic_ticket_idx ON public.gost_zetoni_vstopnic USING btree (ticket_id, created_at DESC);


--
-- Name: guest_list_members_aktiven_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX guest_list_members_aktiven_key ON public.guest_list_members USING btree (guest_list_id, user_id) WHERE (removed_at IS NULL);


--
-- Name: guest_list_members_guest_list_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX guest_list_members_guest_list_idx ON public.guest_list_members USING btree (guest_list_id);


--
-- Name: guest_list_members_neprebrana_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX guest_list_members_neprebrana_idx ON public.guest_list_members USING btree (user_id) WHERE ((seen_at IS NULL) AND (removed_at IS NULL));


--
-- Name: guest_list_members_uporabnik_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX guest_list_members_uporabnik_idx ON public.guest_list_members USING btree (user_id) WHERE (removed_at IS NULL);


--
-- Name: guest_list_members_user_all_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX guest_list_members_user_all_idx ON public.guest_list_members USING btree (user_id) WHERE (user_id IS NOT NULL);


--
-- Name: guest_list_members_vstopnica_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX guest_list_members_vstopnica_key ON public.guest_list_members USING btree (ticket_id);


--
-- Name: guest_lists_aktivna_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX guest_lists_aktivna_key ON public.guest_lists USING btree (event_id, host_user_id) WHERE (revoked_at IS NULL);


--
-- Name: guest_lists_created_by_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX guest_lists_created_by_idx ON public.guest_lists USING btree (created_by) WHERE (created_by IS NOT NULL);


--
-- Name: guest_lists_dogodek_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX guest_lists_dogodek_idx ON public.guest_lists USING btree (event_id);


--
-- Name: guest_lists_gostitelj_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX guest_lists_gostitelj_idx ON public.guest_lists USING btree (host_user_id) WHERE (revoked_at IS NULL);


--
-- Name: guest_lists_host_user_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX guest_lists_host_user_idx ON public.guest_lists USING btree (host_user_id) WHERE (host_user_id IS NOT NULL);


--
-- Name: help_feedback_article_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX help_feedback_article_idx ON public.help_feedback USING btree (article);


--
-- Name: omejitve_okno_do_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX omejitve_okno_do_idx ON public.omejitve USING btree (okno_do);


--
-- Name: orders_checkout_session_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX orders_checkout_session_key ON public.orders USING btree (stripe_checkout_session_id) WHERE (stripe_checkout_session_id IS NOT NULL);


--
-- Name: orders_club_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX orders_club_idx ON public.orders USING btree (club_id, created_at DESC);


--
-- Name: orders_event_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX orders_event_idx ON public.orders USING btree (event_id, status);


--
-- Name: orders_gost_cakajoce_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX orders_gost_cakajoce_key ON public.orders USING btree (guest_email, event_id) WHERE ((guest_email IS NOT NULL) AND (status = 'pending'::text));


--
-- Name: orders_gost_email_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX orders_gost_email_idx ON public.orders USING btree (guest_email) WHERE (guest_email IS NOT NULL);


--
-- Name: orders_gost_idempotency_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX orders_gost_idempotency_key ON public.orders USING btree (guest_email, idempotency_key) WHERE ((guest_email IS NOT NULL) AND (idempotency_key IS NOT NULL));


--
-- Name: orders_gost_poslano_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX orders_gost_poslano_idx ON public.orders USING btree (guest_mail_sent_at) WHERE (guest_mail_sent_at IS NOT NULL);


--
-- Name: orders_gost_posta_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX orders_gost_posta_idx ON public.orders USING btree (id) WHERE ((guest_email IS NOT NULL) AND (guest_mail_sent_at IS NULL) AND (status = 'paid'::text));


--
-- Name: orders_guest_list_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX orders_guest_list_key ON public.orders USING btree (guest_list_id) WHERE (guest_list_id IS NOT NULL);


--
-- Name: orders_idempotency_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX orders_idempotency_key ON public.orders USING btree (user_id, idempotency_key) WHERE (idempotency_key IS NOT NULL);


--
-- Name: orders_miza_dogodek_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX orders_miza_dogodek_key ON public.orders USING btree (event_id, table_id) WHERE ((table_id IS NOT NULL) AND (status = ANY (ARRAY['pending'::text, 'paid'::text, 'partially_refunded'::text])));


--
-- Name: orders_package_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX orders_package_idx ON public.orders USING btree (package_id) WHERE (package_id IS NOT NULL);


--
-- Name: orders_pending_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX orders_pending_idx ON public.orders USING btree (created_at) WHERE (status = 'pending'::text);


--
-- Name: orders_pi_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX orders_pi_key ON public.orders USING btree (stripe_payment_intent_id) WHERE (stripe_payment_intent_id IS NOT NULL);


--
-- Name: orders_promo_code_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX orders_promo_code_idx ON public.orders USING btree (promo_code_id, event_id) WHERE (promo_code_id IS NOT NULL);


--
-- Name: orders_public_ref_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX orders_public_ref_key ON public.orders USING btree (public_ref);


--
-- Name: orders_receipt_mail_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX orders_receipt_mail_idx ON public.orders USING btree (id) WHERE ((receipt_mail_attempts IS NOT NULL) AND (receipt_mail_sent_at IS NULL));


--
-- Name: orders_table_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX orders_table_idx ON public.orders USING btree (table_id) WHERE (table_id IS NOT NULL);


--
-- Name: orders_user_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX orders_user_idx ON public.orders USING btree (user_id, created_at DESC);


--
-- Name: predlogi_dejanj_nujno_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX predlogi_dejanj_nujno_idx ON public.predlogi_dejanj USING btree (nujno_at DESC) WHERE (nujno_at IS NOT NULL);


--
-- Name: predlogi_dejanj_stanje_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX predlogi_dejanj_stanje_idx ON public.predlogi_dejanj USING btree (stanje, ustvarjen_at DESC);


--
-- Name: predlogi_dejanj_zeton_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX predlogi_dejanj_zeton_idx ON public.predlogi_dejanj USING btree (agent_zeton_id, ustvarjen_at DESC);


--
-- Name: promo_code_events_event_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX promo_code_events_event_idx ON public.promo_code_events USING btree (event_id);


--
-- Name: promo_codes_club_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX promo_codes_club_idx ON public.promo_codes USING btree (club_id) WHERE (club_id IS NOT NULL);


--
-- Name: promo_codes_code_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX promo_codes_code_key ON public.promo_codes USING btree (code);


--
-- Name: racuni_delo_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX racuni_delo_idx ON public.racuni USING btree (naslednji_poskus_at, id) WHERE (stanje = ANY (ARRAY['caka'::text, 'izdan'::text]));


--
-- Name: racuni_mail_caka_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX racuni_mail_caka_idx ON public.racuni USING btree (id) WHERE (pdf_prejet AND (mail_poslano_at IS NULL) AND (NOT mail_izid_neznan));


--
-- Name: racuni_narocilo_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX racuni_narocilo_idx ON public.racuni USING btree (order_id);


--
-- Name: racuni_narocilo_racun_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX racuni_narocilo_racun_key ON public.racuni USING btree (order_id) WHERE (vrsta = 'racun'::text);


--
-- Name: racuni_pdf_caka_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX racuni_pdf_caka_idx ON public.racuni USING btree (id) WHERE ((stanje = 'potrjen'::text) AND (NOT pdf_prejet) AND (ponudnik IS NOT NULL));


--
-- Name: racuni_ref_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX racuni_ref_idx ON public.racuni USING btree (ref_racun_id) WHERE (ref_racun_id IS NOT NULL);


--
-- Name: racuni_stevilka_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX racuni_stevilka_key ON public.racuni USING btree (prostor, naprava, leto, stevilka) WHERE (stevilka IS NOT NULL);


--
-- Name: reports_reporter_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX reports_reporter_idx ON public.reports USING btree (reporter_id, created_at DESC) WHERE (reporter_id IS NOT NULL);


--
-- Name: reports_resolved_by_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX reports_resolved_by_idx ON public.reports USING btree (resolved_by) WHERE (resolved_by IS NOT NULL);


--
-- Name: reports_status_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX reports_status_idx ON public.reports USING btree (status, created_at DESC);


--
-- Name: spori_mail_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX spori_mail_idx ON public.spori USING btree (ustvarjen_at) WHERE ((mail_odprt_poslano_at IS NULL) OR ((zaprt_at IS NOT NULL) AND (mail_zaprt_poslano_at IS NULL)));


--
-- Name: spori_narocilo_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX spori_narocilo_idx ON public.spori USING btree (order_id);


--
-- Name: spori_payment_intent_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX spori_payment_intent_idx ON public.spori USING btree (payment_intent_id);


--
-- Name: spori_povrnitev_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX spori_povrnitev_idx ON public.spori USING btree (povrnitev_naslednji_at) WHERE (povrnitev_stanje = 'caka'::text);


--
-- Name: table_holds_app_uporabnik_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX table_holds_app_uporabnik_key ON public.table_holds USING btree (event_id, user_id) WHERE (source = 'app'::text);


--
-- Name: table_holds_created_by_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX table_holds_created_by_idx ON public.table_holds USING btree (created_by_user_id) WHERE (created_by_user_id IS NOT NULL);


--
-- Name: table_holds_package_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX table_holds_package_idx ON public.table_holds USING btree (package_id) WHERE (package_id IS NOT NULL);


--
-- Name: table_holds_table_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX table_holds_table_idx ON public.table_holds USING btree (table_id);


--
-- Name: table_holds_user_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX table_holds_user_idx ON public.table_holds USING btree (user_id) WHERE (user_id IS NOT NULL);


--
-- Name: table_service_club_event_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX table_service_club_event_idx ON public.table_service USING btree (club_id, event_id, delivered_at);


--
-- Name: table_service_delivered_by_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX table_service_delivered_by_idx ON public.table_service USING btree (delivered_by_user_id) WHERE (delivered_by_user_id IS NOT NULL);


--
-- Name: table_service_event_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX table_service_event_idx ON public.table_service USING btree (event_id);


--
-- Name: ticket_transfers_from_user_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ticket_transfers_from_user_idx ON public.ticket_transfers USING btree (from_user_id) WHERE (from_user_id IS NOT NULL);


--
-- Name: ticket_transfers_gost_cas_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ticket_transfers_gost_cas_idx ON public.ticket_transfers USING btree (created_at) WHERE to_guest;


--
-- Name: ticket_transfers_gost_naslov_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ticket_transfers_gost_naslov_idx ON public.ticket_transfers USING btree (to_email_norm, created_at) WHERE allow_guest;


--
-- Name: ticket_transfers_gost_posiljatelj_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ticket_transfers_gost_posiljatelj_idx ON public.ticket_transfers USING btree (from_user_id, created_at) WHERE allow_guest;


--
-- Name: ticket_transfers_ticket_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ticket_transfers_ticket_idx ON public.ticket_transfers USING btree (ticket_id, created_at DESC);


--
-- Name: ticket_transfers_to_unseen_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ticket_transfers_to_unseen_idx ON public.ticket_transfers USING btree (to_user_id) WHERE (seen_at IS NULL);


--
-- Name: ticket_transfers_to_user_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ticket_transfers_to_user_idx ON public.ticket_transfers USING btree (to_user_id) WHERE (to_user_id IS NOT NULL);


--
-- Name: tickets_event_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX tickets_event_idx ON public.tickets USING btree (event_id, status);


--
-- Name: tickets_gost_email_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX tickets_gost_email_idx ON public.tickets USING btree (holder_guest_email) WHERE (holder_guest_email IS NOT NULL);


--
-- Name: tickets_gost_posta_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX tickets_gost_posta_idx ON public.tickets USING btree (id) WHERE (holder_is_guest AND (holder_guest_mail_sent_at IS NULL));


--
-- Name: tickets_holder_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX tickets_holder_idx ON public.tickets USING btree (holder_user_id) WHERE (holder_user_id IS NOT NULL);


--
-- Name: tickets_order_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX tickets_order_idx ON public.tickets USING btree (order_id);


--
-- Name: tickets_serial_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX tickets_serial_key ON public.tickets USING btree (serial);


--
-- Name: tickets_used_by_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX tickets_used_by_idx ON public.tickets USING btree (used_by_user_id) WHERE (used_by_user_id IS NOT NULL);


--
-- Name: user_blocks_blocked_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX user_blocks_blocked_idx ON public.user_blocks USING btree (blocked_id);


--
-- Name: users_email_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX users_email_key ON public.users USING btree (email);


--
-- Name: users_genres_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX users_genres_idx ON public.users USING gin (genres);


--
-- Name: users_phone_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX users_phone_key ON public.users USING btree (phone) WHERE (phone IS NOT NULL);


--
-- Name: users_supabase_uid_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX users_supabase_uid_key ON public.users USING btree (supabase_uid) WHERE (supabase_uid IS NOT NULL);


--
-- Name: users_username_lower_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX users_username_lower_key ON public.users USING btree (lower(username));


--
-- Name: view_counts_event_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX view_counts_event_idx ON public.view_counts USING btree (event_id) WHERE (event_id IS NOT NULL);


--
-- Name: view_counts_uniq; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX view_counts_uniq ON public.view_counts USING btree (club_id, COALESCE(event_id, 0), day);


--
-- Name: vracila_caka_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX vracila_caka_idx ON public.vracila USING btree (naslednji_poskus_at) WHERE (stanje = 'caka'::text);


--
-- Name: vracila_dogodek_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX vracila_dogodek_idx ON public.vracila USING btree (event_id);


--
-- Name: vracila_iz_stripa_charge_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX vracila_iz_stripa_charge_idx ON public.vracila_iz_stripa USING btree (charge_id);


--
-- Name: vracila_iz_stripa_mail_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX vracila_iz_stripa_mail_idx ON public.vracila_iz_stripa USING btree (created_at) WHERE (mail_poslano_at IS NULL);


--
-- Name: vracila_iz_stripa_order_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX vracila_iz_stripa_order_idx ON public.vracila_iz_stripa USING btree (order_id);


--
-- Name: vracila_mail_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX vracila_mail_idx ON public.vracila USING btree (id) WHERE ((NOT brez_stripa) AND (mail_poslano_at IS NULL));


--
-- Name: vracila_mail_ni_izvedeno_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX vracila_mail_ni_izvedeno_idx ON public.vracila USING btree (id) WHERE ((NOT brez_stripa) AND (mail_ni_izvedeno_poslano_at IS NULL) AND (stanje = ANY (ARRAY['ni_uspelo'::text, 'rocno'::text])) AND (stripe_stanje = ANY (ARRAY['failed'::text, 'canceled'::text])));


--
-- Name: vracila_mail_odpoved_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX vracila_mail_odpoved_idx ON public.vracila USING btree (id) WHERE ((razlog = 'event_cancelled'::text) AND (mail_odpoved_poslano_at IS NULL) AND (stanje <> 'preklicano'::text));


--
-- Name: vracila_narocilo_razlog_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX vracila_narocilo_razlog_key ON public.vracila USING btree (order_id, razlog);


--
-- Name: vracila_potrditev_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX vracila_potrditev_idx ON public.vracila USING btree (naslednji_poskus_at) WHERE (stanje = 'potrditev'::text);


--
-- Name: vracila_pozornost_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX vracila_pozornost_idx ON public.vracila USING btree (stanje, id) WHERE (stanje = ANY (ARRAY['v_teku'::text, 'ni_uspelo'::text, 'rocno'::text]));


--
-- Name: workspace_access_added_by_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX workspace_access_added_by_idx ON public.workspace_access USING btree (added_by) WHERE (added_by IS NOT NULL);


--
-- Name: workspace_access_user_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX workspace_access_user_idx ON public.workspace_access USING btree (user_id);


--
-- Name: workspace_agent_calls_cas_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX workspace_agent_calls_cas_idx ON public.workspace_agent_calls USING btree (called_at);


--
-- Name: workspace_agent_queue_caka_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX workspace_agent_queue_caka_idx ON public.workspace_agent_queue USING btree (next_attempt_at) WHERE (sent_at IS NULL);


--
-- Name: workspace_events_created_by_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX workspace_events_created_by_idx ON public.workspace_events USING btree (created_by) WHERE (created_by IS NOT NULL);


--
-- Name: workspace_events_dan_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX workspace_events_dan_idx ON public.workspace_events USING btree (starts_on, id) WHERE (deleted_at IS NULL);


--
-- Name: workspace_notifications_actor_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX workspace_notifications_actor_idx ON public.workspace_notifications USING btree (actor_user_id) WHERE (actor_user_id IS NOT NULL);


--
-- Name: workspace_notifications_due_uq; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX workspace_notifications_due_uq ON public.workspace_notifications USING btree (task_id, user_id, due_date) WHERE (kind = 'due'::text);


--
-- Name: workspace_notifications_post_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX workspace_notifications_post_idx ON public.workspace_notifications USING btree (post_id) WHERE (post_id IS NOT NULL);


--
-- Name: workspace_notifications_task_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX workspace_notifications_task_idx ON public.workspace_notifications USING btree (task_id);


--
-- Name: workspace_notifications_user_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX workspace_notifications_user_idx ON public.workspace_notifications USING btree (user_id, id DESC);


--
-- Name: workspace_posts_meta_from_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX workspace_posts_meta_from_idx ON public.workspace_posts USING btree (((meta ->> 'from_user_id'::text))) WHERE (kind = 'status'::text);


--
-- Name: workspace_posts_meta_to_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX workspace_posts_meta_to_idx ON public.workspace_posts USING btree (((meta ->> 'to_user_id'::text))) WHERE (kind = 'status'::text);


--
-- Name: workspace_posts_task_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX workspace_posts_task_idx ON public.workspace_posts USING btree (task_id, id);


--
-- Name: workspace_posts_user_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX workspace_posts_user_idx ON public.workspace_posts USING btree (user_id) WHERE (user_id IS NOT NULL);


--
-- Name: workspace_push_subscriptions_user_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX workspace_push_subscriptions_user_idx ON public.workspace_push_subscriptions USING btree (user_id);


--
-- Name: workspace_task_assignees_added_by_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX workspace_task_assignees_added_by_idx ON public.workspace_task_assignees USING btree (added_by) WHERE (added_by IS NOT NULL);


--
-- Name: workspace_task_assignees_user_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX workspace_task_assignees_user_idx ON public.workspace_task_assignees USING btree (user_id);


--
-- Name: workspace_tasks_assignee_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX workspace_tasks_assignee_idx ON public.workspace_tasks USING btree (assignee_user_id) WHERE (assignee_user_id IS NOT NULL);


--
-- Name: workspace_tasks_created_by_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX workspace_tasks_created_by_idx ON public.workspace_tasks USING btree (created_by) WHERE (created_by IS NOT NULL);


--
-- Name: workspace_tasks_due_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX workspace_tasks_due_idx ON public.workspace_tasks USING btree (due_date) WHERE ((due_date IS NOT NULL) AND (status <> 'done'::text) AND (deleted_at IS NULL));


--
-- Name: workspace_tasks_parent_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX workspace_tasks_parent_idx ON public.workspace_tasks USING btree (parent_task_id) WHERE (parent_task_id IS NOT NULL);


--
-- Name: workspace_tasks_section_priority_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX workspace_tasks_section_priority_idx ON public.workspace_tasks USING btree (section_id, priority DESC, due_date, id) WHERE ((parent_task_id IS NULL) AND (deleted_at IS NULL));


--
-- Name: workspace_tasks_section_status_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX workspace_tasks_section_status_idx ON public.workspace_tasks USING btree (section_id, status);


--
-- Name: events events_odpoved; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER events_odpoved AFTER INSERT OR UPDATE OF status ON public.events FOR EACH ROW WHEN ((new.status = 'cancelled'::text)) EXECUTE FUNCTION public.zabelezi_odpoved_dogodka();


--
-- Name: orders orders_rezerviraj; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER orders_rezerviraj BEFORE INSERT ON public.orders FOR EACH ROW EXECUTE FUNCTION public.rezerviraj_zalogo();


--
-- Name: orders orders_sprosti; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER orders_sprosti AFTER UPDATE OF status ON public.orders FOR EACH ROW EXECUTE FUNCTION public.sprosti_zalogo();


--
-- Name: racuni_pdf racuni_pdf_varuj; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER racuni_pdf_varuj BEFORE DELETE OR UPDATE ON public.racuni_pdf FOR EACH ROW EXECUTE FUNCTION public.racuni_pdf_varuj();


--
-- Name: racuni racuni_varuj; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER racuni_varuj BEFORE INSERT OR DELETE OR UPDATE ON public.racuni FOR EACH ROW EXECUTE FUNCTION public.racuni_varuj();


--
-- Name: racuni_zaporedje racuni_zaporedje_varuj; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER racuni_zaporedje_varuj BEFORE INSERT OR DELETE OR UPDATE ON public.racuni_zaporedje FOR EACH ROW EXECUTE FUNCTION public.racuni_zaporedje_varuj();


--
-- Name: bottle_packages bottle_packages_club_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.bottle_packages
    ADD CONSTRAINT bottle_packages_club_id_fkey FOREIGN KEY (club_id) REFERENCES public.clubs(id) ON DELETE CASCADE;


--
-- Name: club_event_notifications club_event_notifications_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.club_event_notifications
    ADD CONSTRAINT club_event_notifications_event_id_fkey FOREIGN KEY (event_id) REFERENCES public.events(id) ON DELETE CASCADE;


--
-- Name: club_event_notifications club_event_notifications_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.club_event_notifications
    ADD CONSTRAINT club_event_notifications_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
-- Name: club_follows club_follows_club_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.club_follows
    ADD CONSTRAINT club_follows_club_id_fkey FOREIGN KEY (club_id) REFERENCES public.clubs(id) ON DELETE CASCADE;


--
-- Name: club_follows club_follows_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.club_follows
    ADD CONSTRAINT club_follows_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
-- Name: club_invites club_invites_club_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.club_invites
    ADD CONSTRAINT club_invites_club_id_fkey FOREIGN KEY (club_id) REFERENCES public.clubs(id) ON DELETE CASCADE;


--
-- Name: club_invites club_invites_invited_by_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.club_invites
    ADD CONSTRAINT club_invites_invited_by_user_id_fkey FOREIGN KEY (invited_by_user_id) REFERENCES public.users(id) ON DELETE SET NULL;


--
-- Name: club_invites club_invites_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.club_invites
    ADD CONSTRAINT club_invites_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
-- Name: club_members club_members_club_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.club_members
    ADD CONSTRAINT club_members_club_id_fkey FOREIGN KEY (club_id) REFERENCES public.clubs(id) ON DELETE CASCADE;


--
-- Name: club_members club_members_invited_by_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.club_members
    ADD CONSTRAINT club_members_invited_by_user_id_fkey FOREIGN KEY (invited_by_user_id) REFERENCES public.users(id) ON DELETE SET NULL;


--
-- Name: club_members club_members_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.club_members
    ADD CONSTRAINT club_members_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
-- Name: club_tables club_tables_club_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.club_tables
    ADD CONSTRAINT club_tables_club_id_fkey FOREIGN KEY (club_id) REFERENCES public.clubs(id) ON DELETE CASCADE;


--
-- Name: club_tables club_tables_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.club_tables
    ADD CONSTRAINT club_tables_event_id_fkey FOREIGN KEY (event_id) REFERENCES public.events(id) ON DELETE CASCADE;


--
-- Name: clubs clubs_owner_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.clubs
    ADD CONSTRAINT clubs_owner_user_id_fkey FOREIGN KEY (owner_user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
-- Name: creator_applications creator_applications_club_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.creator_applications
    ADD CONSTRAINT creator_applications_club_id_fkey FOREIGN KEY (club_id) REFERENCES public.clubs(id) ON DELETE SET NULL;


--
-- Name: creator_applications creator_applications_decided_by_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.creator_applications
    ADD CONSTRAINT creator_applications_decided_by_fkey FOREIGN KEY (decided_by) REFERENCES public.users(id) ON DELETE SET NULL;


--
-- Name: creator_applications creator_applications_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.creator_applications
    ADD CONSTRAINT creator_applications_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE SET NULL;


--
-- Name: device_tokens device_tokens_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_tokens
    ADD CONSTRAINT device_tokens_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
-- Name: event_favorites event_favorites_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.event_favorites
    ADD CONSTRAINT event_favorites_event_id_fkey FOREIGN KEY (event_id) REFERENCES public.events(id) ON DELETE CASCADE;


--
-- Name: event_favorites event_favorites_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.event_favorites
    ADD CONSTRAINT event_favorites_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
-- Name: event_interest event_interest_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.event_interest
    ADD CONSTRAINT event_interest_event_id_fkey FOREIGN KEY (event_id) REFERENCES public.events(id) ON DELETE CASCADE;


--
-- Name: event_interest event_interest_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.event_interest
    ADD CONSTRAINT event_interest_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
-- Name: event_tables event_tables_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.event_tables
    ADD CONSTRAINT event_tables_event_id_fkey FOREIGN KEY (event_id) REFERENCES public.events(id) ON DELETE CASCADE;


--
-- Name: event_tables event_tables_table_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.event_tables
    ADD CONSTRAINT event_tables_table_id_fkey FOREIGN KEY (table_id) REFERENCES public.club_tables(id) ON DELETE CASCADE;


--
-- Name: events events_club_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.events
    ADD CONSTRAINT events_club_id_fkey FOREIGN KEY (club_id) REFERENCES public.clubs(id) ON DELETE CASCADE;


--
-- Name: events events_venue_club_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.events
    ADD CONSTRAINT events_venue_club_id_fkey FOREIGN KEY (venue_club_id) REFERENCES public.clubs(id) ON DELETE SET NULL;


--
-- Name: events events_vip_layout_from_club_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.events
    ADD CONSTRAINT events_vip_layout_from_club_id_fkey FOREIGN KEY (vip_layout_from_club_id) REFERENCES public.clubs(id) ON DELETE SET NULL;


--
-- Name: friend_requests friend_requests_from_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.friend_requests
    ADD CONSTRAINT friend_requests_from_user_id_fkey FOREIGN KEY (from_user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
-- Name: friend_requests friend_requests_to_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.friend_requests
    ADD CONSTRAINT friend_requests_to_user_id_fkey FOREIGN KEY (to_user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
-- Name: friendships friendships_user_a_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.friendships
    ADD CONSTRAINT friendships_user_a_fkey FOREIGN KEY (user_a) REFERENCES public.users(id) ON DELETE CASCADE;


--
-- Name: friendships friendships_user_b_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.friendships
    ADD CONSTRAINT friendships_user_b_fkey FOREIGN KEY (user_b) REFERENCES public.users(id) ON DELETE CASCADE;


--
-- Name: gost_zetoni gost_zetoni_order_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.gost_zetoni
    ADD CONSTRAINT gost_zetoni_order_id_fkey FOREIGN KEY (order_id) REFERENCES public.orders(id) ON DELETE CASCADE;


--
-- Name: gost_zetoni_vstopnic gost_zetoni_vstopnic_ticket_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.gost_zetoni_vstopnic
    ADD CONSTRAINT gost_zetoni_vstopnic_ticket_id_fkey FOREIGN KEY (ticket_id) REFERENCES public.tickets(id) ON DELETE CASCADE;


--
-- Name: guest_list_members guest_list_members_guest_list_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.guest_list_members
    ADD CONSTRAINT guest_list_members_guest_list_id_fkey FOREIGN KEY (guest_list_id) REFERENCES public.guest_lists(id) ON DELETE CASCADE;


--
-- Name: guest_list_members guest_list_members_ticket_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.guest_list_members
    ADD CONSTRAINT guest_list_members_ticket_id_fkey FOREIGN KEY (ticket_id) REFERENCES public.tickets(id) ON DELETE RESTRICT;


--
-- Name: guest_list_members guest_list_members_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.guest_list_members
    ADD CONSTRAINT guest_list_members_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE SET NULL;


--
-- Name: guest_lists guest_lists_created_by_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.guest_lists
    ADD CONSTRAINT guest_lists_created_by_fkey FOREIGN KEY (created_by) REFERENCES public.users(id) ON DELETE SET NULL;


--
-- Name: guest_lists guest_lists_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.guest_lists
    ADD CONSTRAINT guest_lists_event_id_fkey FOREIGN KEY (event_id) REFERENCES public.events(id) ON DELETE RESTRICT;


--
-- Name: guest_lists guest_lists_host_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.guest_lists
    ADD CONSTRAINT guest_lists_host_user_id_fkey FOREIGN KEY (host_user_id) REFERENCES public.users(id) ON DELETE SET NULL;


--
-- Name: help_feedback help_feedback_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.help_feedback
    ADD CONSTRAINT help_feedback_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
-- Name: odpovedi_dogodkov odpovedi_dogodkov_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.odpovedi_dogodkov
    ADD CONSTRAINT odpovedi_dogodkov_event_id_fkey FOREIGN KEY (event_id) REFERENCES public.events(id) ON DELETE CASCADE;


--
-- Name: orders orders_club_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.orders
    ADD CONSTRAINT orders_club_id_fkey FOREIGN KEY (club_id) REFERENCES public.clubs(id) ON DELETE RESTRICT;


--
-- Name: orders orders_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.orders
    ADD CONSTRAINT orders_event_id_fkey FOREIGN KEY (event_id) REFERENCES public.events(id) ON DELETE RESTRICT;


--
-- Name: orders orders_guest_list_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.orders
    ADD CONSTRAINT orders_guest_list_id_fkey FOREIGN KEY (guest_list_id) REFERENCES public.guest_lists(id) ON DELETE RESTRICT;


--
-- Name: orders orders_package_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.orders
    ADD CONSTRAINT orders_package_id_fkey FOREIGN KEY (package_id) REFERENCES public.bottle_packages(id) ON DELETE RESTRICT;


--
-- Name: orders orders_promo_code_fk; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.orders
    ADD CONSTRAINT orders_promo_code_fk FOREIGN KEY (promo_code_id) REFERENCES public.promo_codes(id);


--
-- Name: orders orders_table_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.orders
    ADD CONSTRAINT orders_table_id_fkey FOREIGN KEY (table_id) REFERENCES public.club_tables(id) ON DELETE RESTRICT;


--
-- Name: orders orders_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.orders
    ADD CONSTRAINT orders_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE SET NULL;


--
-- Name: predlogi_dejanj predlogi_dejanj_agent_zeton_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.predlogi_dejanj
    ADD CONSTRAINT predlogi_dejanj_agent_zeton_id_fkey FOREIGN KEY (agent_zeton_id) REFERENCES public.agent_zetoni(id);


--
-- Name: promo_code_events promo_code_events_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.promo_code_events
    ADD CONSTRAINT promo_code_events_event_id_fkey FOREIGN KEY (event_id) REFERENCES public.events(id) ON DELETE CASCADE;


--
-- Name: promo_code_events promo_code_events_promo_code_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.promo_code_events
    ADD CONSTRAINT promo_code_events_promo_code_id_fkey FOREIGN KEY (promo_code_id) REFERENCES public.promo_codes(id) ON DELETE CASCADE;


--
-- Name: promo_codes promo_codes_club_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.promo_codes
    ADD CONSTRAINT promo_codes_club_id_fkey FOREIGN KEY (club_id) REFERENCES public.clubs(id) ON DELETE CASCADE;


--
-- Name: racuni racuni_order_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.racuni
    ADD CONSTRAINT racuni_order_id_fkey FOREIGN KEY (order_id) REFERENCES public.orders(id) ON DELETE RESTRICT;


--
-- Name: racuni_pdf racuni_pdf_racun_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.racuni_pdf
    ADD CONSTRAINT racuni_pdf_racun_id_fkey FOREIGN KEY (racun_id) REFERENCES public.racuni(id);


--
-- Name: racuni racuni_ref_racun_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.racuni
    ADD CONSTRAINT racuni_ref_racun_id_fkey FOREIGN KEY (ref_racun_id) REFERENCES public.racuni(id) ON DELETE RESTRICT;


--
-- Name: reports reports_reporter_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.reports
    ADD CONSTRAINT reports_reporter_id_fkey FOREIGN KEY (reporter_id) REFERENCES public.users(id) ON DELETE SET NULL;


--
-- Name: reports reports_resolved_by_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.reports
    ADD CONSTRAINT reports_resolved_by_fkey FOREIGN KEY (resolved_by) REFERENCES public.users(id) ON DELETE SET NULL;


--
-- Name: spori spori_order_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.spori
    ADD CONSTRAINT spori_order_id_fkey FOREIGN KEY (order_id) REFERENCES public.orders(id) ON DELETE RESTRICT;


--
-- Name: table_holds table_holds_created_by_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.table_holds
    ADD CONSTRAINT table_holds_created_by_user_id_fkey FOREIGN KEY (created_by_user_id) REFERENCES public.users(id) ON DELETE SET NULL;


--
-- Name: table_holds table_holds_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.table_holds
    ADD CONSTRAINT table_holds_event_id_fkey FOREIGN KEY (event_id) REFERENCES public.events(id) ON DELETE CASCADE;


--
-- Name: table_holds table_holds_package_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.table_holds
    ADD CONSTRAINT table_holds_package_id_fkey FOREIGN KEY (package_id) REFERENCES public.bottle_packages(id) ON DELETE SET NULL;


--
-- Name: table_holds table_holds_table_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.table_holds
    ADD CONSTRAINT table_holds_table_id_fkey FOREIGN KEY (table_id) REFERENCES public.club_tables(id) ON DELETE CASCADE;


--
-- Name: table_holds table_holds_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.table_holds
    ADD CONSTRAINT table_holds_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
-- Name: table_service table_service_club_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.table_service
    ADD CONSTRAINT table_service_club_id_fkey FOREIGN KEY (club_id) REFERENCES public.clubs(id) ON DELETE CASCADE;


--
-- Name: table_service table_service_delivered_by_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.table_service
    ADD CONSTRAINT table_service_delivered_by_user_id_fkey FOREIGN KEY (delivered_by_user_id) REFERENCES public.users(id) ON DELETE SET NULL;


--
-- Name: table_service table_service_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.table_service
    ADD CONSTRAINT table_service_event_id_fkey FOREIGN KEY (event_id) REFERENCES public.events(id) ON DELETE CASCADE;


--
-- Name: table_service table_service_order_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.table_service
    ADD CONSTRAINT table_service_order_id_fkey FOREIGN KEY (order_id) REFERENCES public.orders(id) ON DELETE CASCADE;


--
-- Name: ticket_transfers ticket_transfers_from_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ticket_transfers
    ADD CONSTRAINT ticket_transfers_from_user_id_fkey FOREIGN KEY (from_user_id) REFERENCES public.users(id) ON DELETE SET NULL;


--
-- Name: ticket_transfers ticket_transfers_ticket_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ticket_transfers
    ADD CONSTRAINT ticket_transfers_ticket_id_fkey FOREIGN KEY (ticket_id) REFERENCES public.tickets(id) ON DELETE RESTRICT;


--
-- Name: ticket_transfers ticket_transfers_to_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.ticket_transfers
    ADD CONSTRAINT ticket_transfers_to_user_id_fkey FOREIGN KEY (to_user_id) REFERENCES public.users(id) ON DELETE SET NULL;


--
-- Name: tickets tickets_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tickets
    ADD CONSTRAINT tickets_event_id_fkey FOREIGN KEY (event_id) REFERENCES public.events(id) ON DELETE RESTRICT;


--
-- Name: tickets tickets_holder_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tickets
    ADD CONSTRAINT tickets_holder_user_id_fkey FOREIGN KEY (holder_user_id) REFERENCES public.users(id) ON DELETE SET NULL;


--
-- Name: tickets tickets_order_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tickets
    ADD CONSTRAINT tickets_order_id_fkey FOREIGN KEY (order_id) REFERENCES public.orders(id) ON DELETE RESTRICT;


--
-- Name: tickets tickets_used_by_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tickets
    ADD CONSTRAINT tickets_used_by_user_id_fkey FOREIGN KEY (used_by_user_id) REFERENCES public.users(id) ON DELETE SET NULL;


--
-- Name: user_blocks user_blocks_blocked_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_blocks
    ADD CONSTRAINT user_blocks_blocked_id_fkey FOREIGN KEY (blocked_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
-- Name: user_blocks user_blocks_blocker_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.user_blocks
    ADD CONSTRAINT user_blocks_blocker_id_fkey FOREIGN KEY (blocker_id) REFERENCES public.users(id) ON DELETE CASCADE;


--
-- Name: view_counts view_counts_club_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.view_counts
    ADD CONSTRAINT view_counts_club_id_fkey FOREIGN KEY (club_id) REFERENCES public.clubs(id) ON DELETE CASCADE;


--
-- Name: view_counts view_counts_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.view_counts
    ADD CONSTRAINT view_counts_event_id_fkey FOREIGN KEY (event_id) REFERENCES public.events(id) ON DELETE CASCADE;


--
-- Name: vracila vracila_event_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vracila
    ADD CONSTRAINT vracila_event_id_fkey FOREIGN KEY (event_id) REFERENCES public.events(id) ON DELETE RESTRICT;


--
-- Name: vracila_iz_stripa vracila_iz_stripa_order_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vracila_iz_stripa
    ADD CONSTRAINT vracila_iz_stripa_order_id_fkey FOREIGN KEY (order_id) REFERENCES public.orders(id) ON DELETE RESTRICT;


--
-- Name: vracila vracila_order_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vracila
    ADD CONSTRAINT vracila_order_id_fkey FOREIGN KEY (order_id) REFERENCES public.orders(id) ON DELETE RESTRICT;


--
-- Name: workspace_access workspace_access_section_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_access
    ADD CONSTRAINT workspace_access_section_id_fkey FOREIGN KEY (section_id) REFERENCES public.workspace_sections(id);


--
-- Name: workspace_agent_queue workspace_agent_queue_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_agent_queue
    ADD CONSTRAINT workspace_agent_queue_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.workspace_tasks(id);


--
-- Name: workspace_notifications workspace_notifications_post_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_notifications
    ADD CONSTRAINT workspace_notifications_post_id_fkey FOREIGN KEY (post_id) REFERENCES public.workspace_posts(id);


--
-- Name: workspace_notifications workspace_notifications_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_notifications
    ADD CONSTRAINT workspace_notifications_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.workspace_tasks(id);


--
-- Name: workspace_posts workspace_posts_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_posts
    ADD CONSTRAINT workspace_posts_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.workspace_tasks(id);


--
-- Name: workspace_task_assignees workspace_task_assignees_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_task_assignees
    ADD CONSTRAINT workspace_task_assignees_task_id_fkey FOREIGN KEY (task_id) REFERENCES public.workspace_tasks(id);


--
-- Name: workspace_tasks workspace_tasks_parent_task_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_tasks
    ADD CONSTRAINT workspace_tasks_parent_task_id_fkey FOREIGN KEY (parent_task_id) REFERENCES public.workspace_tasks(id);


--
-- Name: workspace_tasks workspace_tasks_section_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.workspace_tasks
    ADD CONSTRAINT workspace_tasks_section_id_fkey FOREIGN KEY (section_id) REFERENCES public.workspace_sections(id);


--
-- PostgreSQL database dump complete
--

\unrestrict vBPYJ0tmPGP2X3wJ547ezLWK4rXMondPX8MlTU8EFVhSNCMIVNLTGVPwOvWfz4e

