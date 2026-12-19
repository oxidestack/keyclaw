CREATE TABLE public.databasechangelog_example_en (
    id character varying(255) NOT NULL,
    author character varying(255) NOT NULL,
    filename character varying(255) NOT NULL,
    dateexecuted timestamp without time zone NOT NULL,
    orderexecuted integer NOT NULL,
    exectype character varying(10) NOT NULL,
    md5sum character varying(35),
    description character varying(255),
    comments character varying(255),
    tag character varying(255),
    liquibase character varying(20),
    contexts character varying(255),
    labels character varying(255),
    deployment_id character varying(10)
);

CREATE TABLE public.example_company (
    id character varying(36) NOT NULL,
    name character varying(255) NOT NULL,
    realm_id character varying(36) NOT NULL
);

ALTER TABLE ONLY public.example_company
    ADD CONSTRAINT pk_company PRIMARY KEY (id);

