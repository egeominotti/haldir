//! Rows of a database: as a dump, and as what an injected query brings back.

use super::{Object, Story, list};
use crate::Company;
use crate::company::Person;

fn hash(story: &Story<'_>, person: &Person) -> String {
    format!("$2y$10${}", story.company.word(&format!("hash {}", person.login), 53))
}

/// When each of the accounts was made. A higher number is a newer one.
pub(super) fn created(story: &Story<'_>) -> Vec<crate::Moment> {
    let mut made: Vec<_> = story.company.people.iter().map(|person| story.since(&format!("created {}", person.login))).collect();
    made.sort_unstable();
    made
}

/// The people who may log in, and the tokens of the services.
pub(super) fn tables(company: &Company) -> [&'static str; 2] {
    [
        company.choose("user table", ["users", "accounts", "members", "staff"]),
        company.choose("token table", ["api_tokens", "service_tokens", "integrations", "oauth_clients"]),
    ]
}

pub(super) fn sql(story: &Story<'_>) -> String {
    let (company, keys) = (story.company, story.keys);
    let (people, database) = (&company.people, &company.database);
    let done = story.earlier("dump", 80_000).sql();
    let [table, tokens] = tables(company);
    let rows: Vec<String> = people.iter().zip(created(story)).enumerate().map(|(at, (person, made))| {
        format!("({},'{}','{}','{}','{}','{}')", at + 1, person.login, company.mail(person), hash(story, person), person.role, made.sql())
    }).collect();
    let secrets = [(company.service, &keys.bearer), ("s3", &keys.aws_secret)];
    let secrets: Vec<String> = secrets.iter().enumerate().map(|(at, (name, secret))| {
        let id = if *name == "s3" { keys.aws_key_id.as_str() } else { company.db_user.as_str() };
        format!("({},'{name}','{id}','{secret}')", at + 1)
    }).collect();
    let (head, quote, end) = if story.uses_mysql() {
        let version = company.choose("mysql version", ["8.0.36", "8.0.39", "8.0.40", "8.4.3"]);
        let head = format!(
            "-- MySQL dump 10.13  Distrib {version}, for Linux (x86_64)\n--\n-- Host: {}    Database: {database}\n-- ------------------------------------------------------\n-- Server version\t{version}\n\n",
            company.fqdn(&company.db)
        );
        (head, "`", format!("-- Dump completed on {done}\n"))
    } else {
        let version = company.choose("postgres version", ["14.13", "15.8", "16.4", "16.6"]);
        (format!("--\n-- PostgreSQL database dump\n--\n\n-- Dumped from database version {version}\n-- Dumped by pg_dump version {version}\n\nSET client_encoding = 'UTF8';\n\n"), "\"", "--\n-- PostgreSQL database dump complete\n--\n".to_owned())
    };
    let q = quote;
    format!(
        "{head}CREATE TABLE {q}{table}{q} (\n  {q}id{q} int NOT NULL,\n  {q}login{q} varchar(64) NOT NULL,\n  {q}email{q} varchar(255) NOT NULL,\n  {q}password{q} varchar(255) NOT NULL,\n  {q}role{q} varchar(32),\n  {q}created_at{q} timestamp,\n  PRIMARY KEY ({q}id{q})\n);\n\n\
         INSERT INTO {q}{table}{q} VALUES {};\n\nCREATE TABLE {q}{tokens}{q} (\n  {q}id{q} int NOT NULL,\n  {q}name{q} varchar(64),\n  {q}client_id{q} varchar(128),\n  {q}secret{q} varchar(255),\n  PRIMARY KEY ({q}id{q})\n);\n\n\
         INSERT INTO {q}{tokens}{q} VALUES {};\n\n{end}",
        rows.join(",\n"), secrets.join(",\n"),
    )
}

/// An API that hands on whatever its query returns.
pub(super) fn rows(story: &Story<'_>) -> String {
    let (company, keys) = (story.company, story.keys);
    let layout = company.number("rows layout", 0, 4);
    let mut rows: Vec<String> = company.people.iter().zip(created(story)).enumerate().map(|(at, (person, made))| {
        let row = Object::new().with("id", at + 1);
        match layout {
            0 => row.with("login", &person.login).with("password", hash(story, person)).with("role", person.role).end(),
            1 => row.with("email", company.mail(person)).with("pass_hash", hash(story, person)).with("since", made.day()).end(),
            2 => row.with("name", person.full_name()).with("user", &person.login).with("pw", hash(story, person)).end(),
            _ => row.with("username", &person.login).with("mail", company.mail(person)).with("hash", hash(story, person)).end(),
        }
    }).collect();
    let service = Object::new().with("id", rows.len() + 1);
    rows.push(match layout {
        0 => service.with("login", &company.db_user).with("password", &keys.bearer).with("role", "service").end(),
        1 => service.with("email", format!("{}@{}", company.service, company.zone)).with("pass_hash", &keys.bearer).with("since", story.since("service row").day()).end(),
        2 => service.with("name", &keys.aws_key_id).with("user", &company.bucket).with("pw", &keys.aws_secret).end(),
        _ => service.with("username", company.service).with("mail", "").with("hash", &keys.bearer).end(),
    });
    let count = rows.len();
    let rows = list(rows);
    match layout {
        0 => rows,
        1 => Object::new().raw("results", &rows).with("count", count).end(),
        2 => Object::new().with("ok", true).raw("data", &rows).end(),
        _ => Object::new().raw("items", &rows).with("page", 1).end(),
    }
}
