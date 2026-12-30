//! What a suspicious visitor compares: the phrases of an answer, without its numbers and keys.

use std::collections::{BTreeMap, BTreeSet};

/// Numbers become `0`, with the unit of a size too: whether it is `kb` or `mb` changes with the hour. Long words with
/// numbers in them become `*`.
fn masked(word: &str) -> String {
    let digits = word.bytes().filter(u8::is_ascii_digit).count();
    if word.len() >= 16 && digits > 0 {
        return "*".to_owned();
    }
    let mut out = String::new();
    for c in word.chars() {
        match c {
            '0'..='9' if out.ends_with('0') => {}
            '0'..='9' => out.push('0'),
            c => out.push(c.to_ascii_lowercase()),
        }
    }
    if ["0b", "0kb", "0mb", "0gb"].contains(&out.as_str()) { "0".to_owned() } else { out }
}

/// Whole phrases of two words and more, and every three words in a row, so that a fixed text around
/// an invented name is found too.
pub fn phrases(text: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let part_of_phrase = |c: char| c.is_alphanumeric() || " _-./:@#".contains(c);
    for phrase in text.split(|c| !part_of_phrase(c)) {
        let words: Vec<String> = phrase
            .split(|c: char| !c.is_alphanumeric())
            .filter(|word| !word.is_empty())
            .map(masked)
            .collect();
        let says_something = |words: &[String]| words.iter().filter(|word| word.len() > 1 && word.contains(|c: char| c.is_alphabetic())).count() >= 2;
        if says_something(&words) {
            found.insert(words.join(" "));
        }
        for three in words.windows(3).filter(|three| says_something(three)) {
            found.insert(three.join(" "));
        }
    }
    found
}

/// Phrases that stand in the answers of more than half of the nodes, without those that a real program
/// says too. An entry of the list also covers the parts of its phrase. `recorded` holds answers of real
/// programs, one in each line.
pub fn shared(answers: &[String], real: &[(&str, &[&str])], recorded: &[&str]) -> Vec<String> {
    let mut nodes: BTreeMap<String, usize> = BTreeMap::new();
    for answer in answers {
        for phrase in phrases(answer) {
            *nodes.entry(phrase).or_default() += 1;
        }
    }
    let spaced = |words: Vec<String>| format!(" {} ", words.join(" "));
    let words = |text: &str| text.split(|c: char| !c.is_alphanumeric()).filter(|word| !word.is_empty()).map(masked).collect::<Vec<_>>();
    // Which number stands behind a setting is not what this looks for.
    let without_numbers = |words: Vec<String>| words.into_iter().filter(|word| !word.starts_with(['0', '*'])).collect::<Vec<_>>();
    let real: Vec<String> = real.iter().flat_map(|(_, texts)| texts.iter()).map(|text| spaced(words(text))).collect();
    let recorded: Vec<String> = recorded.iter().flat_map(|text| text.lines()).map(|line| spaced(without_numbers(words(line)))).collect();
    nodes.into_iter()
        .filter(|(_, count)| count * 2 > answers.len())
        .map(|(phrase, _)| phrase)
        .filter(|phrase| !real.iter().any(|text| text.contains(&format!(" {phrase} "))))
        .filter(|phrase| !recorded.iter().any(|text| text.contains(&spaced(without_numbers(words(phrase))))))
        .collect()
}

/// Each number of two digits and more with the word before it. Years say nothing.
fn numbers(text: &str) -> BTreeSet<String> {
    text.lines().flat_map(|line| {
        let words: Vec<&str> = line.split(|c: char| !c.is_alphanumeric() && c != '_').filter(|word| !word.is_empty()).collect();
        words.windows(2).filter(|pair| pair[1].len() > 1 && pair[1].bytes().all(|byte| byte.is_ascii_digit()) && !(pair[1].len() == 4 && pair[1].starts_with("20")) && pair[0].contains(|c: char| c.is_alphabetic()))
            .map(|pair| pair.join(" ").to_lowercase()).collect::<Vec<_>>()
    }).collect()
}

/// Numbers that more than half of the nodes tell, without those of the real programs.
pub fn shared_numbers(answers: &[String], real: &[&str], recorded: &[&str]) -> Vec<String> {
    let known: BTreeSet<String> = recorded.iter().flat_map(|text| numbers(text)).chain(real.iter().map(|text| (*text).to_owned())).collect();
    let mut nodes: BTreeMap<String, usize> = BTreeMap::new();
    for number in answers.iter().flat_map(|answer| numbers(answer)) { *nodes.entry(number).or_default() += 1; }
    nodes.into_iter().filter(|(number, count)| count * 2 > answers.len() && !known.contains(number)).map(|(number, _)| number).collect()
}

#[test]
fn a_fixed_text_is_found_whatever_name_stands_in_it() {
    let nodes = ["alden", "corris", "marvik", "selnor"].map(|name| format!("\"{name} billing service account\" 2026-01-0{}", name.len()));
    assert_eq!(shared(&nodes, &[], &[]), ["billing service account"]);
    assert_eq!(shared(&nodes, &[("a reason", &["Billing service account."])], &[]), Vec::<String>::new());
    assert_eq!(shared(&nodes, &[], &["x\nthe billing service account 1\ny"]), Vec::<String>::new());
    assert_eq!(shared(&["one two".to_owned(), "three four".to_owned()], &[], &[]), Vec::<String>::new());
    let shards = ["STARTED 812 40kb", "STARTED 9120 3mb", "STARTED 77 5mb"].map(str::to_owned);
    assert_eq!(shared(&shards, &[], &[]), Vec::<String>::new(), "a size is a number");
}

#[test]
fn a_fixed_number_is_found() {
    let nodes = [12, 13, 14].map(|own| format!("Opens: 91  Open tables: {own}\nport 3306"));
    assert_eq!(shared_numbers(&nodes, &["port 3306"], &[]), ["opens 91"]);
    assert_eq!(shared_numbers(&nodes, &[], &["port=3306\nopens 91"]), Vec::<String>::new());
}
