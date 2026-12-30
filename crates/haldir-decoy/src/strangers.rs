//! Names of customers and the like. Each node knows some of them only: a short list that stands in all
//! databases would be the first thing to look for.

use haldir_core::Company;

const FIRST: [&str; 97] = [
    "Aaron", "Adele", "Agnes", "Albert", "Alice", "Alma", "Amelie", "Andrea", "Anton", "Arthur", "Astrid", "Beatrice", "Bernard", "Bianca", "Boris", "Brigitte", "Bruno", "Camille", "Carlos", "Cecilia", "Charles", "Chloe",
    "Christine", "Claudia", "Colin", "Dario", "Denise", "Diana", "Dominik", "Edith", "Eleanor", "Elias", "Emma", "Erik", "Esther", "Eva", "Fabian", "Fiona", "Florian", "Frank", "Frida", "Gabriel", "George", "Gloria",
    "Gregor", "Hanna", "Harald", "Helen", "Henry", "Ida", "Ines", "Ingrid", "Isabel", "Ivan", "Jakob", "Jasmin", "Joel", "Johanna", "Judith", "Karl", "Klara", "Konrad", "Lena", "Leon", "Linda", "Louis", "Lucia", "Lukas",
    "Magnus", "Maria", "Martin", "Matilda", "Max", "Mila", "Monika", "Nicole", "Noah", "Nora", "Oliver", "Otto", "Patrick", "Pauline", "Petra", "Philip", "Rachel", "Robert", "Ruth", "Samuel", "Sara", "Sophie", "Stefan",
    "Susanne", "Theo", "Thomas", "Ursula", "Vera", "Walter",
];
const STEMS: [&str; 41] = [
    "Ander", "Berg", "Birk", "Black", "Blom", "Bern", "Dal", "East", "Eck", "Eng", "Falk", "Feld", "Gold", "Grün", "Hald", "Hart", "Heid", "Hill", "Holm", "Kirch", "Land", "Lind", "Lund", "Mart", "Nord", "Nor", "Oster",
    "Palm", "Rein", "Rosen", "Sand", "Schön", "Silver", "Stein", "Stern", "Strand", "Sunder", "Wald", "West", "Winter", "Wood",
];
const ENDS: [&str; 13] = ["berg", "burg", "dal", "feld", "gaard", "holm", "land", "man", "mark", "qvist", "son", "stad", "wood"];

pub(crate) struct Stranger {
    pub(crate) first: &'static str,
    pub(crate) last: String,
}

/// One of the `some` entries of a list that this node uses. The length of each list is a prime number, so
/// that no step comes to the same entry twice.
fn some<const N: usize>(company: &Company, list: &str, what: &str, options: [&'static str; N], some: u64) -> &'static str {
    let (start, step) = (company.number(&format!("{list} from"), 0, N as u64), company.number(&format!("{list} step"), 1, N as u64));
    options[((start + step * company.number(&format!("{what} {list}"), 0, some)) % N as u64) as usize]
}

pub(crate) fn stranger(company: &Company, what: &str) -> Stranger {
    let (stem, end) = (some(company, "stem", what, STEMS, 14), some(company, "end", what, ENDS, 5));
    // `Nordland`, but not `Landland`.
    let last = if end.eq_ignore_ascii_case(stem) { stem.to_owned() + "er" } else { format!("{stem}{end}") };
    Stranger { first: some(company, "first", what, FIRST, 30), last }
}

impl Stranger {
    /// Their mail address, on a domain that is free for examples: a copy of a database for others has no real ones.
    pub(crate) fn mail(&self, company: &Company, number: u64) -> String {
        let (first, last) = (self.first.to_lowercase(), self.last.to_lowercase().replace('ü', "ue").replace('ö', "oe"));
        let letter = first.get(..1).unwrap_or_default();
        match company.number("mail of strangers", 0, 6) {
            0 => format!("{first}.{last}{}@example.com", number % 89),
            1 => format!("{letter}{last}{}@example.net", number % 97),
            2 => format!("{last}.{first}@example.org"),
            3 => format!("customer{number}@{}", company.zone),
            4 => format!("{last}{number}@mail.example"),
            _ => format!("{first}_{last}@test.example"),
        }
    }
}
