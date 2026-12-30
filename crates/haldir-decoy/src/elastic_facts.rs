//! What the released versions of Elasticsearch say about themselves. Commit, date and Lucene version are
//! those in the manifests of the packages on Maven Central; the rest was asked of servers of each version.

use haldir_core::Company;

pub(crate) struct Version {
    pub(crate) number: &'static str,
    pub(crate) hash: &'static str,
    pub(crate) date: &'static str,
    pub(crate) lucene: &'static str,
    /// Stands in the settings of an index that this version created.
    pub(crate) index: &'static str,
    /// Since 8.17 the health tells primary shards apart.
    pub(crate) counts_primaries: bool,
}

impl Version {
    pub(crate) fn is_7(&self) -> bool {
        self.number.starts_with('7')
    }

    /// Oldest versions that a node talks to, and whose indices it reads.
    pub(crate) fn oldest(&self) -> (&'static str, &'static str) {
        if self.is_7() { ("6.8.0", "6.0.0-beta1") } else { ("7.17.0", "7.0.0") }
    }

    /// How long the headers of a request may be, in bytes.
    pub(crate) fn max_headers(&self) -> usize {
        if self.is_7() { 8_192 } else { 16_384 }
    }

    pub(crate) fn roles(&self) -> &'static str {
        if self.is_7() { "cdfhimrstw" } else { "cdfhilmrstw" }
    }
}

const VERSIONS: [Version; 6] = [
    Version {
        number: "7.17.9", hash: "ef48222227ee6b9e70e502f0f0daa52435ee634d", date: "2023-01-31T05:34:43.305517834Z",
        lucene: "8.11.1", index: "7170999", counts_primaries: false,
    },
    Version {
        number: "7.17.28", hash: "139cb5a961d8de68b8e02c45cc47f5289a3623af", date: "2025-02-20T09:05:31.349013687Z",
        lucene: "8.11.3", index: "7172899", counts_primaries: false,
    },
    Version {
        number: "8.13.2", hash: "16cc90cd2d08a3147ce02b07e50894bc060a4cbf", date: "2024-04-05T14:45:26.420424304Z",
        lucene: "9.10.0", index: "8503000", counts_primaries: false,
    },
    Version {
        number: "8.15.3", hash: "f97532e680b555c3a05e73a74c28afb666923018", date: "2024-10-09T22:08:00.328917561Z",
        lucene: "9.11.1", index: "8512000", counts_primaries: false,
    },
    Version {
        number: "8.17.0", hash: "2b6a7fed44faa321997703718f07ee0420804b41", date: "2024-12-11T12:08:05.663969764Z",
        lucene: "9.12.0", index: "8521000", counts_primaries: true,
    },
    Version {
        number: "8.19.8", hash: "e34ace04b64e9bfa3f9e785b08e6d81f8efe314b", date: "2025-11-26T23:06:12.342148294Z",
        lucene: "9.12.2", index: "8536000", counts_primaries: true,
    },
];

/// The version that this node names.
pub(crate) fn version(company: &Company) -> &'static Version {
    &VERSIONS[company.number("elastic version", 0, VERSIONS.len() as u64) as usize % VERSIONS.len()]
}

/// The answer to `/_cat`. Versions 8.13 to 8.17 forget a line break in it.
pub(crate) fn cat_list(version: &Version) -> String {
    let end = match version.number {
        number if number.starts_with('7') => "",
        "8.19.8" => "/_cat/component_templates\n",
        _ => "/_cat/component_templates",
    };
    include_str!("facts/elastic_cat.txt").replace("@component@", end)
}
