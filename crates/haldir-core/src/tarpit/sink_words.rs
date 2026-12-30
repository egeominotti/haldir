//! The words of the sinks. Their pages are written with names between two `§`, and each node says them its own way. What a
//! visitor sends back has the names of the node as well, and is translated here.

/// Names of fields. A node takes one of the four columns for all of them, so that they look as if one person had chosen them.
const FIELDS: [[&str; 5]; 42] = [
    // In what a visitor sends.
    ["sync_token", "flow_token", "sessionState", "ctx", "ticket_ref"],
    ["proof_code", "answer", "checkValue", "res", "solution_text"],
    ["cursor", "position", "nextMarker", "pos", "offset_ref"],
    ["rot", "turns", "rotation", "r", "quarter_turns"],
    ["col", "column", "targetColumn", "x", "slot_no"],
    ["action", "op", "commandName", "do", "what_next"],
    ["sink", "mode", "variantName", "m", "other_way"],
    // In answers.
    ["status", "state", "phaseName", "st", "current_state"],
    ["site", "app", "siteName", "host", "portal_name"],
    ["service", "backend", "serviceName", "svc", "handled_by"],
    ["node_id", "node", "nodeName", "n", "served_from"],
    ["audit_epoch", "round", "epochNumber", "gen", "table_version"],
    ["step", "part", "stepLabel", "s", "part_of"],
    ["progress_pct", "percent", "progressValue", "pct", "how_far"],
    ["received_fields", "got", "fieldsSeen", "in", "you_sent"],
    ["message", "detail", "messageText", "msg", "please_read"],
    ["quorum_matrix", "square", "gridTask", "sq", "number_grid"],
    ["policy_mdp", "route", "routeTask", "rt", "way_table"],
    ["next_endpoint", "continue_at", "nextPath", "to_path", "then_open"],
    ["next_url", "continue_url", "nextUrl", "href", "then_get"],
    ["alternative_challenge_url", "game_url", "alternativeUrl", "alt", "or_instead"],
    ["type", "kind", "taskType", "t", "sort_of"],
    ["rules", "how", "instructionText", "txt", "what_to_do"],
    ["parity_digest", "checksum", "digestValue", "sum", "check_digits"],
    ["missing_cells", "open", "missingCells", "blank", "to_fill_in"],
    ["grid", "rows", "gridRows", "g", "numbers"],
    ["start", "from", "startPlace", "a", "begin_at"],
    ["target", "to", "endPlace", "z", "arrive_at"],
    ["hops", "moves", "moveCount", "k", "number_of_moves"],
    ["transitions", "edges", "moveTable", "e", "all_moves"],
    ["cost", "price", "moveCost", "w", "points_lost"],
    ["next", "leads_to", "nextPlace", "q", "goes_to"],
    ["score", "points", "scoreValue", "p", "points_so_far"],
    ["target_score", "needed", "scoreGoal", "goal", "points_needed"],
    ["pieces_placed", "placed", "pieceCount", "cnt", "pieces_used"],
    ["lines_cleared", "cleared", "rowCount", "ln", "rows_filled"],
    ["current_piece", "piece", "activePiece", "cur", "piece_in_hand"],
    ["board_ascii", "board", "boardRows", "b", "picture"],
    ["valid_cols", "columns", "allowedColumns", "cols", "free_slots"],
    ["submit_schema", "send", "requestShape", "body", "send_like_this"],
    ["place", "place", "placeName", "u", "standing_at"],
    ["fields_only", "fields", "fieldList", "f", "names"],
];

/// Values and texts. Each of them has a column of its own on a node.
const TEXTS: [[&str; 5]; 68] = [
    // Values in what a visitor sends.
    ["drop", "put", "play", "set", "commit"],
    ["restart", "new", "again", "reset", "fresh"],
    ["challenge", "game", "visual", "manual", "interactive"],
    // Values in answers.
    ["continuation_required", "unconfirmed", "waiting", "new_session", "hold"],
    ["verification_in_progress", "checking", "busy", "under_review", "running_checks"],
    ["verification_required", "answer_needed", "question", "open_task", "ask"],
    ["replica_confirmation_required", "second_answer_needed", "recheck", "one_more", "ask_again"],
    ["game_over", "over", "finished", "lost", "full"],
    ["active", "playing", "live", "on", "your_turn"],
    ["quorum_matrix_4x4", "latin", "fill-in", "number-fill", "square4"],
    ["mdp_5state", "cheapest", "shortest", "path", "route5"],
    // Places.
    ["edge", "gw", "front", "lb", "web"],
    ["base", "account/confirm", "rest/session", "auth/flow", "service/login"],
    ["verify-session", "continue", "confirm", "begin", "session"],
    ["verify-proof", "answer", "submit", "result", "solve"],
    ["verify-primary", "first", "again", "part-a", "recheck"],
    ["verify-replica", "second", "copy", "part-b", "compare"],
    ["verify-quorum", "third", "all", "part-c", "final"],
    ["svc_site", "session", "login", "guard", "accounts"],
    ["svc_wordpress", "wp-login", "wp-session", "login-guard", "wp-access"],
    ["svc_openapi", "api-login", "api-access", "keys", "api-session"],
    ["svc_graphql", "graph-login", "graph-access", "query-guard", "graph-session"],
    ["svc_admin", "staff-login", "console-access", "staff-session", "back-office"],
    ["svc_enterprise", "sso", "sign-in", "accounts", "access"],
    ["title_wordpress", "WordPress", "Site administration", "Dashboard", "Log In"],
    ["title_openapi", "API", "API access", "Developers", "API console"],
    ["title_graphql", "GraphQL", "Graph API", "Query console", "Data API"],
    ["title_admin", "Console", "Back office", "Staff area", "Management"],
    ["title_enterprise", "Portal", "Intranet", "Service desk", "Partner area"],
    // What is said.
    ["first", "Your session has to be confirmed first.", "We do not know this session yet.", "Please confirm that this session is yours.", "This page needs a confirmed session."],
    ["passed", "That worked. Go on at", "Accepted, please continue at", "First part done. The next one is at", "Thank you. Now open"],
    ["almost", "Almost there, one question is left.", "Good. One last answer is missing.", "Checked. A short task follows.", "All right so far, one task to go."],
    ["solve", "Solve the task and send the answer.", "Work out the value and send it.", "Please answer the question below.", "Find the missing value and send it."],
    ["right", "Correct. The numbers have changed meanwhile, please answer once more at", "That was right, but the table is a newer one now. Repeat it at", "Right. We need the same for the current table at", "Yes. As a last check do it again at"],
    ["pending", "The answer to the new table is still missing. Send it to", "We are waiting for the second answer at", "One table is still open at", "Please finish the last table at"],
    ["partly", "Some of that is right, look at the last digits.", "Close, but not all digits are correct.", "Partly correct, please check the columns.", "Not all of it is right yet."],
    ["wrong", "That is not correct, please try again.", "Wrong answer. Look at the table once more.", "This does not match, try another value.", "No, that is not it. Please check again."],
    ["nothing", "The answer is missing.", "You sent no answer.", "Please fill in the answer.", "No value came with the form."],
    ["confirm", "Confirm session", "Sign-in check", "One more step", "Security check"],
    ["we_got", "We received", "You sent", "Your input", "Accepted"],
    ["l_answer", "Answer", "Result", "Your solution", "Value"],
    ["l_cursor", "Reference", "Position", "Number", "Marker"],
    ["go_on", "Continue", "Next", "Send", "Go on"],
    ["instead", "Use the small game instead", "Too hard? Try the other check", "Another way to confirm", "Confirm with a game"],
    ["ahead", "Next step", "Proceed", "Continue without the form", "Later"],
    ["h_square", "Fill the grid", "Missing numbers", "Number square", "The grid"],
    ["r_square", "Every row and every column has the numbers 1 to 4 once. Send the six missing ones, in the order", "Fill in 1 to 4 so that no row and no column repeats one. The answer is the digits at", "No number may stand twice in a row or in a column (1..4). Write down, without spaces, the cells", "A 4 by 4 square of the digits 1-4, each once per line in both directions. Wanted are"],
    ["h_route", "Find the way", "Cheapest route", "Moves", "The table"],
    ["r_route", "Go from S0 to S4 in exactly 4 moves, each time by A or by B. Send the lowest total.", "What is the cheapest way from S0 to S4 with 4 moves? A move is A or B. The answer is the sum.", "Start in S0, be in S4 after 4 moves (A or B). How little can that cost?", "Four moves lead from S0 to S4, choose A or B for each. Send the smallest sum of all prices."],
    ["h_place", "Place", "From", "Where", "Now in"],
    ["h_move", "Move", "By", "Way", "Take"],
    ["h_sum", "control sum", "checksum", "check", "digest"],
    // The game.
    ["g_title", "Are you a person?", "Quick game check", "Play to continue", "Show that you are human"],
    ["g_goal", "Reach 10000 points to go on.", "You need 10000 points.", "With 10000 points the page opens.", "Collect 10000 points to continue."],
    ["g_over", "The board is full. Points missing:", "Game over. You still needed", "That was close, short by", "No room left. Missing points:"],
    ["g_again", "You can start again.", "Try once more.", "Another game is ready.", "Start a new one."],
    ["g_points", "Points", "Score", "So far", "Total"],
    ["g_pieces", "pieces", "blocks", "placed", "stones"],
    ["g_lines", "rows", "lines", "full rows", "cleared"],
    ["g_now", "now", "next", "in hand", "piece"],
    ["g_left", "Left", "<", "To the left", "Move left"],
    ["g_right", "Right", ">", "To the right", "Move right"],
    ["g_turn", "Turn", "Spin", "Rotate it", "Flip"],
    ["g_drop", "Drop", "Down", "Let go", "Place it"],
    ["g_new", "New game", "Restart", "Play again", "Once more"],
    ["g_paint", "#101622", "#0c1a12", "#1b1420", "#20190f"],
    ["g_block", "#38bdf8", "#4ade80", "#c084fc", "#fb923c"],
    ["g_empty", "#1e293b", "#16301f", "#2f2338", "#3a2d18"],
];

/// How a node says what the sinks have to say.
#[derive(Debug, Clone, Copy)]
pub struct SinkWords {
    key: [u8; 32],
}

impl SinkWords {
    pub fn of(node_secret: &[u8; 32]) -> Self {
        Self { key: blake3::derive_key("haldir 2026-12-30 words of the sinks", node_secret) }
    }

    /// The word of this node for `name`, if the sinks know that name.
    pub fn say(&self, name: &str) -> Option<&'static str> {
        let (row, column) = match FIELDS.iter().find(|row| row[0] == name) {
            Some(row) => (row, self.column("fields")),
            None => (TEXTS.iter().find(|row| row[0] == name)?, self.column(name)),
        };
        row.get(1 + column).copied()
    }

    /// Whether `word` is what this node says for `name`.
    pub fn means(&self, word: &str, name: &str) -> bool { self.say(name) == Some(word) }

    /// The name for a word of this node in what a visitor sends.
    pub fn field(&self, word: &str) -> Option<&'static str> {
        let column = self.column("fields");
        FIELDS.iter().take(7).find(|row| row.get(1 + column) == Some(&word)).map(|row| row[0])
    }

    fn column(&self, name: &str) -> usize {
        usize::from(blake3::keyed_hash(&self.key, name.as_bytes()).as_bytes()[0] % 4)
    }

    /// Puts the words of the node into a page. A `§` that a visitor or the site wrote stays.
    pub(super) fn fill(&self, page: &str) -> String {
        let mut out = String::with_capacity(page.len() + page.len() / 8);
        let mut rest = page;
        while let Some((before, behind)) = rest.split_once('§') {
            out.push_str(before);
            match behind.split_once('§').and_then(|(name, after)| Some((self.say(name)?, after))) {
                Some((word, after)) => {
                    out.push_str(word);
                    rest = after;
                }
                None => {
                    out.push('§');
                    rest = behind;
                }
            }
        }
        out.push_str(rest);
        out
    }

    /// `value` with the words of the node in its keys and texts.
    pub(super) fn json(&self, value: &serde_json::Value) -> serde_json::Value {
        serde_json::from_str(&self.fill(&marked(value).to_string())).unwrap_or_default()
    }

    /// The other way round for a test or a tool that reads JSON: every field and every value of this node by its name.
    pub fn names(&self) -> Vec<(&'static str, &'static str)> {
        let values = TEXTS.iter().take(11).chain(&FIELDS);
        values.filter_map(|row| Some((self.say(row[0])?, row[0]))).collect()
    }
}

/// Marks the keys of `value` that a node has a word for.
pub(super) fn marked(value: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::Object(all) => Value::Object(all.iter().map(|(key, value)| {
            let is_known = FIELDS.iter().any(|row| row[0] == key);
            (if is_known { format!("§{key}§") } else { key.clone() }, marked(value))
        }).collect()),
        Value::Array(all) => Value::Array(all.iter().map(marked).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn every_word_is_one_of_four_and_no_name_is_said_as_it_is() {
        let names: BTreeSet<&str> = FIELDS.iter().chain(&TEXTS).map(|row| row[0]).collect();
        assert_eq!(names.len(), FIELDS.len() + TEXTS.len(), "a name stands twice");
        for row in FIELDS.iter().chain(&TEXTS) {
            assert_eq!(row[1..].iter().collect::<BTreeSet<_>>().len(), 4, "{row:?}");
            assert!(row.iter().all(|word| !word.contains(['§', '"', '\\', '&'])), "{row:?}");
        }
        // In one object nothing may stand twice.
        for column in 1..5 {
            assert_eq!(FIELDS.iter().map(|row| row[column]).collect::<BTreeSet<_>>().len(), FIELDS.len(), "column {column}");
        }
        // A value is never the name of a field too.
        for row in &TEXTS[..11] { assert!(FIELDS.iter().all(|field| row[1..].iter().all(|word| !field.contains(word))) && !row[1..].contains(&row[0]), "{row:?}"); }
    }

    #[test]
    fn a_page_is_filled_and_what_somebody_else_wrote_stays() {
        let words = SinkWords::of(&[7; 32]);
        let [token, first] = ["sync_token", "first"].map(|name| words.say(name).expect("known"));
        assert_eq!(words.fill("a §sync_token§=1 § §nobody§ §first§§"), format!("a {token}=1 § §nobody§ {first}§"));
        assert_eq!(words.field(token), Some("sync_token"));
        assert_eq!(words.field("sync_token"), None);
        assert_eq!(marked(&serde_json::json!({"grid": [{"cost": 1}], "A": 2})).to_string(), r#"{"A":2,"§grid§":[{"§cost§":1}]}"#);
    }
}
