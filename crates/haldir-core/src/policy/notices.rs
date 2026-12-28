use super::HaldirConfig;

impl HaldirConfig {
    /// What is valid but surely not meant, with the section it is about.
    pub fn notices(&self) -> Vec<(&'static str, String)> {
        let classifier = self.classifier.scanner_threshold_warning().map(|text| ("classifier", text));
        classifier.into_iter().chain(self.waf.exclusion_warning().map(|text| ("waf", text))).collect()
    }
}
