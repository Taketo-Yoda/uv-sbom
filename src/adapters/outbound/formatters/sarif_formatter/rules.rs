use super::schema::Rule;
use std::collections::HashMap;

/// Collects the rule definitions of a run, each rule ID once, in the order in
/// which the findings introduce them.
#[derive(Debug, Default)]
pub(super) struct RuleRegistry {
    rules: Vec<Rule>,
    index_by_id: HashMap<String, usize>,
}

impl RuleRegistry {
    /// Adds `rule` and returns its index for `ruleIndex`.
    ///
    /// If the ID is already registered, the existing definition is kept, with
    /// its level and security severity raised to the higher of the two.
    pub(super) fn register(&mut self, rule: Rule) -> usize {
        if let Some(&index) = self.index_by_id.get(&rule.id) {
            let existing = &mut self.rules[index];
            let level = &mut existing.default_configuration.level;
            *level = (*level).max(rule.default_configuration.level);
            let severity = &mut existing.properties.security_severity;
            // `None` orders before any score, so a known score always wins.
            if rule.properties.security_severity > *severity {
                *severity = rule.properties.security_severity;
            }
            return index;
        }
        let index = self.rules.len();
        self.index_by_id.insert(rule.id.clone(), index);
        self.rules.push(rule);
        index
    }

    /// Returns the collected definitions, positioned at their returned indexes.
    pub(super) fn into_rules(self) -> Vec<Rule> {
        self.rules
    }
}

#[cfg(test)]
mod tests {
    use super::super::schema::{Configuration, Level, RuleProperties, SecuritySeverity, Text};
    use super::*;

    fn rule(id: &str, text: &str, level: Level, score: Option<f32>) -> Rule {
        Rule {
            id: id.to_string(),
            short_description: Text::new(text),
            full_description: Text::new(text),
            help: Text::new(text),
            help_uri: "https://example.com".to_string(),
            default_configuration: Configuration { level },
            properties: RuleProperties {
                tags: vec![],
                security_severity: score.map(SecuritySeverity),
            },
        }
    }

    #[test]
    fn test_register_distinct_rules_returns_their_positions() {
        let mut registry = RuleRegistry::default();
        assert_eq!(registry.register(rule("A", "a", Level::Note, None)), 0);
        assert_eq!(registry.register(rule("B", "b", Level::Note, None)), 1);
        assert_eq!(registry.register(rule("A", "a", Level::Note, None)), 0);
        let ids: Vec<String> = registry.into_rules().into_iter().map(|r| r.id).collect();
        assert_eq!(ids, ["A", "B"]);
    }

    #[test]
    fn test_register_repeated_rule_keeps_text_and_highest_severity() {
        let mut registry = RuleRegistry::default();
        registry.register(rule("A", "first", Level::Warning, None));
        registry.register(rule("A", "second", Level::Error, Some(9.8)));
        registry.register(rule("A", "third", Level::Note, Some(2.0)));
        let rules = registry.into_rules();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].short_description.text, "first");
        assert_eq!(rules[0].default_configuration.level, Level::Error);
        assert_eq!(
            rules[0].properties.security_severity,
            Some(SecuritySeverity(9.8))
        );
    }
}
