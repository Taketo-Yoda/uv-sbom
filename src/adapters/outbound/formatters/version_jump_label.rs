//! Localized version jump label shared by the Markdown formatters (#1268).
//!
//! Lives at the `formatters` level (not inside `markdown_formatter`) so the incident
//! Markdown formatter can reuse it.

use crate::application::read_models::version_jump_view::VersionJumpView;
use crate::i18n::Messages;

/// Returns the localized label for a version jump (e.g. `major` / `メジャー`).
pub(super) fn version_jump_label(messages: &Messages, jump: VersionJumpView) -> &'static str {
    match jump {
        VersionJumpView::Major => messages.version_jump_major,
        VersionJumpView::Minor => messages.version_jump_minor,
        VersionJumpView::Patch => messages.version_jump_patch,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Locale;

    #[test]
    fn test_english_labels() {
        let m = Messages::for_locale(Locale::En);
        assert_eq!(version_jump_label(m, VersionJumpView::Major), "major");
        assert_eq!(version_jump_label(m, VersionJumpView::Minor), "minor");
        assert_eq!(version_jump_label(m, VersionJumpView::Patch), "patch");
    }

    #[test]
    fn test_japanese_labels() {
        let m = Messages::for_locale(Locale::Ja);
        assert_eq!(version_jump_label(m, VersionJumpView::Major), "メジャー");
        assert_eq!(version_jump_label(m, VersionJumpView::Minor), "マイナー");
        assert_eq!(version_jump_label(m, VersionJumpView::Patch), "パッチ");
    }
}
