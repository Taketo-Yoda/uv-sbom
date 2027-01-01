//! EPSS percentile formatting, shared by the vulnerability tables and the
//! Resolution Guide section.

/// Formats an EPSS percentile (0.0–1.0) as an ordinal string such as "97th percentile".
pub(in super::super) fn format_epss_percentile(percentile: f32) -> String {
    let pct = (percentile * 100.0).round() as u32;
    let suffix = ordinal_suffix(pct);
    format!("{}{} percentile", pct, suffix)
}

fn ordinal_suffix(n: u32) -> &'static str {
    if (11..=13).contains(&(n % 100)) {
        return "th";
    }
    match n % 10 {
        1 => "st",
        2 => "nd",
        3 => "rd",
        _ => "th",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_epss_percentile_ordinals() {
        assert_eq!(format_epss_percentile(0.97), "97th percentile");
        assert_eq!(format_epss_percentile(0.01), "1st percentile");
        assert_eq!(format_epss_percentile(0.02), "2nd percentile");
        assert_eq!(format_epss_percentile(0.03), "3rd percentile");
        assert_eq!(format_epss_percentile(0.11), "11th percentile");
        assert_eq!(format_epss_percentile(0.12), "12th percentile");
        assert_eq!(format_epss_percentile(0.13), "13th percentile");
        assert_eq!(format_epss_percentile(0.21), "21st percentile");
        assert_eq!(format_epss_percentile(1.0), "100th percentile");
        assert_eq!(format_epss_percentile(0.0), "0th percentile");
    }
}
