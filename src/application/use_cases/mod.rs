/// Use cases module containing application business logic orchestration
mod check_abandoned_packages;
mod check_fresh_releases;
mod check_minimum_elements;
mod check_python_compatibility;
mod check_vulnerabilities;
mod check_yanked_packages;
mod fetch_licenses;
mod generate_diff;
mod generate_sbom;
mod generate_vex;
mod progress_bar;
pub(crate) mod project_scope;
mod respond_to_incident;
mod simulate_upgrades;

#[cfg(test)]
pub(crate) mod test_doubles;

pub use check_abandoned_packages::CheckAbandonedPackagesUseCase;
#[allow(unused_imports)]
pub use check_fresh_releases::CheckFreshReleasesUseCase;
pub use check_minimum_elements::check_minimum_elements;
pub use check_python_compatibility::CheckPythonCompatibilityUseCase;
pub use check_vulnerabilities::CheckVulnerabilitiesUseCase;
#[allow(unused_imports)]
pub use check_yanked_packages::CheckYankedPackagesUseCase;
pub use fetch_licenses::FetchLicensesUseCase;
pub use generate_diff::GenerateDiffUseCase;
pub use generate_sbom::{GenerateSbomUseCase, OptionalPorts, RequiredPorts};
pub use generate_vex::{GenerateVexUseCase, VexInput};
pub use respond_to_incident::{IncidentError, RespondToIncidentUseCase};
pub use simulate_upgrades::SimulateUpgradesUseCase;
